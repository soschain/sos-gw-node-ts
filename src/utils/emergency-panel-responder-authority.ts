import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { readEmergencyTriageTask } from 'sos-sdk-core-ts/care-emergency-alert-orchestration';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import { getEmergencySupportQuestionnaire } from 'sos-data-utils-ts/emergency-questionnaire';
import { OrganizationWorkflowCapabilities } from 'sos-data-utils-ts/organization-workflow-access';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { careCoordinationTriageStorageSection } from '../managers/CareCoordinationManager';
import type { EmergencyPanelEditorAuthority, EmergencyPanelResponderAuthority } from '../managers/EmergencyPanelCommunication';
import type { ITenantsManager } from '../managers/ITenantsManager';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import { canonicalPractitionerRoleFromAuthor } from '../managers/ResearchStudyConsentManager';
import { flatClaimsToIndexedAttributes, readClaimsOnlyContent } from './fhir-flat-claims';
import { requireProfessionalOrganizationWorkflow } from './individual-registration-admission';
import { normalizeCodeSystemAndValue } from './normalize-codeAndSystem';
import { getTenantVaultId } from './tenant';

export type EmergencyPanelPatientResolver = (request: Readonly<{ vaultId: string; subjectDid: string }>) =>
  Promise<Readonly<{ target: { kind: string; reference: string }; patientReference: string }> | undefined>;

type EmergencyPanelAuthorityDependencies = {
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantManager: ITenantsManager;
  resolvePatient: EmergencyPanelPatientResolver;
};

async function resolveEmergencyPanelCard(dependencies: EmergencyPanelAuthorityDependencies, subject: string, panelCode: string) {
  const { tenantManager, resolvePatient } = dependencies;
  const prefix = subject?.indexOf(':individual:multibase:');
  if (!subject?.startsWith('did:web:') || prefix < 'did:web:'.length) return;
  const vaultId = await tenantManager.findTenantVaultIdByDid?.(subject.slice(0, prefix));
  if (!vaultId || !await tenantManager.isTenantOperational(vaultId)) return;
  const patient = await resolvePatient({ vaultId, subjectDid: subject });
  if (!patient || patient.target.kind !== 'person' || patient.target.reference !== subject) return;
  const collectionName = await tenantManager.getCollectionName(vaultId);
  if (collectionName) return { scope: { vaultId, collectionName, subject, panelCode }, patientReference: patient.patientReference };
}

export function openEmergencyPanelEditorAuthority(dependencies: EmergencyPanelAuthorityDependencies): EmergencyPanelEditorAuthority {
  const { tenantManager } = dependencies;
  const deny = (): never => { throw new ManagerError('A current registered emergency draft editor is required.', IssueType.Forbidden); };
  return async (job, subject, panelCode) => {
    getEmergencySupportQuestionnaire(panelCode);
    if (job.sector !== DataspaceSectors.HealthCare || !job.tenantId || !job.jurisdiction) return deny();
    const vaultId = getTenantVaultId(job.sector, job.tenantId);
    const organizationDid = await tenantManager.getTenantDid(vaultId);
    const jurisdiction = (await tenantManager.getTenantJurisdiction(vaultId))?.toUpperCase();
    if (!organizationDid || job.content?.aud !== organizationDid || jurisdiction !== job.jurisdiction.toUpperCase()
      || !await tenantManager.isTenantOperational(vaultId)) return deny();
    const editor = await requireProfessionalOrganizationWorkflow({
      ...dependencies, job, deny, capabilityFor: () => OrganizationWorkflowCapabilities.CompositionCuds,
    });
    const card = await resolveEmergencyPanelCard(dependencies, subject, panelCode);
    if (!card) return deny();
    return { scope: card.scope, editorDid: editor.actorDid };
  };
}

export function openEmergencyPanelResponderAuthority(dependencies: EmergencyPanelAuthorityDependencies): EmergencyPanelResponderAuthority {
  const { vaultRepository, kmsService, tenantManager } = dependencies;
  const deny = (): never => { throw new ManagerError('A current assigned responder is required.', IssueType.Forbidden); };
  return async (job, subject, panelCode, incidentId) => {
    getEmergencySupportQuestionnaire(panelCode);
    if (!job.sector || !job.tenantId || !job.jurisdiction) return deny();
    const responderVault = getTenantVaultId(job.sector, job.tenantId);
    const organizationDid = await tenantManager.getTenantDid(responderVault);
    const jurisdiction = (await tenantManager.getTenantJurisdiction(responderVault))?.toUpperCase();
    if (!organizationDid || job.content?.aud !== organizationDid || jurisdiction !== job.jurisdiction.toUpperCase()
      || !await tenantManager.isTenantOperational(responderVault)) return deny();

    const officer = await requireProfessionalOrganizationWorkflow({
      job, vaultRepository, kmsService, tenantManager, deny,
      capabilityFor: () => OrganizationWorkflowCapabilities.EmergencyPanelRead,
      emergencyResponse: true,
    });
    const occupations = Object.values(EmergencyProfessionalRoles)
      .filter(role => normalizeCodeSystemAndValue(role.claim) === officer.role);
    const ownerReference = canonicalPractitionerRoleFromAuthor(officer.authorIdentifier);
    if (occupations.length !== 1 || !ownerReference) return deny();

    const [card, responderCollection] = await Promise.all([
      resolveEmergencyPanelCard(dependencies, subject, panelCode), tenantManager.getCollectionName(responderVault),
    ]);
    if (!card || !responderCollection) return deny();

    const matchesAssignedCase = async (taskId: string) => {
      const task = await vaultRepository.get<ConfidentialStorageDoc>(responderCollection, taskId, careCoordinationTriageStorageSection);
      if (task?.status !== EntityLifecycleStatus.Active || !task.jwe || task.content !== undefined) return false;
      const stored = readClaimsOnlyContent(await kmsService.unprotectConfidentialData(task, responderVault));
      if (stored?.[TaskClaim.Code]?.[0] !== 'triage') return false;
      const claims = Object.fromEntries(Object.entries(stored)
        .filter(([, values]) => values.length === 1).map(([name, [value]]) => [name, value]));
      try {
        const incident = readEmergencyTriageTask({
          entryId: taskId, resourceType: 'Task', reference: `Task/${taskId}`, claims,
        });
        return (incident.status === 'accepted' || incident.status === 'in-progress')
          && incident.subjectReference === card.patientReference && incident.ownerReference === ownerReference;
      } catch {
        return false;
      }
    };
    let assignedTaskId = incidentId;
    if (assignedTaskId === undefined) {
      const selector = { [TaskClaim.Code]: ['triage'], [TaskClaim.For]: [card.patientReference], [TaskClaim.Owner]: [ownerReference] };
      const attributes = flatClaimsToIndexedAttributes(selector, new Set(Object.keys(selector)))
        .map(attribute => ({ ...attribute, type: 'string' }));
      const protectedFilters = await kmsService.protectAttributesNameAndValue(attributes, responderVault);
      const records = await vaultRepository.listContainersInSection<ConfidentialStorageDoc>(
        responderCollection, careCoordinationTriageStorageSection,
      );
      for (const record of records) {
        if (!protectedFilters.every(filter => record.indexed?.attributes?.some(attribute =>
          attribute.name === filter.name && attribute.value === filter.value))) continue;
        if (!await matchesAssignedCase(record.id)) continue;
        if (assignedTaskId !== undefined) return deny();
        assignedTaskId = record.id;
      }
    }
    if (assignedTaskId === undefined) return deny();
    const taskId = assignedTaskId;
    const isCurrent = () => matchesAssignedCase(taskId);
    if (!await isCurrent()) return deny();
    return {
      scope: card.scope,
      assignment: { id: taskId, subject, active: true, audience: { organizationDid, jurisdiction, role: occupations[0].id } },
      isCurrent,
    };
  };
}
