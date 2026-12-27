import { v5 as uuidv5 } from 'uuid';
import { ClaimConsent, ConditionClinicalStatuses, ConditionVerificationStatuses, ConsentDecisions, ConsentStatuses, FhirCodeSystems } from 'fhir-data-utils-ts';
import { CompositionAttesterModes, CompositionClaim, ConditionClaim, QuestionnaireResponseClaim } from 'fhir-data-utils-ts/claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import {
  decodeEmergencyDiagnosisSelection,
  decodeEmergencySupportAnswers,
  emergencyActiveDiagnosesPanel,
  getEmergencySupportQuestionnaire,
} from 'sos-data-utils-ts/emergency-questionnaire';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { FhirResourceTypeDataCollections } from 'sos-data-utils-ts/gateway-data-collections';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { emergencyPanelDraftCategory } from 'sos-sdk-core-ts/emergency-panel-request';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { getClaimValue, normalizeContextualizedClaims } from '../utils/claims';
import { extractTokenCode } from '../utils/fhir-data-utils';
import { getIndividualSectionId } from '../utils/individual-sections';
import {
  buildClaimsOnlyResource,
  claimsOnlyContent,
  flatClaimsToIndexedAttributes,
  readClaimsOnlyContent,
  requireClaimsOnlyResourceShape,
  type FlatClaims,
} from '../utils/fhir-flat-claims';

export const emergencyPanelResourceType = 'QuestionnaireResponse';
const sectionId = 'emergency-questionnaire-responses';
const approvedSectionId = 'approved-emergency-questionnaire-responses';
const editorSectionId = 'emergency-panel-draft-consents';
const indexedClaims = new Set([QuestionnaireResponseClaim.Questionnaire]);
const editorIndexedClaims = new Set([ClaimConsent.action, ClaimConsent.actorIdentifier]);
const activeDiagnosisStatuses: ReadonlySet<string> = new Set([
  ConditionClinicalStatuses.Active, ConditionClinicalStatuses.Relapse, ConditionClinicalStatuses.Recurrence,
]);

/** Issued by the authorization boundary for an exact card and its owning provider vault. */
export type EmergencyPanelScope = Readonly<{
  vaultId: string;
  collectionName: string;
  subject: string;
  panelCode: string;
  demoWorkspaceGeneration?: string;
  diagnosisEvidence?: ReadonlyMap<string, string>;
}>;

export function emergencyPanelResponseId(scope: EmergencyPanelScope): string {
  const address = [sectionId, scope.vaultId, scope.subject, scope.panelCode];
  if (scope.demoWorkspaceGeneration) address.push(scope.demoWorkspaceGeneration);
  return uuidv5(JSON.stringify(address), uuidv5.URL);
}

type EmergencyPanelProtection = Pick<IKmsService,
  'protectAttributesNameAndValue' | 'protectConfidentialData' | 'unprotectConfidentialData'>;

export class EmergencyPanelManager {
  constructor(private readonly repository: IVaultRepository, private readonly kms: EmergencyPanelProtection) {}

  async read(scope: EmergencyPanelScope) {
    const id = emergencyPanelResponseId(scope);
    const record = await this.repository.get<ConfidentialStorageDoc>(scope.collectionName, id, sectionId);
    return this.readDraftRecord(scope, id, record);
  }

  private async readDraftRecord(scope: EmergencyPanelScope, id: string, record: ConfidentialStorageDoc | undefined) {
    if (!record) return undefined;
    const claims = await this.readStoredClaims(scope, record);
    return { revision: record.sequence, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims) };
  }

  async setDraftEditor(scope: EmergencyPanelScope, editorDid: string, allowed: boolean) {
    getEmergencySupportQuestionnaire(scope.panelCode);
    const grant = draftEditorBinding(scope, editorDid);
    return this.repository.transactVaultDocuments<ConfidentialStorageDoc, {
      revision: number; resource: ReturnType<typeof buildClaimsOnlyResource>;
    }>(scope.collectionName, [grant.address], async transaction => {
      const current = transaction.read(grant.address);
      if (current) await this.readEditorGrant(scope, current);
      const revision = (current?.sequence ?? 0) + 1;
      const claims = {
        ...grant.claims,
        [ClaimConsent.status]: [allowed ? ConsentStatuses.Active : ConsentStatuses.Inactive],
        [ClaimConsent.decision]: [allowed ? ConsentDecisions.Permit : ConsentDecisions.Deny],
      };
      transaction.write(grant.address, await this.protect(scope, grant.address.documentId, revision, claims, editorIndexedClaims));
      return { revision, resource: buildClaimsOnlyResource('Consent', grant.address.documentId, claims) };
    });
  }

  async readAsEditor(scope: EmergencyPanelScope, editorDid: string) {
    const grant = draftEditorBinding(scope, editorDid);
    const address = { sectionId, documentId: emergencyPanelResponseId(scope) };
    return this.repository.transactVaultDocuments<ConfidentialStorageDoc, Awaited<ReturnType<EmergencyPanelManager['read']>>>(
      scope.collectionName, [address, grant.address], async transaction => {
        await this.requireDraftEditor(scope, grant, transaction.read(grant.address));
        return this.readDraftRecord(scope, address.documentId, transaction.read(address));
      },
    );
  }

  async saveAsEditor(scope: EmergencyPanelScope, editorDid: string, revision: number, resource: unknown) {
    return this.saveRevision(scope, revision, resource, draftEditorBinding(scope, editorDid));
  }

  private async requireDraftEditor(scope: EmergencyPanelScope, binding: ReturnType<typeof draftEditorBinding>,
    stored: ConfidentialStorageDoc | undefined) {
    const claims = stored && await this.readEditorGrant(scope, stored);
    if (!claims || claims[ClaimConsent.status]?.[0] !== ConsentStatuses.Active
      || claims[ClaimConsent.decision]?.[0] !== ConsentDecisions.Permit
      || Object.entries(binding.claims).some(([name, [value]]) => claims[name]?.length !== 1 || claims[name][0] !== value)) {
      throw new ManagerError('A current emergency draft editor grant is required.', IssueType.Forbidden);
    }
  }

  private async readEditorGrant(scope: EmergencyPanelScope, stored: ConfidentialStorageDoc) {
    const claims = readClaimsOnlyContent(await this.kms.unprotectConfidentialData<unknown>(stored, scope.vaultId));
    if (!claims) throw new ManagerError('Stored emergency draft grant requires an explicit migration.', IssueType.Invalid);
    return claims;
  }

  /** The caller must pass the revision from the current responder grant. */
  async readApproved(scope: EmergencyPanelScope, revision: number) {
    const id = emergencyPanelResponseId(scope);
    const address = approvedAddress(id, revision);
    const record = await this.repository.get<ConfidentialStorageDoc>(scope.collectionName, address.documentId, address.sectionId);
    if (!record) return undefined;
    if (record.sequence !== revision) throw new ManagerError('Approved panel revision is invalid.', IssueType.Invalid);
    const claims = await this.readStoredClaims(scope, record);
    const diagnoses = await this.requireCurrentDiagnoses(scope, claims);
    return { revision, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims), ...(diagnoses && { diagnoses }) };
  }

  async publish(scope: EmergencyPanelScope, revision: number) {
    const id = emergencyPanelResponseId(scope);
    const draftAddress = { sectionId, documentId: id };
    const snapshotAddress = approvedAddress(id, revision);
    await this.repository.transactVaultDocuments<ConfidentialStorageDoc, void>(scope.collectionName,
      [draftAddress, snapshotAddress], async transaction => {
        const draft = transaction.read(draftAddress);
        if (!draft || draft.sequence !== revision) {
          throw new ManagerError('Emergency panel revision changed.', IssueType.Conflict);
        }
        const claims = await this.readStoredClaims(scope, draft);
        await this.requireCurrentDiagnoses(scope, claims);
        if (!transaction.read(snapshotAddress)) {
          transaction.write(snapshotAddress, await this.protect(scope, snapshotAddress.documentId, revision, claims));
        }
      });
  }

  async save(scope: EmergencyPanelScope, revision: number, resource: unknown) {
    return this.saveRevision(scope, revision, resource);
  }

  private async saveRevision(scope: EmergencyPanelScope, revision: number, resource: unknown,
    grant?: ReturnType<typeof draftEditorBinding>) {
    const id = emergencyPanelResponseId(scope);
    const address = { sectionId, documentId: id };
    return this.repository.transactVaultDocuments<ConfidentialStorageDoc, {
      revision: number;
      resource: ReturnType<typeof buildClaimsOnlyResource>;
    }>(scope.collectionName, grant ? [address, grant.address] : [address], async transaction => {
      if (grant) await this.requireDraftEditor(scope, grant, transaction.read(grant.address));
      requireClaimsOnlyResourceShape(resource, emergencyPanelResourceType, 'Emergency panel');
      if (resource.id !== id || !Number.isSafeInteger(revision) || revision < 0 || revision >= Number.MAX_SAFE_INTEGER) {
        throw new ManagerError('Emergency panel identifier or revision is invalid.', IssueType.Invalid);
      }
      const claims = readClaimsOnlyContent({ claims: resource.meta.claims });
      if (!claims) throw new ManagerError('Emergency panel flat claims are required.', IssueType.Invalid);
      validatePanelClaims(scope, claims);
      await this.requireCurrentDiagnoses(scope, claims);
      const current = transaction.read(address);
      if (current) await this.readStoredClaims(scope, current);
      if ((current?.sequence ?? 0) !== revision) {
        throw new ManagerError('Emergency panel revision changed.', IssueType.Conflict);
      }
      const nextRevision = revision + 1;
      transaction.write(address, await this.protect(scope, id, nextRevision, claims));
      return { revision: nextRevision, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims) };
    });
  }

  private async protect(scope: EmergencyPanelScope, id: string, revision: number, claims: FlatClaims, indexed: ReadonlySet<string> = indexedClaims) {
    const attributes = flatClaimsToIndexedAttributes(claims, indexed).map(attribute => ({ ...attribute, type: 'string' }));
    const protectedAttributes = await this.kms.protectAttributesNameAndValue(attributes, scope.vaultId);
    return this.kms.protectConfidentialData({
      id,
      status: EntityLifecycleStatus.Active,
      sequence: revision,
      content: claimsOnlyContent(claims),
      indexed: { attributes: protectedAttributes },
    }, scope.vaultId);
  }

  private async readStoredClaims(scope: EmergencyPanelScope, record: ConfidentialStorageDoc) {
    const content = await this.kms.unprotectConfidentialData<unknown>(record, scope.vaultId);
    const claims = readClaimsOnlyContent(content);
    if (!claims || !Number.isSafeInteger(record.sequence) || record.sequence < 1) {
      throw new ManagerError('Stored emergency panel requires an explicit migration.', IssueType.Invalid);
    }
    validatePanelClaims(scope, claims);
    return claims;
  }

  private async requireCurrentDiagnoses(scope: EmergencyPanelScope, claims: FlatClaims) {
    if (scope.panelCode !== emergencyActiveDiagnosesPanel.code) return;
    const references = decodeEmergencyDiagnosisSelection(scope.subject, scalarClaims(claims));
    const conditionSection = getIndividualSectionId(scope.subject, FhirResourceTypeDataCollections.Condition);
    const diagnoses = [];
    for (const reference of references) {
      const id = reference.slice('Condition/'.length);
      if (scope.demoWorkspaceGeneration) {
        const code = scope.diagnosisEvidence?.get(reference);
        if (!code) throw new ManagerError('Active diagnoses must reference a confirmed clinical record on the selected card.', IssueType.Forbidden);
        diagnoses.push(buildClaimsOnlyResource('Condition', id, { [ConditionClaim.Code]: [code] }));
        continue;
      }
      const record = await this.repository.get(scope.vaultId, id, conditionSection);
      const condition = record && normalizeContextualizedClaims(record);
      const read = (key: string) => String(condition ? getClaimValue(condition, key) ?? '' : '');
      const modes = read(CompositionClaim.AttesterMode).split(',');
      const attesters = read(CompositionClaim.Attester).split(',');
      const professionalAttestation = modes.some((mode, index) => mode.trim() === CompositionAttesterModes.Professional && attesters[index]?.trim());
      const code = read(ConditionClaim.Code);
      if (!condition || read(ConditionClaim.Subject) !== scope.subject || !code
        || extractTokenCode(read(ConditionClaim.VerificationStatus)) !== ConditionVerificationStatuses.Confirmed
        || !activeDiagnosisStatuses.has(extractTokenCode(read(ConditionClaim.ClinicalStatus))) || !professionalAttestation) {
        throw new ManagerError('Active diagnoses must reference a confirmed clinical record on the selected card.', IssueType.Forbidden);
      }
      diagnoses.push(buildClaimsOnlyResource('Condition', id, { [ConditionClaim.Code]: [code] }));
    }
    return diagnoses;
  }
}

function draftEditorBinding(scope: EmergencyPanelScope, editorDid: string) {
  if (!/^did:web:[^\s/?#]{1,512}$/u.test(editorDid)) {
    throw new ManagerError('Emergency draft editor DID is invalid.', IssueType.Invalid);
  }
  const panelId = emergencyPanelResponseId(scope);
  const documentId = uuidv5(JSON.stringify([editorSectionId, panelId, editorDid]), uuidv5.URL);
  return {
    address: { sectionId: editorSectionId, documentId },
    claims: {
      [ClaimConsent.identifier]: [`urn:uuid:${documentId}`],
      [ClaimConsent.subject]: [scope.subject],
      [ClaimConsent.action]: [`${FhirCodeSystems.Loinc}|${scope.panelCode}`],
      [ClaimConsent.actorIdentifier]: [editorDid],
      [ClaimConsent.category]: [emergencyPanelDraftCategory],
      [ClaimConsent.resourceType]: [emergencyPanelResourceType],
      [ClaimConsent.sourceReference]: [`${emergencyPanelResourceType}/${panelId}`],
    },
  };
}

function approvedAddress(id: string, revision: number) {
  if (!Number.isSafeInteger(revision) || revision < 1) {
    throw new ManagerError('Approved panel revision is invalid.', IssueType.Invalid);
  }
  return { sectionId: approvedSectionId, documentId: uuidv5(JSON.stringify([id, revision]), uuidv5.URL) };
}

function validatePanelClaims(scope: EmergencyPanelScope, claims: FlatClaims) {
  const flattened = scalarClaims(claims);
  try {
    if (scope.panelCode === emergencyActiveDiagnosesPanel.code) {
      decodeEmergencyDiagnosisSelection(scope.subject, flattened);
    } else {
      decodeEmergencySupportAnswers(scope.panelCode, scope.subject, flattened);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'emergency_support_invalid';
    throw new ManagerError(message, IssueType.Invalid);
  }
}

function scalarClaims(claims: FlatClaims) {
  const entries = Object.entries(claims);
  if (entries.some(([, values]) => values.length !== 1)) {
    throw new ManagerError('Emergency panel claims must have one value per indexed path.', IssueType.Invalid);
  }
  return Object.fromEntries(entries.map(([name, [value]]) => [name, value]));
}
