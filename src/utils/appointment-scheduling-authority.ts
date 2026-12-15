import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from '../managers/ITenantsManager';
import { SCHEDULING_WORKFLOW_ACTION } from '../managers/ResearchStudyConsentManager';
import type { AppointmentReservationAuthority } from '../managers/SchedulingAppointmentReservation';
import { requireProfessionalOrganizationWorkflow } from './individual-registration-admission';
import { getTenantVaultId } from './tenant';

export type AppointmentRecipientSelector = Readonly<{ providerDid: string; locator: string }>;
export type AppointmentRecipientResolver = (input: { vaultId: string; subjectDid: string }) =>
  Promise<Readonly<{ kind: 'person' | 'animal'; reference: string }> | undefined>;

function denyScheduling(): never {
  throw new ManagerError('A verified organization scheduling authority is required.', IssueType.Forbidden);
}

/** Resolve authorization from the queued transport and the recipient's authoritative provider index. */
export async function requireAppointmentSchedulingAuthority(input: {
  job: JobRequest;
  recipient: AppointmentRecipientSelector;
  serviceReference: string;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantManager: ITenantsManager;
  resolveSubject: AppointmentRecipientResolver;
}): Promise<AppointmentReservationAuthority> {
  const { job, tenantManager, recipient } = input;
  if (job.section !== 'organization' || job.format !== 'org.hl7.fhir.api'
    || job.resourceType !== 'Appointment' || job.action !== '_reserve' || !job.tenantId || !job.sector) denyScheduling();
  const vaultId = getTenantVaultId(job.sector, job.tenantId);
  const jurisdiction = await tenantManager.getTenantJurisdiction(vaultId);
  const issuerDid = await tenantManager.getTenantDid(vaultId);
  if (!issuerDid || !jurisdiction || !await tenantManager.isTenantOperational(vaultId)
    || jurisdiction.toUpperCase() !== job.jurisdiction?.toUpperCase()) denyScheduling();
  await requireProfessionalOrganizationWorkflow({ ...input, capabilityFor: () => SCHEDULING_WORKFLOW_ACTION, deny: denyScheduling });

  const providerVault = await tenantManager.findTenantVaultIdByDid?.(recipient.providerDid);
  const subject = providerVault && await tenantManager.isTenantOperational(providerVault)
    && await tenantManager.getTenantDid(providerVault) === recipient.providerDid
    ? await input.resolveSubject({ vaultId: providerVault, subjectDid: recipient.locator }) : undefined;
  if (!subject) throw new ManagerError('The registered appointment recipient is unavailable.', IssueType.NotFound);
  return { vaultId, organizationReference: `Organization/${job.tenantId}`, serviceReference: input.serviceReference,
    subjectReference: subject.reference, requestedBy: 'centre', publication: { issuerDid, jurisdiction } };
}
