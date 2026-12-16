import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from '../managers/ITenantsManager';
import { SCHEDULING_WORKFLOW_ACTION } from '../managers/ResearchStudyConsentManager';
import { OrganizationWorkflowCapabilities } from 'sos-data-utils-ts/organization-workflow-access';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { computeJwkThumbprint, toBaseJwk } from '../gdc-backend-utils-node/jwk-thumbprint';
import { individualMemberAssurance, loadRegisteredIndividualMemberAuthority, registeredIndividualControllerMethods } from '../services/registered-individual-member-authority';
import { normalizeConsentActorRole } from './consent';
import type { AppointmentAvailabilityRequest } from '../shared/appointment-reservation-contract';
import type { SchedulingAppointmentReservation } from '../managers/SchedulingAppointmentReservation';
import type { AppointmentCentreReplyAuthority, AppointmentInboxAuthority, AppointmentOfferReplyAuthority, AppointmentReplacementAuthority, AppointmentReservationAuthority } from '../managers/SchedulingAppointmentReservation';
import { requireProfessionalOrganizationWorkflow, type RegisteredDidcommTransportEvidence } from './individual-registration-admission';
import { isVerifiedJobActorTenantController } from './authenticated-job-actor';
import { getTenantVaultId } from './tenant';

export type AppointmentRecipientSelector = Readonly<{ providerDid: string; locator: string }>;
export type AppointmentRecipientResolver = (input: { vaultId: string; subjectDid: string; licensedId?: string }) =>
  Promise<Readonly<{ kind: 'person' | 'animal'; reference: string }> | undefined>;

function denyScheduling(): never {
  throw new ManagerError('A verified organization scheduling authority is required.', IssueType.Forbidden);
}

type CentreAuthorityInput = Readonly<{
  job: JobRequest;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantManager: ITenantsManager;
}>;

async function resolveRoutedAppointmentCentre(
  input: CentreAuthorityInput,
  action: '_reserve' | '_respond' | '_search' | '_batch',
  deny: () => never,
  catalog = false,
) {
  const { job, tenantManager } = input;
  const validResource = catalog
    ? job.format === 'org.schema' && (job.resourceType === 'Place' || job.resourceType === 'Service')
    : job.format === 'org.hl7.fhir.api' && job.resourceType === 'Appointment';
  if (job.section !== 'organization' || !validResource || job.action !== action || !job.tenantId || !job.sector) deny();
  const vaultId = getTenantVaultId(job.sector, job.tenantId);
  const jurisdiction = await tenantManager.getTenantJurisdiction(vaultId);
  const issuerDid = await tenantManager.getTenantDid(vaultId);
  if (!issuerDid || !jurisdiction || !await tenantManager.isTenantOperational(vaultId)
    || jurisdiction.toUpperCase() !== job.jurisdiction?.toUpperCase()) deny();
  return { vaultId, organizationReference: `Organization/${job.tenantId}`, issuerDid, jurisdiction };
}

async function requireCentreSchedulingAuthority(input: CentreAuthorityInput, action: '_reserve' | '_respond' | '_search') {
  const centre = await resolveRoutedAppointmentCentre(input, action, denyScheduling, action === '_search');
  await requireProfessionalOrganizationWorkflow({ ...input, capabilitiesFor: () => [SCHEDULING_WORKFLOW_ACTION], deny: denyScheduling });
  return centre;
}

/** Scope the regular calendar read and batch writes to the routed organization. */
export async function requireOrganizationAppointmentAuthority(input: CentreAuthorityInput): Promise<void> {
  const { job, tenantManager } = input;
  const deny = (): never => { throw new ManagerError('Current organization appointment authority is required.', IssueType.Forbidden); };
  const action = job.action;
  if (action !== '_search' && action !== '_batch') return deny();
  const { vaultId } = await resolveRoutedAppointmentCentre(input, action, deny);
  const document = await tenantManager.getDidDocument(vaultId);
  if (isVerifiedJobActorTenantController(job, document?.controller)) return;

  await requireProfessionalOrganizationWorkflow({
    ...input,
    capabilitiesFor: () => action === '_search'
      ? [OrganizationWorkflowCapabilities.AppointmentReadSearch, SCHEDULING_WORKFLOW_ACTION]
      : [SCHEDULING_WORKFLOW_ACTION],
    deny,
  });
}

export async function requirePublishedAppointmentDirectoryAuthority(input: CentreAuthorityInput) {
  const { vaultId, organizationReference, issuerDid, jurisdiction } = await requireCentreSchedulingAuthority(input, '_search');
  return { vaultId, organizationReference, publication: { issuerDid, jurisdiction } };
}

/** Resolve authorization from the queued transport and the recipient's authoritative provider index. */
export async function requireAppointmentSchedulingAuthority(input: CentreAuthorityInput & Readonly<{
  recipient: AppointmentRecipientSelector;
  serviceReference: string;
  resolveSubject: AppointmentRecipientResolver;
}>): Promise<AppointmentReservationAuthority> {
  const { tenantManager, recipient } = input;
  const { vaultId, organizationReference, issuerDid, jurisdiction } = await requireCentreSchedulingAuthority(input, '_reserve');
  const providerVault = await tenantManager.findTenantVaultIdByDid?.(recipient.providerDid);
  const subject = providerVault && await tenantManager.isTenantOperational(providerVault)
    && await tenantManager.getTenantDid(providerVault) === recipient.providerDid
    ? await input.resolveSubject({ vaultId: providerVault, subjectDid: recipient.locator }) : undefined;
  if (!providerVault || !subject) throw new ManagerError('The registered appointment recipient is unavailable.', IssueType.NotFound);
  return { vaultId, organizationReference, serviceReference: input.serviceReference,
    subjectReference: subject.reference, requestedBy: 'centre', recipientVaultId: providerVault, publication: { issuerDid, jurisdiction } };
}

/** Authorize cancellation using the centre's current scheduling workflow. */
export async function requireAppointmentCentreReplyAuthority(input: CentreAuthorityInput): Promise<AppointmentCentreReplyAuthority> {
  const { vaultId, organizationReference } = await requireCentreSchedulingAuthority(input, '_respond');
  return { vaultId, organizationReference, kind: 'centre' };
}

function denyReply(): never {
  throw new ManagerError('Current registered appointment recipient authority is required.', IssueType.Forbidden);
}

type AppointmentRecipientAuthorityInput = Readonly<{
  job: JobRequest;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantManager: Pick<ITenantsManager, 'getTenantDid' | 'getTenantJurisdiction' | 'isTenantOperational' | 'findTenantVaultIdByDid'>;
  resolveSubject: AppointmentRecipientResolver;
}>;

/** Resolve the exact individual licensed to the signed registered device. */
export async function requireAppointmentInboxAuthority(input: AppointmentRecipientAuthorityInput): Promise<AppointmentInboxAuthority> {
  const { job } = input;
  if (job.section !== 'individual' || job.format !== 'org.hl7.fhir.api'
    || job.resourceType !== 'Appointment' || !['_search', '_respond', '_reserve', '_availability', '_confirm-attendance'].includes(String(job.action))) return denyReply();
  return requireRegisteredAppointmentRecipient(input);
}

/** Managed Communications follow the exact card authority used by appointment readback. */
export async function readRegisteredAppointmentNotices(
  input: AppointmentRecipientAuthorityInput & Readonly<{
    subjectReference: string; reservations: Pick<SchedulingAppointmentReservation, 'listNoticesForRecipient'>;
  }>,
) {
  const { job } = input;
  if (job.section !== 'individual' || job.format !== 'org.hl7.fhir.api' || job.resourceType !== 'Communication' || job.action !== '_search') return [];
  const authority = await requireRegisteredAppointmentRecipient(input).catch(error => {
    if (error instanceof ManagerError && error.code === IssueType.Forbidden) return undefined;
    throw error;
  });
  return authority?.subjectReference === input.subjectReference ? input.reservations.listNoticesForRecipient(authority) : [];
}

/** Bind a Task read to the current registered card, including its verified printed alias. */
export async function requireRegisteredTaskSearchAuthority(
  input: AppointmentRecipientAuthorityInput & Readonly<{ subjectReference: string }>,
) {
  const { job, subjectReference, tenantManager } = input;
  const deny = (): never => { throw new ManagerError('Current registered Task subject authority is required.', IssueType.Forbidden); };
  if (job.section !== 'individual' || job.format !== 'org.hl7.fhir.api' || job.resourceType !== 'Task' || job.action !== '_search') return deny();
  const authority = await requireRegisteredAppointmentRecipient(input);
  if (authority.subjectReference !== subjectReference) {
    const alias = await input.resolveSubject({ vaultId: authority.vaultId, subjectDid: subjectReference });
    if (alias?.reference !== authority.subjectReference) return deny();
  }
  const providerDid = await tenantManager.getTenantDid(authority.vaultId);
  if (!providerDid || providerDid !== job.content?.aud) return deny();
  return { subjectReference, providerDid };
}

async function requireRegisteredAppointmentRecipient(input: AppointmentRecipientAuthorityInput): Promise<AppointmentInboxAuthority> {
  const { job, tenantManager } = input;
  if (!job.tenantId || !job.sector) return denyReply();
  const actor = job.content?.iss;
  const signedClientId = String((job.content as Record<string, unknown> | undefined)?.client_id ?? '');
  const transport = (job as JobRequest & { authenticatedTransport?: RegisteredDidcommTransportEvidence }).authenticatedTransport;
  const bearer = (job.content?.meta as { bearer?: { jwt?: { payload?: Record<string, unknown> } } } | undefined)?.bearer?.jwt?.payload;
  const homeVaultId = getTenantVaultId(job.sector, job.tenantId);
  const providerDid = await tenantManager.getTenantDid(homeVaultId);
  const jurisdiction = await tenantManager.getTenantJurisdiction(homeVaultId);
  if (!actor || transport?.kind !== 'registered-didcomm' || transport.actorDid !== actor || !transport.signingKeyId
    || !transport.signingKeyThumbprint || !signedClientId || transport.signedClientId !== signedClientId
    || !providerDid || job.content?.aud !== providerDid || !jurisdiction || jurisdiction.toUpperCase() !== job.jurisdiction?.toUpperCase()
    || !await tenantManager.isTenantOperational(homeVaultId)
    || bearer?.iss !== providerDid || bearer.sub !== actor || bearer.client_id !== signedClientId
    || bearer.acr !== individualMemberAssurance || !Array.isArray(bearer.amr)
    || !registeredIndividualControllerMethods.every(method => (bearer.amr as unknown[]).includes(method))
    || typeof bearer.exp !== 'number' || !Number.isFinite(bearer.exp) || bearer.exp <= Date.now() / 1000) return denyReply();

  const registered = await loadRegisteredIndividualMemberAuthority({
    holder: signedClientId, vaultId: homeVaultId, kmsService: input.kmsService, vaultRepository: input.vaultRepository,
  }).catch(() => undefined);
  if (!registered || registered.profile.actorDid !== actor
    || registered.role !== normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) return denyReply();
  const keys = registered.profile.jwks?.keys;
  const key = Array.isArray(keys) ? keys.find(candidate => candidate?.kid === transport.signingKeyId) : undefined;
  if (!key || await computeJwkThumbprint(toBaseJwk(key)) !== transport.signingKeyThumbprint) return denyReply();

  const { authorizedSubjectDid: subjectDid, subjectId: licensedId } = registered.licence;
  if (!subjectDid || !licensedId) return denyReply();
  const subject = await input.resolveSubject({ vaultId: homeVaultId, subjectDid, licensedId });
  if (!subject || subject.reference !== subjectDid || bearer.exp <= Date.now() / 1000) return denyReply();
  return { vaultId: homeVaultId, subjectReference: subject.reference };
}

/** Resolve the same-Gateway clinic after rechecking the individual controller. */
export async function requireAppointmentReplyAuthority(
  input: AppointmentRecipientAuthorityInput & Readonly<{ organizationDid: string }>,
): Promise<AppointmentOfferReplyAuthority> {
  const { job, organizationDid, tenantManager } = input;
  if (job.action !== '_respond') return denyReply();
  const recipient = await requireAppointmentInboxAuthority(input);
  return { ...await resolveAppointmentCentre(tenantManager, organizationDid), subjectReference: recipient.subjectReference };
}

export async function requireAppointmentAttendanceAuthority(
  input: AppointmentRecipientAuthorityInput & Readonly<{ organizationDid: string }>,
): Promise<AppointmentOfferReplyAuthority> {
  const { job, organizationDid, tenantManager } = input;
  if (job.action !== '_confirm-attendance') return denyReply();
  const recipient = await requireAppointmentInboxAuthority(input);
  return { ...await resolveAppointmentCentre(tenantManager, organizationDid), subjectReference: recipient.subjectReference };
}

/** Resolve the authorized donor and the locally registered owner of the offered service. */
export async function requireAppointmentDonorReservationAuthority(
  input: AppointmentRecipientAuthorityInput & Readonly<{ organizationDid: string; serviceReference: string }>,
): Promise<AppointmentReservationAuthority> {
  const { job, serviceReference } = input;
  if (job.action !== '_reserve') return denyReply();
  const { recipientVaultId, ...authority } = await requireAppointmentPublishedCentre(input);
  return { ...authority, serviceReference, requestedBy: 'subject', recipientVaultId };
}

export async function requireAppointmentAvailabilityAuthority(
  input: AppointmentRecipientAuthorityInput & Readonly<{ selection: AppointmentAvailabilityRequest }>,
): Promise<AppointmentReplacementAuthority> {
  const { job, selection, tenantManager } = input;
  if (job.action !== '_availability') return denyReply();
  if (!('directory' in selection)) {
    return requireAppointmentPublishedCentre({ ...input, organizationDid: selection.organizationDid });
  }

  const recipient = await requireAppointmentInboxAuthority(input);
  const { tenantId, jurisdiction, sector } = selection.directory;
  const vaultId = getTenantVaultId(sector, tenantId);
  const [issuerDid, currentJurisdiction, active] = await Promise.all([
    tenantManager.getTenantDid(vaultId), tenantManager.getTenantJurisdiction(vaultId), tenantManager.isTenantOperational(vaultId),
  ]);
  if (!active || !issuerDid || currentJurisdiction?.toUpperCase() !== jurisdiction
    || await tenantManager.findTenantVaultIdByDid?.(issuerDid) !== vaultId) return denyReply();
  return { vaultId, organizationReference: `Organization/${tenantId}`, subjectReference: recipient.subjectReference,
    publication: { issuerDid, jurisdiction } };
}

async function requireAppointmentPublishedCentre(
  input: AppointmentRecipientAuthorityInput & Readonly<{ organizationDid: string }>,
) {
  const { organizationDid, tenantManager } = input;
  const recipient = await requireAppointmentInboxAuthority(input);
  const centre = await resolveAppointmentCentre(tenantManager, organizationDid);
  const jurisdiction = await tenantManager.getTenantJurisdiction(centre.vaultId);
  if (!jurisdiction) return denyReply();
  return { ...centre, subjectReference: recipient.subjectReference, recipientVaultId: recipient.vaultId,
    publication: { issuerDid: organizationDid, jurisdiction } };
}

async function resolveAppointmentCentre(tenantManager: AppointmentRecipientAuthorityInput['tenantManager'], organizationDid: string) {
  const clinicVaultId = await tenantManager.findTenantVaultIdByDid?.(organizationDid);
  if (!clinicVaultId || await tenantManager.getTenantDid(clinicVaultId) !== organizationDid
    || !await tenantManager.isTenantOperational(clinicVaultId)) return denyReply();
  const separator = clinicVaultId.indexOf('_');
  if (separator <= 0 || separator === clinicVaultId.length - 1) return denyReply();

  return { vaultId: clinicVaultId, organizationReference: `Organization/${clinicVaultId.slice(separator + 1)}` };
}
