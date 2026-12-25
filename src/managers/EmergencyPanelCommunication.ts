import { ClaimConsent, CommunicationClaim, ConsentDecisions, FhirCodeSystems, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { Format, HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { buildClaimsOnlyResource, readClaimsOnlyContent, requireClaimsOnlyResourceShape } from '../utils/fhir-flat-claims';
import { emergencyPanelResourceType, emergencyPanelResponseId, type EmergencyPanelManager, type EmergencyPanelScope } from './EmergencyPanelManager';
import type { EmergencyPanelDisclosureManager } from './EmergencyPanelDisclosureManager';

export const emergencyPanelBatchReference = `${emergencyPanelResourceType}/_batch`;

type PanelDraftAuthority = (job: JobRequest, panelCode: string) => Promise<EmergencyPanelScope | undefined>;
type PanelDraftStorage = Pick<EmergencyPanelManager, 'save' | 'read'>;
type PanelDisclosure = Pick<EmergencyPanelDisclosureManager, 'approve' | 'withdraw'>;

export async function processEmergencyPanelCommunication(
  job: JobRequest,
  claims: Readonly<Record<string, string>>,
  storage: PanelDraftStorage,
  authorize: PanelDraftAuthority,
  disclosure?: PanelDisclosure,
) {
  if (job.section !== 'individual' || job.resourceType !== ResourceTypesFhirR4.Communication
    || job.action !== '_batch' || job.format !== Format.FHIR_API) {
    throw new ManagerError('Emergency panels require the protected individual Communication batch.', IssueType.Forbidden);
  }
  const topic = claims[CommunicationClaim.Topic];
  const panelCode = topic?.startsWith(`${FhirCodeSystems.Loinc}|`) ? topic.split('|')[1] : undefined;
  if (!panelCode || topic !== `${FhirCodeSystems.Loinc}|${panelCode}`
    || claims[CommunicationClaim.ContentReference] !== emergencyPanelBatchReference) {
    throw new ManagerError('An exact LOINC emergency panel is required.', IssueType.Invalid);
  }
  const scope = await authorize(job, panelCode);
  if (!scope || scope.panelCode !== panelCode || scope.subject !== claims[CommunicationClaim.Subject]) {
    throw new ManagerError('Current authority for the selected emergency card is required.', IssueType.Forbidden);
  }
  const entry = readCommand(claims);
  if (entry.request?.url === ResourceTypesFhirR4.Consent) {
    if (!disclosure) throw new ManagerError('Emergency panel consent is unavailable.', IssueType.NoStore);
    return processConsent(scope, entry, disclosure);
  }
  const resourceId = emergencyPanelResponseId(scope);
  const instance = `${emergencyPanelResourceType}/${resourceId}`;
  const request = entry.request;
  if (request?.method === HttpRequestMethods.Get && entry.resource === undefined && request.ifMatch === undefined
    && (request.url === instance || request.url === emergencyPanelResourceType)) {
    return await storage.read(scope) ?? { revision: 0, resource: buildClaimsOnlyResource(emergencyPanelResourceType, resourceId, {}) };
  }
  if (request?.url !== instance) {
    throw new ManagerError('The request does not address the selected card and panel.', IssueType.Invalid);
  }
  if (request.method === HttpRequestMethods.Put && entry.resource) {
    const revision = /^W\/"(0|[1-9][0-9]*)"$/u.exec(request.ifMatch ?? '')?.[1];
    if (revision !== undefined) return storage.save(scope, Number(revision), entry.resource);
  }
  throw new ManagerError('An emergency panel read or revision-bound write is required.', IssueType.Invalid);
}

type PanelBatchEntry = { request?: {url?: string; method?: string; ifMatch?: string}; resource?: unknown };

const consentCommandClaims: ReadonlySet<string> = new Set([
  ClaimConsent.subject, ClaimConsent.action, ClaimConsent.actorIdentifier, ClaimConsent.actorRole, ClaimConsent.decision,
]);

async function processConsent(scope: EmergencyPanelScope, entry: PanelBatchEntry, disclosure: PanelDisclosure) {
  const invalid = () => new ManagerError('An exact panel, recipient organization, role and jurisdiction are required.', IssueType.Invalid);
  if (entry.request?.method !== HttpRequestMethods.Put) throw invalid();
  requireClaimsOnlyResourceShape(entry.resource, ResourceTypesFhirR4.Consent, 'Emergency panel consent');
  const claims = readClaimsOnlyContent({ claims: entry.resource.meta.claims });
  if (!claims || Object.keys(claims).some(name => !consentCommandClaims.has(name))) throw invalid();
  const one = (name: ClaimConsent) => claims[name]?.length === 1 ? claims[name][0] : undefined;
  if (one(ClaimConsent.subject) !== scope.subject || one(ClaimConsent.action) !== `${FhirCodeSystems.Loinc}|${scope.panelCode}`) {
    throw invalid();
  }
  const recipient = claims[ClaimConsent.actorIdentifier] ?? [];
  const [organizationDid, place] = recipient;
  const jurisdiction = /^urn:iso:3166(-2)?:([A-Z]{2}(?:-[A-Z0-9]{1,3})?)$/u.exec(place ?? '');
  const occupation = Object.values(EmergencyProfessionalRoles).find(role => role.claim === one(ClaimConsent.actorRole));
  if (recipient.length !== 2 || !organizationDid || !jurisdiction || !occupation
    || Boolean(jurisdiction[1]) !== jurisdiction[2].includes('-')) throw invalid();
  const audience = { organizationDid, jurisdiction: jurisdiction[2], role: occupation.id };
  if (one(ClaimConsent.decision) === ConsentDecisions.Deny && entry.request.ifMatch === undefined) {
    return disclosure.withdraw(scope, audience);
  }
  const match = /^W\/"([1-9][0-9]*)"$/u.exec(entry.request.ifMatch ?? '');
  if (one(ClaimConsent.decision) === ConsentDecisions.Permit && match && Number.isSafeInteger(Number(match[1]))) {
    return disclosure.approve(scope, audience, Number(match[1]));
  }
  throw invalid();
}

function readCommand(claims: Readonly<Record<string, string>>): PanelBatchEntry {
  const encoded = claims[CommunicationClaim.ContentAttachmentData];
  if (claims[CommunicationClaim.ContentAttachmentType] !== 'application/fhir+json'
    || !encoded || encoded.length > 65_536) {
    throw new ManagerError('An inline emergency panel batch attachment is required.', IssueType.Invalid);
  }
  try {
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) throw new TypeError('Invalid Base64');
    const bundle = JSON.parse(bytes.toString('utf8'));
    const entry = Array.isArray(bundle?.data) && bundle.data[0];
    if (bundle?.resourceType === ResourceTypesFhirR4.Bundle && bundle.type === BundleTypes.batch
      && bundle.data?.length === 1 && entry && typeof entry === 'object' && !Array.isArray(entry)) return entry;
  } catch {
    // Report malformed data using the same operation error as an invalid batch shape.
  }
  throw new ManagerError('Exactly one emergency panel operation is required.', IssueType.Invalid);
}
