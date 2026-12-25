import { CommunicationClaim, FhirCodeSystems, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { Format, HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { buildClaimsOnlyResource } from '../utils/fhir-flat-claims';
import { emergencyPanelResourceType, emergencyPanelResponseId, type EmergencyPanelManager, type EmergencyPanelScope } from './EmergencyPanelManager';

export const emergencyPanelBatchReference = `${emergencyPanelResourceType}/_batch`;

type PanelDraftAuthority = (job: JobRequest, panelCode: string) => Promise<EmergencyPanelScope | undefined>;
type PanelDraftStorage = Pick<EmergencyPanelManager, 'save' | 'read'>;

export async function processEmergencyPanelCommunication(
  job: JobRequest,
  claims: Readonly<Record<string, string>>,
  storage: PanelDraftStorage,
  authorize: PanelDraftAuthority,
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
