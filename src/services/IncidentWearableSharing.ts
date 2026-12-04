import type { IncidentDeviceAuthority } from './IncidentDeviceAuthority';
import type { IncidentDeviceUploadScope } from './IncidentDeviceIngestService';
import type { IncidentDeviceReadScope } from './IncidentDeviceReadService';
import type { IncidentDevicePublisherDirectory } from './IncidentDevicePublisherDirectory';
import type { IncidentWearableLinkDirectory } from './IncidentWearableLinkDirectory';

type CaseSelection = Omit<IncidentDeviceReadScope, 'responderDid'> & { patientId: string };
type Dependencies = Readonly<{
  authority: Pick<IncidentDeviceAuthority, 'currentRevision' | 'resolveAuthorization' | 'replaceGrant' | 'revokeGrant'>;
  publishers: Pick<IncidentDevicePublisherDirectory, 'register'>;
  links: Pick<IncidentWearableLinkDirectory, 'resolve'>;
  sourceId: string;
  now?: () => number;
  resolveControllerPatient(scope: IncidentDeviceUploadScope): Promise<string | undefined>;
  resolveAssignedCase(scope: CaseSelection): Promise<Readonly<{ responderDid: string }> | undefined>;
}>;

const sharingLifetimeMs = 15 * 60_000;

/** Creates time-bounded sharing from the licensed controller, the index link and the currently assigned incident. */
export async function openIncidentWearableSharing(
  publication: IncidentDeviceUploadScope, incidentId: string, dependencies: Dependencies,
): Promise<boolean> {
  const { authority, links, publishers, sourceId } = dependencies;
  const patientId = await dependencies.resolveControllerPatient(publication);
  if (!patientId) return false;
  const { tenantId, jurisdiction, sector, subjectDid, deviceId } = publication;
  const link = await links.resolve(publication, deviceId);
  if (!link) return false;
  const caseScope = { tenantId, jurisdiction, sector, subjectDid, incidentId };
  const assigned = await dependencies.resolveAssignedCase({ ...caseScope, patientId });
  if (!assigned) return false;
  const scope = { ...caseScope, responderDid: assigned.responderDid };
  const priorRevision = await authority.currentRevision(scope);
  const current = await authority.resolveAuthorization(scope);
  if (current) {
    if (current.revision !== priorRevision || current.sourceId !== sourceId
      || current.access.deviceId !== deviceId || current.access.patientId !== patientId) return false;
    return publishers.register(publication, scope, current.revision);
  }

  const now = dependencies.now?.() ?? Date.now();
  const until = Math.min(now + sharingLifetimeMs, link.effectiveUntil ? Date.parse(link.effectiveUntil) : Infinity);
  if (!(until > now)) return false;
  const revision = await authority.replaceGrant(scope, priorRevision, {
    sourceId, patientId, deviceId, measuredSince: new Date(now).toISOString(), validUntil: new Date(until).toISOString(),
  });
  if (!revision) return false;
  let registered = false;
  try {
    registered = await publishers.register(publication, scope, revision);
    return registered;
  } finally {
    if (!registered) await authority.revokeGrant(scope, revision);
  }
}
