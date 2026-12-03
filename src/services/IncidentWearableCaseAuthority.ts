import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { readEmergencyTriageTask } from 'sos-sdk-core-ts/care-emergency-alert-orchestration';
import { buildPractitionerRoleReferenceFromAssignmentIdentifier } from 'sos-data-utils-ts/provenance';
import type { IncidentDeviceReadScope } from './IncidentDeviceReadService';

type CaseScope = Omit<IncidentDeviceReadScope, 'responderDid'>;
type Presenter = Readonly<{ actorDid: string; clientId: string }>;
type ClinicalCreator = Readonly<{
  kind: string;
  authorIdentifier: string;
  actorDids?: readonly string[];
  dcrClientIds?: readonly string[];
}>;
export type IncidentWearableCaseDependencies = Readonly<{
  readTaskClaims(scope: CaseScope): Promise<Parameters<typeof readEmergencyTriageTask>[0]['claims'] | undefined>;
  readClinicalCreatorBindings(scope: CaseScope): Promise<readonly ClinicalCreator[]>;
}>;

/** Matches the active triage Task and DCR-bound account to the canonical patient reference. */
export async function resolveAssignedIncidentWearableCase(
  scope: CaseScope & Readonly<{ patientId: string; presenter?: Presenter }>,
  dependencies: IncidentWearableCaseDependencies,
): Promise<Readonly<{ responderDid: string }> | undefined> {
  if (!/^[A-Za-z0-9.-]{1,64}$/u.test(scope.incidentId)) return undefined;
  const claims = await dependencies.readTaskClaims(scope);
  if (!claims) return undefined;
  if (claims[TaskClaim.Code] !== 'triage') return undefined;
  let incident: ReturnType<typeof readEmergencyTriageTask>;
  try {
    incident = readEmergencyTriageTask({
      resourceType: 'Task', entryId: scope.incidentId, reference: `Task/${scope.incidentId}`, claims,
    });
  } catch { return undefined; }
  if (!['accepted', 'in-progress'].includes(incident.status) || incident.subjectReference !== `Patient/${scope.patientId}`
    || !incident.ownerReference.startsWith('PractitionerRole/')) return undefined;

  const { presenter } = scope;
  const matching = (await dependencies.readClinicalCreatorBindings(scope)).filter(binding => {
    if (binding.kind !== 'professional') return false;
    try {
      if (buildPractitionerRoleReferenceFromAssignmentIdentifier(binding.authorIdentifier) !== incident.ownerReference) return false;
    } catch { return false; }
    return !presenter || Boolean(binding.actorDids?.includes(presenter.actorDid) && binding.dcrClientIds?.includes(presenter.clientId));
  });
  if (matching.length !== 1) return undefined;
  const actors = presenter ? [presenter.actorDid] : Array.from(new Set(matching[0].actorDids ?? []));
  if (actors.length !== 1 || !/^did:web:[^\s/?#]{1,1015}$/u.test(actors[0])) return undefined;
  return { responderDid: actors[0] };
}
