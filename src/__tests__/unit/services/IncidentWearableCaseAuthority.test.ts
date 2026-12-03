// Flow contract: an active emergency Task authorizes only the assigned, registered responder for its exact patient; closing the Task or changing its owner denies access.
import { buildServiceRequestTriageTaskFlatEntry } from 'fhir-data-utils-ts/care-emergency-alert';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { resolveAssignedIncidentWearableCase } from '../../../services/IncidentWearableCaseAuthority';

const actorDid = `${safe.didWeb}:employee:responder`;
const clientId = 'synthetic-responder-client';
const assignmentId = safe.organizationScopedResources.departmentUuid;
const incidentId = 'synthetic-active-case';
const patientId = safe.resourceUuid;
const owner = `PractitionerRole/${assignmentId}`;
const scope = {
  tenantId: safe.tenantId, jurisdiction: 'CA-BC', sector: 'health-care', incidentId, subjectDid: `${safe.didWeb}:individual:patient`,
};
const base = buildServiceRequestTriageTaskFlatEntry({
  identifier: `urn:uuid:${safe.organizationScopedResources.serviceUuid}`,
  entryId: incidentId, serviceRequestReference: 'ServiceRequest/synthetic-request',
  subjectReference: `Patient/${patientId}`, requesterReference: `Patient/${patientId}`,
  ownerReference: owner, authoredAt: '2026-12-03T12:00:00Z',
});
const actor = {
  id: assignmentId, kind: 'professional', authorIdentifier: `urn:uuid:${assignmentId}`,
  actorDids: [actorDid], dcrClientIds: [clientId],
};

it('binds the exact active Task, patient, assignment and Professional installation', async () => {
  const assigned: typeof base.claims = { ...base.claims, [TaskClaim.Status]: 'in-progress' };
  const read = async (task = assigned, bindings = [actor], presenter = { actorDid, clientId }) =>
    resolveAssignedIncidentWearableCase({ ...scope, patientId, presenter }, {
      readTaskClaims: async () => task,
      readClinicalCreatorBindings: async () => bindings,
    });
  await expect(read()).resolves.toEqual({ responderDid: actorDid });
  await expect(read({ ...assigned, [TaskClaim.Status]: 'completed' })).resolves.toBeUndefined();
  await expect(read({ ...assigned, [TaskClaim.Owner]: 'Group/unassigned' })).resolves.toBeUndefined();
  await expect(read({ ...assigned, [TaskClaim.For]: 'Patient/other' })).resolves.toBeUndefined();
  await expect(read(assigned, [actor], { actorDid, clientId: 'other-client' })).resolves.toBeUndefined();
});
