// Flow contract: an authenticated device upload stores only the authorized Observation for its exact personal profile and device binding.
import { jest } from '@jest/globals';
import { buildVitalSignObservation } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { IncidentDeviceIngestService, type IncidentDeviceUploadGrant } from '../../../services/IncidentDeviceIngestService';

const scope = {
  tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
  actorDid: 'did:web:example.invalid:controller', clientId: 'synthetic-registered-client',
  subjectDid: 'did:web:example.invalid:individual:subject', deviceId: 'synthetic-linked-monitor',
} as const;
const measuredAt = '2026-12-03T12:00:10.000Z';
const validUntil = '2026-12-03T12:01:00.000Z';
const binding = { patientId: example.resourceUuid, deviceId: scope.deviceId };
const observation = buildVitalSignObservation({
  kind: 'heart-rate', entryId: 'synthetic-reading', status: 'preliminary', value: 76, measuredAt,
  subjectReference: `Patient/${binding.patientId}`, deviceReference: `Device/${binding.deviceId}`,
});
const resource = {
  resourceType: observation.primary.resourceType, id: observation.primary.entryId,
  meta: { claims: observation.primary.claims },
};

function fixture() {
  const record = jest.fn<IncidentDeviceUploadGrant['record']>().mockResolvedValue(undefined);
  const resolveAuthorization = jest.fn<() => Promise<IncidentDeviceUploadGrant | undefined>>().mockResolvedValue({
    scope, binding, startsAt: '2026-12-03T12:00:00.000Z', validUntil, record,
  });
  const clock = jest.fn(() => new Date('2026-12-03T12:00:20.000Z'));
  const service = new IncidentDeviceIngestService({ resolveAuthorization, clock });
  return { record, resolveAuthorization, clock, service };
}

it('normalizes authenticated claims into the source for the server-resolved card and device', async () => {
  const { service, record, resolveAuthorization } = fixture();
  await service.record(scope, resource);
  expect(resolveAuthorization).toHaveBeenCalledWith(scope);
  expect(record).toHaveBeenCalledWith(binding, observation);
});

it('denies binding substitution, stale sharing authority and malformed native payloads before storage', async () => {
  const { service, record, resolveAuthorization, clock } = fixture();
  await expect(service.record(scope, { ...resource, valueQuantity: { value: 80 } })).rejects.toThrow('Invalid incident device observation');
  resolveAuthorization.mockResolvedValueOnce(undefined);
  await expect(service.record(scope, resource)).rejects.toThrow('Incident device upload is not authorized');
  const grant = await resolveAuthorization();
  resolveAuthorization.mockResolvedValueOnce({ ...grant!, scope: { ...scope, clientId: 'different-client' } });
  await expect(service.record(scope, resource)).rejects.toThrow('Incident device upload is not authorized');
  clock.mockReturnValueOnce(new Date(validUntil));
  await expect(service.record(scope, resource)).rejects.toThrow('Incident device upload is not authorized');
  expect(record).not.toHaveBeenCalled();
});
