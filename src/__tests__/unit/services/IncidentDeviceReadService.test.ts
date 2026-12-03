// Flow contract: incident device reads require a current scoped grant before the
// provider request and an atomic authorization and audit decision before disclosure.
import { jest } from '@jest/globals';
import { buildVitalSignObservation } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { IncidentDeviceReadService } from '../../../services/IncidentDeviceReadService';

const request = Object.freeze({
  tenantId: example.tenantId,
  jurisdiction: 'CA-BC',
  sector: 'health-care',
  incidentId: 'synthetic-incident',
  responderDid: 'did:web:example.invalid:responder',
  subjectDid: 'did:web:example.invalid:individual:subject',
});
const grant = Object.freeze({
  request,
  grantId: 'synthetic-grant',
  revision: 'v1',
  validUntil: '2026-12-02T12:05:00Z',
  sourceId: 'configured-source',
  access: {
    accessToken: 'isolated-token',
    patientId: example.resourceUuid,
    deviceId: 'example-monitor',
    measuredSince: '2026-12-02T12:00:00Z',
  },
});
const observation = buildVitalSignObservation({
  entryId: 'heart-rate-1',
  subjectReference: `Patient/${grant.access.patientId}`,
  deviceReference: `Device/${grant.access.deviceId}`,
  kind: 'heart-rate',
  value: 76,
  status: 'final',
  measuredAt: '2026-12-02T12:00:15Z',
});

function fixture() {
  const readLatest = jest.fn<() => Promise<typeof observation | undefined>>().mockResolvedValue(observation);
  const resolveAuthorization = jest.fn<() => Promise<typeof grant | undefined>>().mockResolvedValue(grant);
  const authorizeAndRecordDisclosure = jest.fn<() => Promise<boolean>>().mockResolvedValue(true);
  const clock = jest.fn(() => new Date('2026-12-02T12:00:30Z'));
  const service = new IncidentDeviceReadService({
    resolveAuthorization,
    authorizeAndRecordDisclosure,
    sources: new Map([[grant.sourceId, { readLatest }]]),
    clock,
  });
  return { service, resolveAuthorization, authorizeAndRecordDisclosure, readLatest, clock };
}

it('reads from the linked source and discloses the observation after the current grant is audited', async () => {
  const { service, resolveAuthorization, authorizeAndRecordDisclosure, readLatest } = fixture();

  await expect(service.readLatest(request)).resolves.toEqual({ observation, sourceId: grant.sourceId });
  expect(resolveAuthorization).toHaveBeenCalledWith(request);
  expect(readLatest).toHaveBeenCalledWith(grant.access);
  expect(authorizeAndRecordDisclosure).toHaveBeenCalledWith({
    request,
    grantId: grant.grantId,
    revision: grant.revision,
    sourceId: grant.sourceId,
    observationId: observation.primary.entryId,
  });
});

it('stops before contacting any source when the grant is missing, stale, or bound to another incident party', async () => {
  const { service, resolveAuthorization, authorizeAndRecordDisclosure, readLatest } = fixture();
  resolveAuthorization.mockResolvedValueOnce(undefined);
  await expect(service.readLatest(request)).rejects.toThrow('Incident device read is not authorized.');
  const mismatches = [
    { ...grant, validUntil: '2026-12-02T12:00:29Z' },
    { ...grant, request: { ...request, incidentId: 'other-incident' } },
    { ...grant, request: { ...request, responderDid: 'did:web:example.invalid:other-responder' } },
    { ...grant, request: { ...request, subjectDid: 'did:web:example.invalid:individual:other' } },
    { ...grant, request: { ...request, tenantId: 'other-tenant' } },
    { ...grant, sourceId: 'unregistered-source' },
  ];
  for (const choice of mismatches) {
    resolveAuthorization.mockResolvedValueOnce(choice as typeof grant);
    await expect(service.readLatest(request)).rejects.toThrow('Incident device read is not authorized.');
  }
  expect(readLatest).not.toHaveBeenCalled();
  expect(authorizeAndRecordDisclosure).not.toHaveBeenCalled();
});

it('withholds results after revocation or reassignment during retrieval and on audit failure', async () => {
  const { service, authorizeAndRecordDisclosure, readLatest, clock } = fixture();
  authorizeAndRecordDisclosure.mockResolvedValueOnce(false);
  await expect(service.readLatest(request)).rejects.toThrow('Incident device read is not authorized.');
  authorizeAndRecordDisclosure.mockRejectedValueOnce(new Error('Audit unavailable'));
  await expect(service.readLatest(request)).rejects.toThrow('Audit unavailable');
  readLatest.mockImplementationOnce(async () => {
    clock.mockReturnValueOnce(new Date(grant.validUntil));
    return observation;
  });
  await expect(service.readLatest(request)).rejects.toThrow('Incident device read is not authorized.');
  expect(authorizeAndRecordDisclosure).toHaveBeenCalledTimes(2);
});

it('rejects a substituted observation and returns no value when the source has no measurement', async () => {
  const { service, authorizeAndRecordDisclosure, readLatest } = fixture();
  readLatest.mockResolvedValueOnce(buildVitalSignObservation({
    entryId: 'foreign',
    kind: 'heart-rate',
    subjectReference: `Patient/${grant.access.patientId}`,
    deviceReference: 'Device/foreign',
    measuredAt: '2026-12-02T12:00:15Z',
    status: 'final',
    value: 78,
  }));
  await expect(service.readLatest(request)).rejects.toThrow('Invalid incident device observation.');
  readLatest.mockResolvedValueOnce(undefined);
  await expect(service.readLatest(request)).resolves.toBeUndefined();
  expect(authorizeAndRecordDisclosure).toHaveBeenCalledTimes(1);
  expect(authorizeAndRecordDisclosure).toHaveBeenCalledWith({
    request, grantId: grant.grantId, revision: grant.revision, sourceId: grant.sourceId,
  });
});
