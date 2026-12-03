// Flow contract: the regional vault stores authorized device observations as encrypted claims and returns the latest reading for the exact device and subject.
import { createHmac } from 'node:crypto';
import { jest } from '@jest/globals';
import { buildVitalSignObservation, ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { IncidentDeviceReadService } from '../../../services/IncidentDeviceReadService';
import { IncidentDeviceVaultSource } from '../../../services/IncidentDeviceVaultSource';

const binding = { patientId: example.resourceUuid, deviceId: 'test-heart-rate-monitor' };
const start = '2026-12-03T12:00:00.000Z';
const at = (seconds: number) => new Date(Date.parse(start) + seconds * 1_000);
const observation = (entryId: string, seconds: number, value: number, target = binding) =>
  buildVitalSignObservation({
    kind: 'heart-rate', entryId, measuredAt: at(seconds).toISOString(), value, status: 'final',
    subjectReference: `Patient/${target.patientId}`, deviceReference: `Device/${target.deviceId}`,
  });

function fixture(initial = 65, vaultId: string = example.tenantId, repository = new VaultMemRepository()) {
  const contentByEnvelope = new Map<string, unknown>();
  const hmac = (value: string, scope: string) => createHmac('sha256', scope).update(value).digest('base64url');
  const protectConfidentialData = jest.fn(async ({ content, ...doc }: ConfidentialStorageDoc) => {
    const envelope = hmac(JSON.stringify(content), vaultId);
    contentByEnvelope.set(envelope, content);
    return { ...doc, jwe: { ciphertext: envelope } };
  });
  const clock = jest.fn(() => at(initial));
  const source = new IncidentDeviceVaultSource({
    repository, vaultId, clock,
    kms: {
      getHmacBase64Url: async (value: string, scope: string) => hmac(value, scope),
      protectConfidentialData,
      unprotectConfidentialData: async <T>(doc: ConfidentialStorageDoc): Promise<T> =>
        contentByEnvelope.get(doc.jwe?.ciphertext as string) as T,
    },
  });
  return { source, repository, clock, protectConfidentialData };
}

it('retains a newer sample after a replay and searches across the minute boundary', async () => {
  const { source, repository, protectConfidentialData } = fixture();
  const latest = observation('latest', 61, 74);
  const earlier = observation('earlier', 58, 71);
  await source.record(binding, earlier);
  await expect(source.readLatest({ ...binding, measuredSince: start })).resolves.toEqual(earlier);
  await source.record(binding, latest);
  await source.record(binding, earlier);
  await source.record(binding, latest);

  await expect(source.readLatest({ ...binding, measuredSince: start })).resolves.toEqual(latest);
  const stored = (await Promise.all((await repository.getAllSections(example.tenantId))
    .map(section => repository.getContainersInSection<ConfidentialStorageDoc>(example.tenantId, section)))).flat();
  expect(stored).toHaveLength(2);
  expect(stored.every(doc => !!doc.jwe && !doc.content)).toBe(true);
  expect(JSON.stringify(stored)).not.toContain(binding.deviceId);
  expect(protectConfidentialData.mock.calls[1]?.[0].content).toEqual({ claims: latest.primary.claims });
});

it('denies a sample from another device and filters by the grant measurement floor', async () => {
  const { source, repository } = fixture();
  const wrong = observation('wrong', 60, 70, { ...binding, deviceId: 'different-monitor' });
  await expect(source.record(binding, wrong)).rejects.toThrow('Invalid incident device observation');
  expect(await repository.getAllSections(example.tenantId)).toEqual([]);
  await source.record(binding, observation('captured', 60, 75));

  await expect(source.readLatest({ ...binding, measuredSince: at(61).toISOString() })).resolves.toBeUndefined();
  await expect(source.readLatest({ ...binding, deviceId: 'different-monitor', measuredSince: start })).resolves.toBeUndefined();
  const separateTenant = fixture(65, 'other-test-tenant', repository).source;
  await expect(separateTenant.readLatest({ ...binding, measuredSince: start })).resolves.toBeUndefined();
});

it('rejects future submissions and stops surfacing expired telemetry', async () => {
  const { source, clock } = fixture();
  await expect(source.record(binding, observation('future', 66, 70))).rejects.toThrow('Invalid incident device observation');
  const reading = observation('recent', 60, 73);
  await source.record(binding, reading);
  clock.mockReturnValue(at(181));
  await expect(source.readLatest({ ...binding, measuredSince: start })).resolves.toBeUndefined();
  expect(reading.primary.claims[ObservationClaim.Identifier]).toBe('recent');
});

it('delivers the point to the incident reader and withholds the same point after withdrawal', async () => {
  const { source, clock } = fixture();
  const reading = observation('live-capture', 64, 76);
  await source.record(binding, reading);

  const scope = {
    tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
    incidentId: 'synthetic-incident', responderDid: 'did:web:example.invalid:responder',
    subjectDid: 'did:web:example.invalid:individual:subject',
  };
  const sourceId = 'regional-vault';
  let shared = true;
  const authorizeAndRecordDisclosure = jest.fn(async () => shared);
  const reader = new IncidentDeviceReadService({
    clock, sources: new Map([[sourceId, source]]),
    resolveAuthorization: async request => shared ? {
      request, grantId: 'synthetic-grant', revision: 'v1', validUntil: at(100).toISOString(),
      sourceId, access: { ...binding, measuredSince: start, accessToken: 'test-custodian-token' },
    } : undefined,
    authorizeAndRecordDisclosure,
  });
  await expect(reader.readLatest(scope)).resolves.toEqual({ observation: reading, sourceId });
  shared = false;
  await expect(reader.readLatest(scope)).rejects.toThrow('Incident device read is not authorized');
  expect(authorizeAndRecordDisclosure).toHaveBeenCalledTimes(1);
});
