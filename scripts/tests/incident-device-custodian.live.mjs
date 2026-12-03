// Flow contract: an authorized incident read reaches a real loopback FHIR
// custodian; a withdrawal during retrieval prevents disclosure and audit.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { ObservationClaim, VitalSignsCodes, VitalSignsUnits } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';

const build = process.env.GW_INCIDENT_DEVICE_BUILD_ROOT || 'build';
const sdkEntry = process.env.SOS_LINKED_DEVICE_TEST_SDK_ENTRY;
const { IncidentDeviceReadService } = await import(pathToFileURL(resolve(build, 'services/IncidentDeviceReadService.js')));
const { LinkedDeviceHeartRateSource } = await import(sdkEntry
  ? pathToFileURL(resolve(sdkEntry)).href : 'sos-sdk-node-ts/linked-device-heart-rate');

test('uses the SDK custodian and denies release when the incident grant changes', async t => {
  const request = {
    tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
    incidentId: 'example-incident', responderDid: 'did:web:example.invalid:professional',
    subjectDid: 'did:web:example.invalid:individual:example',
  };
  const started = Date.now();
  const measuredAt = new Date(started - 5_000).toISOString();
  const access = {
    accessToken: 'isolated-device-token', patientId: example.resourceUuid, deviceId: 'synthetic-device',
    measuredSince: new Date(started - 30_000).toISOString(),
  };
  let revision = 'granted';
  let revokeDuringRead = false;
  let fetched = 0;
  const audit = [];
  const server = createServer((incoming, outgoing) => {
    fetched += 1;
    const query = new URL(incoming.url, 'http://127.0.0.1');
    if (incoming.headers.authorization !== `Bearer ${access.accessToken}`
      || query.searchParams.get('subject') !== `Patient/${access.patientId}`
      || query.searchParams.get('device') !== `Device/${access.deviceId}`) {
      return outgoing.writeHead(403).end();
    }
    if (revokeDuringRead) revision = 'withdrawn';
    outgoing.writeHead(200, { 'content-type': 'application/fhir+json' }).end(JSON.stringify({
      resourceType: 'Bundle', type: 'searchset', entry: [{ resource: {
        resourceType: 'Observation', id: 'synthetic-pulse', status: 'final',
        subject: { reference: `Patient/${access.patientId}` },
        device: { reference: `Device/${access.deviceId}` },
        effectiveDateTime: measuredAt,
        code: { coding: [VitalSignsCodes.HeartRate] },
        valueQuantity: { value: 78, system: VitalSignsUnits.BeatsPerMinute.system, code: VitalSignsUnits.BeatsPerMinute.code },
      } }],
    }));
  });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  t.after(() => new Promise(done => server.close(done)));
  const sourceId = 'synthetic-custodian';
  const source = new LinkedDeviceHeartRateSource({ fhirBaseUrl: `http://127.0.0.1:${server.address().port}/r4` });
  const service = new IncidentDeviceReadService({
    sources: new Map([[sourceId, source]]),
    async resolveAuthorization(scope) {
      if (scope.incidentId === request.incidentId && revision === 'granted') {
        return { request, grantId: 'test-device-read', revision, validUntil: new Date(started + 60_000).toISOString(),
          sourceId, access };
      }
    },
    async authorizeAndRecordDisclosure(entry) {
      if (entry.revision !== revision) return false;
      audit.push(entry);
      return true;
    },
  });

  const sample = await service.readLatest(request);
  assert.equal(sample.sourceId, sourceId);
  const claims = sample.observation.primary.claims;
  assert.equal(claims[ObservationClaim.EffectiveDateTime], measuredAt);
  assert.equal(claims[ObservationClaim.ValueQuantityNumber], '78');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].observationId, 'synthetic-pulse');
  assert.equal(Object.hasOwn(audit[0], 'accessToken'), false);
  assert.equal(Object.hasOwn(audit[0], 'observation'), false);

  revokeDuringRead = true;
  await assert.rejects(service.readLatest(request), /not authorized/u);
  assert.equal(fetched, 2);
  assert.equal(audit.length, 1);
  await assert.rejects(service.readLatest(request), /not authorized/u);
  assert.equal(fetched, 2);
});
