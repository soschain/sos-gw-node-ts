// Flow contract: the gateway binds capture and read commands to verified principals, then acknowledges only authoritative service outcomes.
import { jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';
import { SignJWT, jwtVerify } from 'jose';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { buildVitalSignObservation } from 'fhir-data-utils-ts/vital-sign-observations';
import { createIncidentDeviceRouter, type IncidentDeviceHttpRuntime } from '../../routes/incident-device';

const tenant = { tenantId: example.tenantId, sector: 'health-care', jurisdiction: 'CA-BC' };
const path = `/${tenant.tenantId}/cds-${tenant.jurisdiction}/v1/${tenant.sector}/individual/org.hl7.fhir.api/Observation`;
const subjectDid = 'did:web:example.invalid:individual:subject';
const controller = 'did:web:example.invalid:controller';
const responder = 'did:web:example.invalid:responder';
const deviceId = 'synthetic-monitor';
const reading = buildVitalSignObservation({
  kind: 'heart-rate', entryId: 'synthetic-reading', status: 'preliminary', value: 76,
  measuredAt: '2026-12-03T12:00:10.000Z', subjectReference: `Patient/${example.resourceUuid}`, deviceReference: `Device/${deviceId}`,
});
const resource = {
  resourceType: 'Observation', id: reading.primary.entryId, meta: { claims: reading.primary.claims },
};
const capture = { subjectDid, deviceId, resource };
const lookup = { subjectDid, incidentId: 'synthetic-incident' };

async function fixture() {
  const key = new Uint8Array(32).fill(7);
  const token = (actorDid: string) => new SignJWT({ clientId: 'synthetic-client' })
    .setProtectedHeader({ alg: 'HS256' }).setSubject(actorDid).setAudience(example.didWeb)
    .setExpirationTime('5m').sign(key);
  const captureReading = jest.fn<IncidentDeviceHttpRuntime['capture']>().mockResolvedValue(undefined);
  const linkWearable = jest.fn<(selection: unknown, unit: unknown) => Promise<void>>().mockResolvedValue(undefined);
  const shareWearable = jest.fn<(selection: unknown, incident: string, requestId: string) => Promise<void>>().mockResolvedValue(undefined);
  const readLatest = jest.fn<IncidentDeviceHttpRuntime['latest']>().mockResolvedValue({ sourceId: 'regional-vault', observation: reading });
  const gateway = express();
  gateway.use(express.json());
  gateway.use(createIncidentDeviceRouter({
    async authenticate({ bearer, operation }) {
      const verified = await jwtVerify(bearer, key, { audience: example.didWeb, algorithms: ['HS256'] }).catch(() => undefined);
      const actorDid = verified?.payload.sub;
      if (!actorDid || (operation === 'latest' ? actorDid !== responder : actorDid !== controller)) return undefined;
      return { actorDid, clientId: String(verified.payload.clientId) };
    },
    capture: captureReading, latest: readLatest, withdraw: async () => undefined, link: linkWearable, share: shareWearable,
  }));
  return { app: request(gateway), token, captureReading, readLatest, linkWearable, shareWearable };
}

it('publishes flat claims as the signed controller and reads for the separately signed responder', async () => {
  const { app, token, captureReading, readLatest } = await fixture();
  await app.post(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(controller)}`)
    .send(capture).expect(204).expect('Cache-Control', 'no-store');
  expect(captureReading).toHaveBeenCalledWith({
    ...tenant, actorDid: controller, clientId: 'synthetic-client', subjectDid, deviceId,
  }, resource);

  const response = await app.post(`${path}/_incident-latest`).set('Authorization', `Bearer ${await token(responder)}`)
    .send(lookup).expect(200).expect('Cache-Control', 'no-store');
  expect(readLatest).toHaveBeenCalledWith({ ...tenant, ...lookup, responderDid: responder }, 'synthetic-client');
  expect(response.body).toEqual({ sourceId: 'regional-vault', resource });
});

it('links a wearable for the signed Personal controller and preserves its separate device identity', async () => {
  const { app, token, linkWearable } = await fixture();
  const registration = { subjectDid, deviceId: example.resourceUuid, label: 'Synthetic Bluetooth monitor' };
  await app.put(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(responder)}`)
    .send(registration).expect(403);
  await app.put(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(controller)}`)
    .send({ ...registration, bluetoothAddress: 'synthetic-private-link-identifier' }).expect(400);
  await app.put(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(controller)}`)
    .send(registration).expect(204);
  expect(linkWearable).toHaveBeenCalledTimes(1);
  expect(linkWearable).toHaveBeenCalledWith({ ...tenant, actorDid: controller, clientId: 'synthetic-client', subjectDid },
    { deviceId: registration.deviceId, label: registration.label });
});

it('requests sharing for the exact incident through the signed Personal controller', async () => {
  const { app, token, shareWearable } = await fixture();
  const selection = { subjectDid, deviceId: example.wearableUuid, incidentId: lookup.incidentId, requestId: example.resourceUuid };
  await app.patch(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(responder)}`)
    .send(selection).expect(403);
  await app.patch(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(controller)}`)
    .send(selection).expect(204);
  expect(shareWearable).toHaveBeenCalledTimes(1);
  expect(shareWearable).toHaveBeenCalledWith({
    ...tenant, actorDid: controller, clientId: 'synthetic-client', subjectDid, deviceId: selection.deviceId,
  }, lookup.incidentId, example.resourceUuid);
});

it('rejects a forged bearer, a substituted actor field and a direct native resource before dispatch', async () => {
  const { app, token, captureReading, readLatest } = await fixture();
  await app.post(`${path}/_incident-latest`).set('Authorization', 'Bearer unsigned-token').send(lookup).expect(403);
  await app.post(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(responder)}`).send(capture).expect(403);
  await app.post(`${path}/_incident-latest`).set('Authorization', `Bearer ${await token(responder)}`)
    .send({ ...lookup, responderDid: controller }).expect(400);
  await app.post(`${path}/_incident-capture`).set('Authorization', `Bearer ${await token(controller)}`)
    .send({ ...capture, resource: { resourceType: 'Observation', valueQuantity: { value: 76 } } }).expect(400);
  expect(captureReading).not.toHaveBeenCalled();
  expect(readLatest).not.toHaveBeenCalled();
});
