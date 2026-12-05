// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// 1. Authenticate a controller and a professional against one tenant.
// 2. Associate a registered device to the authorized patient.
// 3. Read the same persisted association as Professional and close it.
// 4. Read the updated list as Personal. A foreign or anonymous presenter cannot read or mutate the patient record.
// 5. Boot the ordinary Gateway with an operator inventory and require authentication on the mounted route.
import express from 'express';
import request from 'supertest';
import { SignJWT, jwtVerify } from 'jose';
import { DeviceUseStatementClaim } from 'fhir-data-utils-ts/claims';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE } from '../../api-examples/patient-device-association.examples';
import { createPatientDeviceAssociationRouter } from '../../routes/patient-device-association';
import { createPatientDeviceAssociationCommands } from '../../services/PatientDeviceAssociationCommands';
import { startServer } from '../../server';
import {
  PatientDeviceAssociationDirectory, type PatientDeviceAssociation,
} from '../../services/PatientDeviceAssociationDirectory';

it('shares one authorized device association across the two presenters at the HTTP boundary', async () => {
  const key = new Uint8Array(32).fill(7);
  const signed = (did: string) => new SignJWT({ client_id: example.resourceUuid })
    .setProtectedHeader({ alg: 'HS256' }).setIssuer(example.didWeb).setSubject(did)
    .setAudience(example.didWeb).setExpirationTime('5m').sign(key);
  const controller = `${example.didWeb}:controller`;
  const clinician = `${example.didWeb}:professional`;
  const body = PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE;
  const { subjectDid, deviceReference, associationId } = body;

  let state: readonly PatientDeviceAssociation[] = [];
  const directory = new PatientDeviceAssociationDirectory({
    async read() { return state; },
    async findActive() { return state; },
    async transact(_reference, apply) {
      const change = apply(state);
      state = change.state;
      return change.result;
    },
  }, () => new Date(example.organizationScopedResources.slotStart));
  const commands = createPatientDeviceAssociationCommands({
    async authorize(input) {
      const jwt = await jwtVerify(input.bearer, key, { issuer: example.didWeb, audience: example.didWeb, algorithms: ['HS256'] }).catch(() => undefined);
      const actorDid = jwt?.payload.sub;
      if (!actorDid || ![controller, clinician].includes(actorDid) || input.tenantId !== example.tenantId || input.subjectDid !== subjectDid) {
        return undefined;
      }
      return { ...input, actorDid, issuer: example.didWeb, vaultId: example.tenantId, clientId: example.resourceUuid, target: { kind: 'person', reference: subjectDid } };
    },
    async selectDirectory() { return directory; },
    async deviceIsAvailable(_presenter, candidate) { return candidate === deviceReference; },
  });
  const gateway = express();
  gateway.use(express.json());
  gateway.use(createPatientDeviceAssociationRouter(commands));
  const api = request(gateway);
  const path = `/${example.tenantId}/cds-CA-BC/v1/health-care/individual/org.hl7.fhir.api/DeviceUseStatement/_association`;
  const personalToken = await signed(controller);
  const professionalToken = await signed(clinician);
  await api.put(path).send(body).expect(401);
  await api.put(path).set('Authorization', `Bearer ${professionalToken}`).send({
    ...body, subjectDid: example.subjectCardProviders.animalIndexDid,
  }).expect(403);
  await api.put(path).set('Authorization', `Bearer ${personalToken}`).send({ ...body, actorDid: clinician }).expect(400);
  await api.put(path).set('Authorization', `Bearer ${personalToken}`).send(body).expect(200).expect('Cache-Control', 'no-store');

  const before = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${professionalToken}`).expect(200);
  expect(before.body.entry).toEqual([{ resource: {
    resourceType: 'DeviceUseStatement', id: associationId,
    meta: { claims: expect.objectContaining({
      [DeviceUseStatementClaim.Subject]: subjectDid, [DeviceUseStatementClaim.Status]: 'active',
    }) },
  } }]);
  await api.delete(path).set('Authorization', `Bearer ${professionalToken}`).send(body).expect(200);
  const after = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(after.body.entry).toEqual([]);

  const replacement = { ...body, associationId: example.organizationScopedResources.scheduleUuid };
  await api.put(path).set('Authorization', `Bearer ${professionalToken}`).send(replacement).expect(200);
  const associatedByProfessional = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(associatedByProfessional.body.entry[0].resource.id).toBe(replacement.associationId);
  await api.delete(path).set('Authorization', `Bearer ${personalToken}`).send(replacement).expect(200);

});

it('mounts the authenticated device routes during ordinary Gateway startup with configured inventory', async () => {
  const previous = process.env.PATIENT_DEVICE_CATALOG_JSON;
  const body = PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE;
  const path = `/${example.tenantId}/cds-CA-BC/v1/health-care/individual/org.hl7.fhir.api/DeviceUseStatement/_association`;
  process.env.PATIENT_DEVICE_CATALOG_JSON = JSON.stringify([{
    issuer: example.didWeb, reference: body.deviceReference, patientKinds: ['person'],
  }]);
  let runtime: Awaited<ReturnType<typeof startServer>> | undefined;
  try {
    runtime = await startServer({ listen: false });
    const api = request(runtime.app);
    await api.get(path).query({ subjectDid: body.subjectDid }).expect(401).expect('Cache-Control', 'no-store');
    await api.put(path).send(body).expect(401);
    await api.delete(path).send(body).expect(401);
  } finally {
    await runtime?.shutdown();
    if (previous === undefined) delete process.env.PATIENT_DEVICE_CATALOG_JSON;
    else process.env.PATIENT_DEVICE_CATALOG_JSON = previous;
  }
});
