// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// 1. Authenticate a controller and a professional against one tenant.
// 2. Associate a registered device to the authorized patient.
// 3. Read the same persisted association as Professional and close it.
// 4. Read the updated list as Personal. A foreign or anonymous presenter cannot read or mutate the patient record.
// 5. Boot the ordinary Gateway with an operator inventory, require authentication on the mounted route, and reject recording for an unregistered provider.
// 6. Show available units only to a presenter with association permission for the patient.
//    Once a unit is associated, its previous availability reveals no other patient.
// 7. Read observations through an authenticated, bounded route for the exact patient and device.
// 8. Keep a professional's device operations within their organization's inventory even with patient access.
// 9. Clinical authority can associate or stop its organization's equipment and cannot assign personal equipment.
// 10. Personal can manage its own equipment, including readback across presenters. It cannot end a clinic assignment after a catalogue change.
// 11. A remote grant requires a current clinic registration at each use. A denied removal leaves the committed assignment open.
import express from 'express';
import request from 'supertest';
import { SignJWT, jwtVerify } from 'jose';
import { DeviceClaim, DeviceUseStatementClaim } from 'fhir-data-utils-ts/claims';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE } from '../../api-examples/patient-device-association.examples';
import { createPatientDeviceAssociationRouter } from '../../routes/patient-device-association';
import { createPatientDeviceAssociationCommands } from '../../services/PatientDeviceAssociationCommands';
import { createPatientDeviceAssociationAuthorization } from '../../services/PatientDeviceAssociationAuthorization';
import { professionalAssurance } from '../../services/LedgerPresentationVerifier';
import { startServer } from '../../server';
import {
  EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory, type EquipmentAssignmentRecord, type PatientDeviceAssociation,
} from 'sos-sdk-core-ts/patient-device-association-directory';

it('shares one authorized device association across the two presenters at the HTTP boundary', async () => {
  const key = new Uint8Array(32).fill(7);
  const signed = (did: string, clinical = false) => new SignJWT({ client_id: example.resourceUuid, clinical })
    .setProtectedHeader({ alg: 'HS256' }).setIssuer(example.didWeb).setSubject(did)
    .setAudience(example.didWeb).setExpirationTime('5m').sign(key);
  const controller = `${example.didWeb}:controller`;
  const clinician = `${example.didWeb}:professional`;
  const clinic = `${example.didWeb}:clinic`;
  const foreignClinician = `${example.didWeb}:other-professional`;
  const otherClinic = `${example.didWeb}:other-clinic`;
  const readOnlyClinician = `${example.didWeb}:read-only-professional`;
  const body = PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE;
  const { subjectDid, deviceReference, associationId } = body;
  const personalDevice = `urn:uuid:${example.resourceUuid}`;
  let registeredOwner: string | undefined = clinic;
  const remoteClinic = 'did:web:remote-clinic.example:clinic:cds-CA-BC:v1:health-care';
  const remoteClinician = buildOrganizationEmployeeDidWeb({ organizationDidWeb: remoteClinic,
    role: HealthcareActorRoles.MedicalDoctors, contactKind: 'phone', contact: example.phoneE164 });
  let remoteActive = true;
  let ownerAuthorityAvailable = false;
  let ownerRecords: readonly EquipmentAssignmentRecord[] = [];
  const reservationAuthority = new EquipmentAssignmentDirectory({
    read: async () => ownerRecords,
    transact: async (_reference, apply) => { ownerRecords = apply(ownerRecords); },
  });
  const authorizeRemote = createPatientDeviceAssociationAuthorization({
    resolveTenant: async route => route.tenantId === example.tenantId && route.sector === 'health-care' && route.jurisdiction === 'CA-BC'
      ? { vaultId: example.tenantId, issuer: example.didWeb } : undefined,
    verify: async bearer => (await jwtVerify(bearer, key, { issuer: example.didWeb, audience: example.didWeb, algorithms: ['HS256'] })).payload,
    verifyController: async () => undefined,
    verifyProfessional: async () => undefined,
    verifyRemoteProfessional: async evidence => remoteActive && evidence.clinicDid === remoteClinic && evidence.subjectDid === subjectDid
      ? { target: { kind: 'person', reference: subjectDid }, role: HealthcareActorRoles.MedicalDoctors } : undefined,
  });

  const devices = new Map<string, readonly PatientDeviceAssociation[]>();
  const directory = new PatientDeviceAssociationDirectory({
    async read(reference) { return devices.get(reference) ?? []; },
    async findActive() { return [...devices.values()].flat(); },
    async transact(reference, apply) {
      const change = apply(devices.get(reference) ?? []);
      devices.set(reference, change.state);
      return change.result;
    },
  }, () => new Date(example.organizationScopedResources.slotStart));
  const commands = createPatientDeviceAssociationCommands({
    async authorize(input) {
      const jwt = await jwtVerify(input.bearer, key, { issuer: example.didWeb, audience: example.didWeb, algorithms: ['HS256'] }).catch(() => undefined);
      if (jwt?.payload.workforce_clinic) return authorizeRemote(input);
      const actorDid = jwt?.payload.sub;
      if (!actorDid || ![controller, clinician, foreignClinician, readOnlyClinician].includes(actorDid)
        || (actorDid === readOnlyClinician && input.operation !== 'list')
        || input.tenantId !== example.tenantId || input.subjectDid !== subjectDid) {
        return undefined;
      }
      return { ...input, actorDid, issuer: example.didWeb, vaultId: example.tenantId, clientId: example.resourceUuid,
        ...(actorDid !== controller && { professionalOrganizationDid: actorDid === foreignClinician ? otherClinic : clinic }),
        ...(jwt?.payload.clinical === true && { organizationEquipmentOnly: true as const }),
        target: { kind: 'person', reference: subjectDid } };
    },
    async selectDirectory() { return directory; },
    async resolveEquipmentReservations(owner) {
      return ownerAuthorityAvailable && owner === remoteClinic ? reservationAuthority : undefined;
    },
    async listDevices() {
      const equipment = { reference: deviceReference, ownerOrganizationDid: registeredOwner };
      return [equipment, { reference: personalDevice }];
    },
  });
  const gateway = express();
  gateway.use(express.json());
  gateway.use(createPatientDeviceAssociationRouter(commands, async input => {
    if (input.subjectDid !== subjectDid || input.deviceReference !== deviceReference) throw new Error('Unexpected reading target.');
    return { observations: [], next: input.after ? undefined : associationId };
  }));
  const api = request(gateway);
  const path = `/${example.tenantId}/cds-CA-BC/v1/health-care/individual/org.hl7.fhir.api/DeviceUseStatement/_association`;
  const personalToken = await signed(controller);
  const professionalToken = await signed(clinician);
  const clinicalToken = await signed(clinician, true);
  const foreignProfessionalToken = await signed(foreignClinician);
  const readOnlyToken = await signed(readOnlyClinician);
  const available = { subjectDid, available: 'true' };
  await api.get(path).query({ ...available, available: 'false' }).set('Authorization', `Bearer ${professionalToken}`).expect(400);
  await api.get(path).query(available).set('Authorization', `Bearer ${readOnlyToken}`).expect(403);
  const choices = await api.get(path).query(available).set('Authorization', `Bearer ${professionalToken}`).expect(200);
  expect(choices.body.entry[0]).toEqual({ resource: {
    resourceType: 'Device', id: example.wearableUuid,
    meta: { claims: { [DeviceClaim.Identifier]: deviceReference, [DeviceClaim.Organization]: clinic } },
  } });
  const foreignAuthorization = `Bearer ${foreignProfessionalToken}`;
  const foreignChoices = await api.get(path).query(available).set('Authorization', foreignAuthorization).expect(200);
  expect(foreignChoices.body.entry.map(({ resource }: any) => resource.meta.claims[DeviceClaim.Identifier])).toEqual([personalDevice]);
  await api.put(path).set('Authorization', foreignAuthorization).send(body).expect(403);
  await api.put(path).send(body).expect(401);
  await api.put(path).set('Authorization', `Bearer ${professionalToken}`).send({
    ...body, subjectDid: example.subjectCardProviders.animalIndexDid,
  }).expect(403);
  await api.put(path).set('Authorization', `Bearer ${personalToken}`).send({ ...body, actorDid: clinician }).expect(400);
  const personalAuthorization = `Bearer ${personalToken}`;
  const personalChoices = await api.get(path).query(available).set('Authorization', personalAuthorization).expect(200);
  expect(personalChoices.body.entry.map(({ resource }: any) => resource.meta.claims[DeviceClaim.Identifier])).toEqual([personalDevice]);
  await api.put(path).set('Authorization', personalAuthorization).send(body).expect(403);
  await api.put(path).set('Authorization', `Bearer ${professionalToken}`).send(body).expect(200).expect('Cache-Control', 'no-store');
  const unavailable = await api.get(path).query(available).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(unavailable.body.entry.map(({ resource }: any) => resource.meta.claims[DeviceClaim.Identifier])).toEqual([personalDevice]);

  const before = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${professionalToken}`).expect(200);
  expect(before.body.entry).toEqual([{ resource: {
    resourceType: 'DeviceUseStatement', id: associationId,
    meta: { claims: expect.objectContaining({
      [DeviceUseStatementClaim.Subject]: subjectDid, [DeviceUseStatementClaim.Status]: 'active',
    }) },
  } }]);
  await api.delete(path).set('Authorization', foreignAuthorization).send(body).expect(403);
  await api.delete(path).set('Authorization', personalAuthorization).send(body).expect(403);
  registeredOwner = undefined;
  await api.delete(path).set('Authorization', personalAuthorization).send(body).expect(403);
  registeredOwner = clinic;
  await api.delete(path).set('Authorization', `Bearer ${professionalToken}`).send(body).expect(200);
  const freed = await api.get(path).query(available).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(freed.body.entry).toEqual(personalChoices.body.entry);
  const after = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(after.body.entry).toEqual([]);

  const replacement = { ...body, associationId: example.organizationScopedResources.scheduleUuid };
  const clinicalAuthorization = `Bearer ${clinicalToken}`;
  const clinicalChoices = await api.get(path).query(available).set('Authorization', clinicalAuthorization).expect(200);
  expect(clinicalChoices.body.entry).toEqual([choices.body.entry[0]]);
  await api.put(path).set('Authorization', clinicalAuthorization).send({ ...replacement, deviceReference: personalDevice }).expect(403);
  await api.put(path).set('Authorization', clinicalAuthorization).send(replacement).expect(200);
  const associatedByProfessional = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${personalToken}`).expect(200);
  expect(associatedByProfessional.body.entry[0].resource.id).toBe(replacement.associationId);
  await api.delete(path).set('Authorization', clinicalAuthorization).send(replacement).expect(200);
  const personalAssignment = { ...replacement, deviceReference: personalDevice };
  await api.put(path).set('Authorization', personalAuthorization).send(personalAssignment).expect(200);
  const sharedPersonal = await api.get(path).query({ subjectDid }).set('Authorization', `Bearer ${professionalToken}`).expect(200);
  expect(sharedPersonal.body.entry[0].resource.meta.claims[DeviceUseStatementClaim.Device]).toBe(personalDevice);
  await api.delete(path).set('Authorization', personalAuthorization).send(personalAssignment).expect(200);

  registeredOwner = remoteClinic;
  const remoteGrant = (verb: 'c' | 'u') => new SignJWT({ client_id: example.resourceUuid, workforce_clinic: remoteClinic,
    scope: `organization/DeviceUseStatement.${verb}?${new URLSearchParams({ subject: subjectDid })}`,
    purpose: HealthcareConsentPurposes.Treatment, acr: professionalAssurance, ledger_verified: true, vp_token: 'synthetic-professional-presentation' })
    .setProtectedHeader({ alg: 'HS256' }).setIssuer(example.didWeb).setSubject(remoteClinician)
    .setAudience(example.didWeb).setExpirationTime('5m').sign(key);
  const remotelyAssigned = { ...body, associationId: example.wearableUuid };
  const remoteAssignment = `Bearer ${await remoteGrant('c')}`;
  await api.put(path).set('Authorization', remoteAssignment).send(remotelyAssigned).expect(503);
  ownerAuthorityAvailable = true;
  await api.put(path).set('Authorization', remoteAssignment).send(remotelyAssigned).expect(200);
  const remoteRemoval = `Bearer ${await remoteGrant('u')}`;
  remoteActive = false;
  await api.delete(path).set('Authorization', remoteRemoval).send(remotelyAssigned).expect(403);
  const activeAfterDenial = await api.get(path).query({ subjectDid }).set('Authorization', personalAuthorization).expect(200);
  expect(activeAfterDenial.body.entry[0].resource.id).toBe(remotelyAssigned.associationId);
  remoteActive = true;
  await api.delete(path).set('Authorization', remoteRemoval).send(remotelyAssigned).expect(200);
  const afterRemoteRemoval = await api.get(path).query({ subjectDid }).set('Authorization', personalAuthorization).expect(200);
  expect(afterRemoteRemoval.body.entry).toEqual([]);

  const observationPath = path.replace('DeviceUseStatement/_association', 'Observation/_patient-device');
  const query = { subjectDid, deviceReference };
  await api.get(observationPath).query(query).expect(401);
  await api.get(observationPath).set('Authorization', `Bearer ${professionalToken}`).query({ ...query, after: '../' }).expect(400);
  const readingPage = await api.get(observationPath).set('Authorization', `Bearer ${professionalToken}`).query(query).expect(200);
  expect(readingPage.body).toMatchObject({ type: 'searchset', entry: [], link: [{ relation: 'next', url: expect.any(String) }] });
  const lastPage = await api.get(readingPage.body.link[0].url).set('Authorization', `Bearer ${professionalToken}`).expect(200);
  expect(lastPage.body.link).toBeUndefined();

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
    await api.get(path).query({ subjectDid: body.subjectDid, available: 'true' }).expect(401);
    await api.put(path).send(body).expect(401);
    await api.delete(path).send(body).expect(401);
    await api.get(path.replace('DeviceUseStatement/_association', 'Observation/_patient-device'))
      .query({ subjectDid: body.subjectDid, deviceReference: body.deviceReference }).expect(401).expect('Cache-Control', 'no-store');
    expect(runtime.recordPatientDeviceReading).toBeDefined();
    await expect(runtime.recordPatientDeviceReading!({
      issuer: example.didWeb, tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
      reference: body.deviceReference, permittedKinds: ['temperature'],
    }, {
      entryId: example.resourceUuid, kind: 'temperature', measuredAt: example.organizationScopedResources.slotStart, value: 38,
    })).rejects.toThrow(/not authorized for this provider/i);
  } finally {
    await runtime?.shutdown();
    if (previous === undefined) delete process.env.PATIENT_DEVICE_CATALOG_JSON;
    else process.env.PATIENT_DEVICE_CATALOG_JSON = previous;
  }
});
