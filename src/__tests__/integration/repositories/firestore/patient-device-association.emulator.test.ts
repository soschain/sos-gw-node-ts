// Flow contract: (1) connect two clients to a loopback-only Firestore emulator with a synthetic project;
// (2) race two already-authorized patients for one provider's device; (3) retrieve the winner through
// the protected patient index using a fresh adapter; (4) disassociate and verify the closed window;
// (5) race retries of a composite reading and recover one encrypted Observation from a fresh adapter.
// (6) race correction and capture retry from separate clients; the correction remains indexed as an audit decision and never resurrects the reading.
// The test uses only its own collection and exercises storage after authorization.
import { createHmac, randomUUID } from 'node:crypto';
import { jest } from '@jest/globals';
import { deleteApp, initializeApp, type App } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';
import { IssueType, buildFlatClaimResourceEntry } from 'fhir-data-utils-ts';
import { normalizeVitalSignDeviceBatch, ObservationClaim, projectVitalSignObservationR4 } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { createPatientDeviceAssociationFirestoreRecords } from '../../../../adapters/patient-device-association-records';
import { PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';
import { createPatientDeviceAssociationVault } from '../../../../services/PatientDeviceAssociationVault';
import { patientDeviceObservationSection, readPatientDeviceObservations, recordPatientDeviceObservation, withdrawPatientDeviceObservations } from '../../../../services/PatientDeviceObservationVault';
import { getIndividualSectionId } from '../../../../utils/individual-sections';

jest.setTimeout(30_000);
const host = process.env.FIRESTORE_EMULATOR_HOST ?? '';
const projectId = process.env.PATIENT_DEVICE_EMULATOR_PROJECT_ID ?? '';
if (process.env.NODE_ENV !== 'test' || !/^127\.0\.0\.1:[1-9][0-9]{1,4}$/.test(host)
  || !/^demo-[a-z0-9][a-z0-9-]{3,55}$/.test(projectId)) {
  throw new Error('Patient device persistence tests require a loopback Firestore emulator and a synthetic project.');
}

const collection = `patient_devices_${randomUUID()}`;
const applications: App[] = [];
function connect(): Firestore {
  const app = initializeApp({ projectId }, randomUUID());
  applications.push(app);
  return getFirestore(app);
}

it('shares a device handover and an encrypted composite reading across Firestore clients', async () => {
  const first = connect();
  const sealed = new Map<string, unknown>();
  const hash = (value: string, scope: string) => createHmac('sha256', scope).update(value).digest('base64url');
  const start = Date.parse(example.organizationScopedResources.slotStart);
  let now = start;
  const protection: Parameters<typeof createPatientDeviceAssociationVault>[1] = {
    vaultId: example.tenantId,
    kms: {
      getHmacBase64Url: async (value, scope) => hash(value, scope),
      protectAttributesNameAndValue: async (values, scope) => values.map(({ name, value }) => ({
        name: hash(name, scope), value: hash(String(value), scope),
      })),
      async protectConfidentialData({ content, ...record }, scope) {
        const ciphertext = hash(JSON.stringify(content), scope);
        sealed.set(ciphertext, content);
        return { ...record, jwe: { ciphertext } };
      },
      async unprotectConfidentialData<T>(record: ConfidentialStorageDoc): Promise<T> {
        return sealed.get(String(record.jwe?.ciphertext)) as T;
      },
    },
  };
  const directory = (db: Firestore) => new PatientDeviceAssociationDirectory(createPatientDeviceAssociationVault(
    createPatientDeviceAssociationFirestoreRecords(db, collection), protection), () => new Date(now));

  try {
    const deviceReference = `urn:uuid:${example.wearableUuid}`;
    const person = { kind: 'person', reference: example.subjectCardProviders.humanIndexDid } as const;
    const animal = { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid } as const;
    const results = await Promise.allSettled([
      directory(first).associate({ deviceReference, id: example.resourceUuid, target: person }),
      directory(connect()).associate({ deviceReference, id: example.organizationScopedResources.serviceUuid, target: animal }),
    ]);
    expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
    expect(results.find(result => result.status === 'rejected')).toMatchObject({
      reason: { code: IssueType.Conflict },
    });
    const reader = connect();
    const winner = await directory(reader).associationAt(deviceReference, new Date(start).toISOString());
    if (!winner) throw new Error('Expected one persisted device association.');
    await expect(directory(reader).listActive(winner.target)).resolves.toEqual([winner]);
    await expect(directory(reader).listActive(winner.target.kind === 'person' ? animal : person)).resolves.toEqual([]);
    now += 1000;
    const closed = await directory(reader).disassociate(winner);
    const next = directory(connect());
    await expect(next.listActive(winner.target)).resolves.toEqual([]);
    await expect(next.associationAt(deviceReference, new Date(now).toISOString())).resolves.toBeUndefined();
    await expect(next.associationAt(deviceReference, new Date(start).toISOString())).resolves.toEqual(closed);

    const subjectReference = `Patient/${example.resourceUuid}`;
    const [observation] = normalizeVitalSignDeviceBatch({
      subjectReference, deviceReference: `Device/${example.wearableUuid}`,
      readings: [{ kind: 'blood-pressure', entryId: example.resourceUuid, measuredAt: new Date(start).toISOString(), systolic: 120, diastolic: 80 }],
    });
    const patientSection = getIndividualSectionId(winner.target.reference, patientDeviceObservationSection);
    const observations = (db: Firestore) => createPatientDeviceAssociationFirestoreRecords(db, collection, patientSection);
    await Promise.all([
      recordPatientDeviceObservation(observations(first), protection, observation),
      recordPatientDeviceObservation(observations(connect()), protection, observation),
    ]);
    const [index] = await protection.kms.protectAttributesNameAndValue([
      { name: ObservationClaim.Subject, value: subjectReference, type: 'string' },
    ], protection.vaultId);
    const matches = await observations(connect()).find(index);
    expect(matches).toHaveLength(1);
    const otherPatient = winner.target.kind === 'person' ? animal : person;
    await expect(createPatientDeviceAssociationFirestoreRecords(connect(), collection,
      getIndividualSectionId(otherPatient.reference, patientDeviceObservationSection)).find(index)).resolves.toEqual([]);
    await expect(createPatientDeviceAssociationFirestoreRecords(connect(), collection, patientDeviceObservationSection).find(index))
      .resolves.toEqual([]);
    expect(matches[0].content).toBeUndefined();
    const { claims } = await protection.kms.unprotectConfidentialData<{ claims: Record<string, string> }>(matches[0], protection.vaultId);
    expect(projectVitalSignObservationR4(buildFlatClaimResourceEntry({
      entryId: observation.primary.entryId, resourceType: observation.primary.resourceType, claims,
    }))).toEqual(projectVitalSignObservationR4(observation));
    const read = (device: string, after?: string) =>
      readPatientDeviceObservations(observations(connect()), protection, subjectReference, device, after);
    await expect(read(`Device/${example.wearableUuid}`)).resolves.toMatchObject({ observations: [{ meta: { claims } }] });
    await expect(read(`Device/${example.organizationScopedResources.serviceUuid}`)).resolves.toEqual({ observations: [], next: undefined });
    await expect(read(`Device/${example.wearableUuid}`, matches[0].id)).resolves.toEqual({ observations: [], next: undefined });
    const correction = {
      operationId: example.resourceUuid, subjectReference: winner.target.reference, deviceReference,
      reason: 'incorrect-patient' as const, observations: [{ id: matches[0].id.replaceAll('_', '.'), revision: 0 }],
    };
    const undo = () => withdrawPatientDeviceObservations(observations(connect()), protection, subjectReference,
      example.didWeb, correction, () => new Date(now));
    const [receipt, replay] = await Promise.all([undo(), undo(), recordPatientDeviceObservation(observations(reader), protection, observation)]);
    expect(replay).toEqual(receipt);
    expect(receipt.observations).toEqual([
      { id: correction.observations[0].id, previousRevision: 0, status: 'entered-in-error' },
    ]);
    await expect(read(`Device/${example.wearableUuid}`)).resolves.toEqual({ observations: [], next: undefined });
    await expect(observations(connect()).read(matches[0].id))
      .resolves.toMatchObject({ jwe: matches[0].jwe, status: 'entered-in-error', sequence: 1 });
  } finally {
    await first.recursiveDelete(first.collection(collection));
    await Promise.all(applications.map(app => deleteApp(app)));
  }
});
