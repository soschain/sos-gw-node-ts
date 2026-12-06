// Flow contract: PostgreSQL commits assignments with their monitoring notices and imports device captures atomically. After restart, a fresh process decrypts the notices and retained captures, verifies isolation and completes an equipment handover.
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import pg from 'pg';
import { CompactEncrypt, compactDecrypt } from 'jose';
import { buildExampleConfidentialStorageDoc } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';
import { CommunicationClaim } from 'fhir-data-utils-ts/claims';
import { buildVitalSignObservation, ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';
import { createPatientDeviceAssociationPostgresRecords } from '../../build/adapters/patient-device-association-records.js';
import { PostgresVaultRepository } from '../../build/database/repositories/postgres/postgres.vault.repository.js';
import { ensurePostgresVaultSchema } from '../../build/database/repositories/postgres/postgres.schema.js';
import { createEquipmentAssignmentVault, createPatientDeviceAssociationVault, equipmentAssignmentReservationSection } from '../../build/services/PatientDeviceAssociationVault.js';
import { patientDeviceObservationSection, readPatientDeviceObservations, recordPatientDeviceObservationCollection } from '../../build/services/PatientDeviceObservationVault.js';
import { getIndividualSectionId } from '../../build/utils/individual-sections.js';

const [action, fixtureId] = process.argv.slice(2);
assert.ok(['write', 'read'].includes(action) && /^[a-f0-9]{32}$/u.test(fixtureId ?? ''), 'Select write or read and a unique 32-hex fixture identifier.');
assert.equal(process.env.POSTGRES_HOST, '127.0.0.1');
const schema = `device_probe_${fixtureId}`;
const poolOptions = {
  host: process.env.POSTGRES_HOST,
  port: Number(process.env.POSTGRES_PORT),
  user: process.env.POSTGRES_USER,
  password: process.env.POSTGRES_PASSWORD,
  database: process.env.POSTGRES_DB,
  connectionTimeoutMillis: 5000,
};
const primary = new pg.Pool(poolOptions);
const peer = new pg.Pool(poolOptions);
const openRecords = pool => createPatientDeviceAssociationPostgresRecords(new PostgresVaultRepository(pool, schema, schema), schema);
const records = openRecords(primary);
const concurrent = openRecords(peer);
const openReservations = pool => createPatientDeviceAssociationPostgresRecords(
  new PostgresVaultRepository(pool, schema, schema), schema, equipmentAssignmentReservationSection,
);
// The probe derives an isolated test key so both invocations can decrypt the same rows.
const fixtureKey = createHash('sha256').update(schema).digest();
const equipmentKms = {
  async getHmacBase64Url(value, scope) {
    return createHmac('sha256', fixtureKey).update(JSON.stringify([scope, value])).digest('base64url');
  },
  async protectAttributesNameAndValue(attributes, scope) {
    return Promise.all(attributes.map(async ({ name, value }) => ({
      name: await this.getHmacBase64Url(name, scope), value: await this.getHmacBase64Url(value, scope),
    })));
  },
  async protectConfidentialData({ content, ...row }) {
    const compact = await new CompactEncrypt(Buffer.from(JSON.stringify(content)))
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(fixtureKey);
    const [header, encryptedKey, iv, ciphertext, tag] = compact.split('.');
    return { ...row, jwe: { protected: header, encrypted_key: encryptedKey, iv, ciphertext, tag } };
  },
  async unprotectConfidentialData(row) {
    const { protected: header, encrypted_key: encryptedKey, iv, ciphertext, tag } = row.jwe;
    const { plaintext } = await compactDecrypt([header, encryptedKey, iv, ciphertext, tag].join('.'), fixtureKey);
    return JSON.parse(Buffer.from(plaintext).toString('utf8'));
  },
};
const equipmentVault = pool => createEquipmentAssignmentVault(openReservations(pool), { vaultId: schema, kms: equipmentKms });
const humanIndex = new EquipmentAssignmentDirectory(equipmentVault(primary));
const animalIndex = new EquipmentAssignmentDirectory(equipmentVault(peer));
const equipmentReference = 'urn:uuid:' + example.wearableUuid;
const assignments = [
  { indexDid: example.subjectCardProviders.humanIndexDid, associationId: example.resourceUuid },
  { indexDid: example.subjectCardProviders.animalIndexDid, associationId: example.organizationScopedResources.scheduleUuid },
];
const patient = { kind: 'person', reference: example.subjectCardProviders.humanIndexDid };
const clinicalAssignment = {
  id: example.organizationScopedResources.serviceUuid, target: patient, deviceReference: equipmentReference,
  ownerOrganizationDid: example.didWeb,
};
const monitoringStore = database => createPatientDeviceAssociationVault(database, { vaultId: schema, kms: equipmentKms });
const readMonitoring = async () => {
  const store = monitoringStore(concurrent);
  const { notices, next } = await store.findMonitoringNotices(patient.reference);
  assert.equal(next, undefined);
  assert.equal(notices.length, 2);
  assert.equal(new Set(notices.map(notice => notice.id)).size, 2);
  for (const notice of notices) {
    const { claims } = notice.meta;
    assert.equal(claims[CommunicationClaim.Subject], patient.reference);
    assert.equal(claims[CommunicationClaim.Sender], clinicalAssignment.ownerOrganizationDid);
    assert.equal(claims[CommunicationClaim.About], `DeviceUseStatement/${clinicalAssignment.id},Device/${example.wearableUuid}`);
    assert.equal(claims[CommunicationClaim.ContentAttachmentData], undefined);
  }
  assert.deepEqual(notices.map(notice => notice.meta.claims[CommunicationClaim.Sent]).sort(),
    [example.organizationScopedResources.slotStart, example.organizationScopedResources.slotEnd].map(value => new Date(value).toISOString()));
  assert.deepEqual((await store.findMonitoringNotices(example.subjectCardProviders.animalIndexDid)).notices, []);
};
const indexed = { attributes: buildExampleConfidentialStorageDoc().indexed.attributes.filter(attribute => !attribute.unique) };
const device = buildExampleConfidentialStorageDoc({ indexed });
const withdrawal = buildExampleConfidentialStorageDoc({ indexed, id: example.resourceUuid });
const rolledBack = buildExampleConfidentialStorageDoc({ indexed, id: example.wearableUuid });
const increment = async (current, write) => {
  assert.ok(current?.jwe);
  await write({ ...current, sequence: current.sequence + 1 });
};

const protection = { vaultId: schema, kms: equipmentKms };
const captureFixtures = [
  { indexDid: assignments[0].indexDid, patientReference: `Patient/${example.resourceUuid}` },
  { indexDid: assignments[1].indexDid, patientReference: `Patient/${example.wearableUuid}` },
];
const deviceReference = `Device/${example.wearableUuid}`;
const retainedReadings = [[example.resourceUuid, 37], [example.organizationScopedResources.scheduleUuid, 38]];
const rejectedId = example.wearableUuid;

function captureRecords(pool, { indexDid }) {
  const section = getIndividualSectionId(indexDid, patientDeviceObservationSection);
  return createPatientDeviceAssociationPostgresRecords(new PostgresVaultRepository(pool, schema, schema), schema, section);
}

function capture({ patientReference }, entryId, value) {
  return {
    ownerOrganizationDid: clinicalAssignment.ownerOrganizationDid,
    observation: buildVitalSignObservation({
      entryId, kind: 'temperature', measuredAt: example.organizationScopedResources.slotStart,
      status: 'final', subjectReference: patientReference, deviceReference, value,
    }),
  };
}

async function verifyCaptures(fixture) {
  const reader = captureRecords(peer, fixture);
  const owned = await readPatientDeviceObservations(reader, protection, fixture.patientReference, deviceReference,
    undefined, { ownerOrganizationDid: clinicalAssignment.ownerOrganizationDid });
  const observed = new Map(owned.observations.map(({ meta: { claims } }) =>
    [claims[ObservationClaim.Identifier], claims[ObservationClaim.ValueQuantityNumber]]));
  assert.equal(owned.observations.length, retainedReadings.length);
  assert.deepEqual(observed, new Map(retainedReadings.map(([id, value]) => [id, String(value)])));
  assert.ok(owned.observations.every(entry => entry.meta.claims[ObservationClaim.Device] === deviceReference));
  assert.deepEqual((await readPatientDeviceObservations(reader, protection, fixture.patientReference, deviceReference)).observations, []);
  const otherPatient = captureFixtures.find(candidate => candidate !== fixture).patientReference;
  assert.deepEqual((await readPatientDeviceObservations(reader, protection, otherPatient, deviceReference,
    undefined, { emergencyRead: true })).observations, []);
}

try {
  if (action === 'write') {
    await ensurePostgresVaultSchema(primary, schema);
    await records.transactRecords([device.id, withdrawal.id], transaction => transaction.commit([device, withdrawal]));
    await Promise.all([records.transact(device.id, increment), concurrent.transact(device.id, increment)]);

    const abort = new Error('Abort the fixture batch.');
    await assert.rejects(records.transactRecords([device.id, rolledBack.id], async transaction => {
      const current = await transaction.read(device.id);
      assert.equal(current.sequence, 2);
      await transaction.commit([{ ...current, sequence: 3 }, rolledBack]);
      throw abort;
    }), error => error === abort);
    const reservations = await Promise.allSettled([
      humanIndex.reserve(equipmentReference, assignments[0]),
      animalIndex.reserve(equipmentReference, assignments[1]),
    ]);
    assert.deepEqual(reservations.map(result => result.status).sort(), ['fulfilled', 'rejected']);
    assert.equal(reservations.find(result => result.status === 'rejected').reason.code, 'conflict');

    const rejectingStore = monitoringStore({
      ...records,
      transactRecords: (ids, operation) => records.transactRecords(ids, async transaction => {
        await operation(transaction);
        throw abort;
      }),
    });
    const startsAt = () => new Date(example.organizationScopedResources.slotStart);
    await assert.rejects(new PatientDeviceAssociationDirectory(rejectingStore, startsAt).associate(clinicalAssignment),
      error => error === abort);
    assert.deepEqual(await monitoringStore(concurrent).read(equipmentReference), []);
    assert.deepEqual((await monitoringStore(concurrent).findMonitoringNotices(patient.reference)).notices, []);
    const start = new PatientDeviceAssociationDirectory(monitoringStore(records), startsAt);
    const opened = await start.associate(clinicalAssignment);
    assert.deepEqual(await start.associate(clinicalAssignment), opened);
    const stop = new PatientDeviceAssociationDirectory(monitoringStore(concurrent), () => new Date(example.organizationScopedResources.slotEnd));
    const closed = await stop.disassociateOwned(clinicalAssignment);
    assert.deepEqual(await stop.disassociateOwned(clinicalAssignment), closed);

    for (const fixture of captureFixtures) {
      const writer = captureRecords(primary, fixture);
      const batch = retainedReadings.map(([id, value]) => capture(fixture, id, value));
      await recordPatientDeviceObservationCollection(writer, protection, batch);
      await recordPatientDeviceObservationCollection(captureRecords(peer, fixture), protection, batch);
      await assert.rejects(recordPatientDeviceObservationCollection(writer, protection, [
        capture(fixture, rejectedId, 37), capture(fixture, retainedReadings[0][0], 39),
      ]), { code: 'conflict' });
    }
  }

  assert.deepEqual(await concurrent.read(device.id), { ...device, sequence: 2 });
  assert.deepEqual(await concurrent.read(withdrawal.id), withdrawal);
  assert.equal(await concurrent.read(rolledBack.id), undefined);
  const attribute = { name: device.indexed.attributes[0].name, value: device.indexed.attributes[0].value };
  const [first] = await concurrent.find(attribute, { limit: 1 });
  const [second] = await concurrent.find(attribute, { limit: 1, after: first.id });
  assert.deepEqual(new Set([first.id, second.id]), new Set([device.id, withdrawal.id]));
  assert.deepEqual(await concurrent.find(attribute, { limit: 1, after: second.id }), []);
  const [winningIndex] = await equipmentVault(peer).read(equipmentReference);
  assert.ok(assignments.some(assignment => assignment.indexDid === winningIndex.indexDid
    && assignment.associationId === winningIndex.associationId));
  assert.equal(await humanIndex.isReserved(equipmentReference), true);
  await readMonitoring();
  for (const fixture of captureFixtures) await verifyCaptures(fixture);
  if (action === 'read') {
    const otherIndex = assignments.find(assignment => assignment.indexDid !== winningIndex.indexDid);
    await assert.rejects(animalIndex.reserve(equipmentReference, otherIndex), { code: 'conflict' });
    await humanIndex.release(equipmentReference, winningIndex);
    await animalIndex.reserve(equipmentReference, otherIndex);
    await humanIndex.release(equipmentReference, winningIndex);
    assert.deepEqual(await equipmentVault(peer).read(equipmentReference), [{ ...winningIndex, released: true }, otherIndex]);
  }
  console.log(JSON.stringify({ action, sequence: 2, records: 2, rolledBack: true, monitoringNotices: 2,
    retainedHumanCaptures: 2, retainedAnimalCaptures: 2, conflictingCapturesRolledBack: true,
    equipmentReservation: action === 'read' ? 'handed-over' : 'committed' }));
} finally {
  if (action === 'read') await primary.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await Promise.all([primary.end(), peer.end()]);
}
