// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// One provider vault serializes competing assignments and keeps signed-in screens from needing their own association state.
// Emergency discovery traverses a patient's protected captures and pages distinct devices by UUID across equipment owners.
// A failed notice write leaves the association unchanged, and retry commits one protected notice for that transition.
import { createHmac } from 'node:crypto';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { createPatientDeviceAssociationMemoryRecords } from '../../../adapters/patient-device-association-records';
import * as associationVault from '../../../services/PatientDeviceAssociationVault';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { createPatientDeviceAssociationRuntime } from '../../../bootstrap/patient-device-association-runtime';
import { configurePatientDeviceAssociationCatalog } from '../../../bootstrap/patient-device-association-catalog';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { buildVitalSignObservation } from 'fhir-data-utils-ts/vital-sign-observations';
import {
  listEmergencyDeviceObservationSources, patientDeviceObservationSection, recordPatientDeviceObservation,
} from '../../../services/PatientDeviceObservationVault';

function protectedMemory() {
  const vault = new VaultMemRepository();
  const envelopes = new Map<string, unknown>();
  const hash = (text: string, scope: string) => createHmac('sha256', scope).update(text).digest('base64url');
  const options: Parameters<typeof associationVault.createPatientDeviceAssociationVault>[1] = {
    vaultId: example.tenantId,
    kms: {
      getHmacBase64Url: async (text, scope) => hash(text, scope),
      protectAttributesNameAndValue: async (attributes, scope) => attributes.map(attribute => ({
        name: hash(attribute.name, scope), value: hash(String(attribute.value), scope),
      })),
      async protectConfidentialData({ content, ...envelope }, scope) {
        const ciphertext = hash(JSON.stringify(content), scope);
        envelopes.set(ciphertext, content);
        return { ...envelope, jwe: { ciphertext } };
      },
      async unprotectConfidentialData<T>(document: ConfidentialStorageDoc): Promise<T> {
        return envelopes.get(String(document.jwe?.ciphertext)) as T;
      },
    },
  };
  return { vault, options };
}

it('pages distinct emergency sources across storage batches without repeating a device or crossing subjects', async () => {
  const { vault, options } = protectedMemory();
  const records = createPatientDeviceAssociationMemoryRecords(vault, example.tenantId, patientDeviceObservationSection);
  const subject = `Patient/${example.resourceUuid}`;
  const ids = Array.from({ length: 102 }, (_, index) => example.wearableUuid.slice(0, -4) + index.toString(16).padStart(4, '0'));
  const record = (id: string, subjectReference: string, entryId: string, owner?: string) =>
    recordPatientDeviceObservation(records, options, buildVitalSignObservation({
      entryId, subjectReference, deviceReference: `Device/${id}`, kind: 'temperature',
      value: 38, status: 'final', measuredAt: example.organizationScopedResources.slotStart,
    }), owner);
  for (const [index, id] of ids.slice(0, 101).entries()) {
    await record(id, subject, example.resourceUuid, index % 2 ? example.didWeb : undefined);
  }
  await record(ids[0], subject, example.wearableUuid);
  await record(ids[101], `Patient/${example.wearableUuid}`, example.resourceUuid, example.didWeb);

  const first = await listEmergencyDeviceObservationSources(records, options, subject);
  expect(first).toEqual({ devices: ids.slice(0, 100).map(id => ({ reference: `urn:uuid:${id}` })), next: ids[99] });
  const second = await listEmergencyDeviceObservationSources(records, options, subject, first.next);
  expect(second).toEqual({ devices: [{ reference: `urn:uuid:${ids[100]}` }], next: undefined });
});

it('commits one protected association across concurrent writers and reads the winner from another directory', async () => {
  const { vault, options } = protectedMemory();
  const records = createPatientDeviceAssociationMemoryRecords(vault, example.tenantId);
  const store = associationVault.createPatientDeviceAssociationVault(records, options);
  const measuredAt = example.organizationScopedResources.slotStart;
  const clock = () => new Date(measuredAt);
  const personal = new PatientDeviceAssociationDirectory(store, clock);
  const professional = new PatientDeviceAssociationDirectory(store, clock);
  const deviceReference = `urn:uuid:${example.wearableUuid}`;
  const result = await Promise.allSettled([
    personal.associate({ deviceReference, id: example.resourceUuid, target: {
      kind: 'person', reference: example.subjectCardProviders.humanIndexDid,
    } }),
    professional.associate({ deviceReference, id: example.organizationScopedResources.scheduleUuid, target: {
      kind: 'animal', reference: example.subjectCardProviders.animalIndexDid,
    } }),
  ]);
  expect(result.map(entry => entry.status).sort()).toEqual(['fulfilled', 'rejected']);
  const link = await professional.associationAt(deviceReference, measuredAt);
  expect(link).toEqual(result.find(entry => entry.status === 'fulfilled')?.value);
  const sections = await vault.getAllSections(example.tenantId);
  expect(sections).toHaveLength(1);
  const [row] = await vault.getContainersInSection<ConfidentialStorageDoc>(example.tenantId, sections[0]);
  expect(row.jwe).toBeDefined();
  expect(link).toBeDefined();
  await expect(personal.listActive(link!.target)).resolves.toEqual([link]);
  const otherPatient = link!.target.kind === 'person'
    ? { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid } as const
    : { kind: 'person', reference: example.subjectCardProviders.humanIndexDid } as const;
  await expect(personal.listActive(otherPatient)).resolves.toEqual([]);
  await professional.disassociate(link!);
  await expect(personal.listActive(link!.target)).resolves.toEqual([]);
  expect(row.content).toBeUndefined();
  expect(JSON.stringify(row)).not.toContain(link?.target.reference);
});

it('does not publish an assignment when its monitoring Communication cannot be built', async () => {
  const { vault, options } = protectedMemory();
  const records = createPatientDeviceAssociationMemoryRecords(vault, example.tenantId);
  let rejectNotice = true;
  const open = () => associationVault.createPatientDeviceAssociationVault(records, {
    ...options,
    kms: {
      ...options.kms,
      async protectConfidentialData(record, vaultId) {
        if (rejectNotice && record.contentType === ResourceTypesFhirR4.Communication) throw new Error('Notice protection unavailable');
        return options.kms.protectConfidentialData(record, vaultId);
      },
    },
  });
  const directory = new PatientDeviceAssociationDirectory(open(), () => new Date(example.organizationScopedResources.slotStart));
  const target = { kind: 'person', reference: example.subjectCardProviders.humanIndexDid } as const;
  const intent = { id: example.resourceUuid, deviceReference: `urn:uuid:${example.wearableUuid}`, target, ownerOrganizationDid: example.didWeb };
  await expect(directory.associate(intent)).rejects.toThrow('Notice protection unavailable');
  await expect(directory.listActive(target)).resolves.toEqual([]);
  await expect(open().findMonitoringNotices(target.reference)).resolves.toMatchObject({ notices: [] });
  rejectNotice = false;
  const active = await directory.associate(intent);
  await expect(directory.associate(intent)).resolves.toEqual(active);
  await expect(directory.listActive(target)).resolves.toEqual([active]);
  expect((await open().findMonitoringNotices(target.reference)).notices).toHaveLength(1);
});

it('stores equipment reservations in the owner vault with no cleartext index, device, or assignment identifiers', async () => {
  const { vault, options } = protectedMemory();
  const open = () => associationVault.createEquipmentAssignmentVault(
    createPatientDeviceAssociationMemoryRecords(vault, example.tenantId, associationVault.equipmentAssignmentReservationSection),
    options,
  );
  const device = `urn:uuid:${example.wearableUuid}`;
  const requests = [
    { indexDid: example.subjectCardProviders.humanIndexDid, associationId: example.resourceUuid },
    { indexDid: example.subjectCardProviders.animalIndexDid, associationId: example.organizationScopedResources.scheduleUuid },
  ];
  const results = await Promise.allSettled(requests.map(assignment => new EquipmentAssignmentDirectory(open()).reserve(device, assignment)));
  expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
  const winning = requests[results.findIndex(result => result.status === 'fulfilled')];
  await expect(open().read(device)).resolves.toEqual([winning]);
  const [section] = await vault.getAllSections(example.tenantId);
  const [protectedRecord] = await vault.getContainersInSection<ConfidentialStorageDoc>(example.tenantId, section);
  expect(protectedRecord.jwe).toBeDefined();
  expect(protectedRecord.content).toBeUndefined();
  for (const identifier of [device, winning.indexDid, winning.associationId]) {
    expect(JSON.stringify(protectedRecord)).not.toContain(identifier);
  }
  await vault.put(example.tenantId, [{ ...protectedRecord, sequence: protectedRecord.sequence + 1, content: [winning] }], section);
  await expect(open().read(device)).rejects.toThrow('Invalid protected equipment reservation');
});

it('shares one device across separate active tenant vaults on a single host and accounts for older assignments', async () => {
  const { vault, options } = protectedMemory();
  const humanIndex = example.subjectCardProviders.humanIndexDid;
  const animalIndex = example.subjectCardProviders.animalIndexDid;
  const clinic = `${example.didWeb}:cds-CA-BC:v1:animal-care`;
  const reference = 'urn:uuid:' + example.wearableUuid;
  const ownerCollection = example.tenantId;
  const collections = new Map<string, string>([
    [clinic, ownerCollection],
    [humanIndex, example.demoOrganizationUuids.healthCare],
    [animalIndex, example.demoOrganizationUuids.animalCare],
  ]);
  const legacyCatalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([
    { issuer: animalIndex, ownerOrganizationDid: clinic, reference, patientKinds: ['animal'] },
  ]))!;
  const coordinatedCatalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([
    { issuer: animalIndex, ownerOrganizationDid: clinic, reference, patientKinds: ['animal', 'person'],
      additionalIndexProviderDids: [humanIndex] },
  ]))!;
  const people = { tenantId: example.demoOrganizationUuids.healthCare, sector: 'health-care',
    jurisdiction: 'CA-BC', subjectDid: humanIndex };
  const animals = { tenantId: example.demoOrganizationUuids.animalCare, sector: 'animal-care',
    jurisdiction: 'CA-BC', subjectDid: animalIndex };
  const open = (catalogue = coordinatedCatalogue) => createPatientDeviceAssociationRuntime({
    recordsIn: (collection, section) => createPatientDeviceAssociationMemoryRecords(vault, collection, section),
    kms: options.kms,
    clock: () => new Date(example.organizationScopedResources.slotStart),
    resolveCollection: async id => collections.get(id),
    resolvePatientReference: async () => 'Patient/' + example.wearableUuid,
    listDevices: catalogue.listDevices,
    localEquipmentAssignments: {
      indexes: catalogue.equipmentIndexes,
      async resolveActiveVaultId(did) { return collections.has(did) ? did : undefined; },
    },
    authorization: {
      async resolveTenant(route) {
        const index = [people, animals].find(item => item.tenantId === route.tenantId && item.sector === route.sector
          && item.jurisdiction === route.jurisdiction);
        return index && { issuer: index.subjectDid, vaultId: index.subjectDid };
      },
      async verify(permission, indexDid) {
        const actor = buildOrganizationEmployeeDidWeb({
          organizationDidWeb: clinic, contact: example.phoneE164, contactKind: 'phone',
          role: indexDid === humanIndex ? HealthcareActorRoles.NursingProfessional : HealthcareActorRoles.Veterinarian,
        });
        return { iss: indexDid, aud: indexDid, sub: actor, client_id: example.resourceUuid,
          scope: 'organization/' + ResourceTypesFhirR4.DeviceUseStatement + '.' + permission
            + '?' + new URLSearchParams({ subject: indexDid }),
          acr: professionalAssurance, ledger_verified: true, vp_token: 'synthetic-professional-presentation' };
      },
      async verifyProfessional(request) {
        return request.subjectDid === request.vaultId
          ? { kind: request.subjectDid === humanIndex ? 'person' : 'animal', reference: request.subjectDid }
          : undefined;
      },
      async verifyController() { return undefined; },
    },
  });
  const animalAssignment = { id: example.resourceUuid, deviceReference: reference };
  const humanAssignment = { id: example.organizationScopedResources.scheduleUuid, deviceReference: reference };
  await open(legacyCatalogue).associate({ ...animals, bearer: 'c' }, animalAssignment);
  await expect(open().listAvailable({ ...people, bearer: 'c' })).resolves.toEqual([]);
  await expect(open().associate({ ...people, bearer: 'c' }, humanAssignment)).rejects.toMatchObject({ code: 'conflict' });
  await open().disassociate({ ...animals, bearer: 'u' }, animalAssignment);
  await open().associate({ ...people, bearer: 'c' }, humanAssignment);
  await expect(open().list({ ...animals, bearer: 'r' })).resolves.toEqual([]);
  await expect(open().list({ ...people, bearer: 'r' })).resolves.toEqual([expect.objectContaining({ id: humanAssignment.id })]);
  const [reservationSection] = await vault.getAllSections(ownerCollection);
  const reserved = await vault.getContainersInSection<ConfidentialStorageDoc>(ownerCollection, reservationSection);
  expect(reserved).toEqual([expect.objectContaining({ jwe: expect.any(Object) })]);
  expect(reserved[0].content).toBeUndefined();
  await open().disassociate({ ...people, bearer: 'u' }, humanAssignment);
  await expect(open().listAvailable({ ...animals, bearer: 'c' })).resolves.toEqual([
    expect.objectContaining({ reference, ownerOrganizationDid: clinic }),
  ]);
});
