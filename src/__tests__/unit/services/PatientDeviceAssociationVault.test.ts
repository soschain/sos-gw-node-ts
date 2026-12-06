// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// One provider vault serializes competing assignments and keeps signed-in screens from needing their own association state.
import { createHmac } from 'node:crypto';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { createPatientDeviceAssociationMemoryRecords } from '../../../adapters/patient-device-association-records';
import * as associationVault from '../../../services/PatientDeviceAssociationVault';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';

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
