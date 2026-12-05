// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A registered device has one active patient per provider, supports an authorized handover, and attributes historical samples to the patient at measurement time.
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { PatientDeviceAssociationDirectory, type PatientDeviceAssociation, type PatientDeviceAssociationStore } from 'sos-sdk-core-ts/patient-device-association-directory';

const deviceReference = `urn:uuid:${example.wearableUuid}`;
const patient = { kind: 'person', reference: example.subjectCardProviders.humanIndexDid } as const;
const animal = { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid } as const;
const first = example.resourceUuid;
const second = example.organizationScopedResources.scheduleUuid;
const hour = Date.parse(example.organizationScopedResources.slotStart);
const later = Date.parse(example.organizationScopedResources.slotEnd);

function fixture() {
  let state: readonly PatientDeviceAssociation[] = [];
  let now = hour;
  const store: PatientDeviceAssociationStore = {
    async read() { return state; },
    async findActive() { return state; },
    async transact(_device, operation) {
      const change = operation(state);
      state = change.state;
      return change.result;
    },
  };
  const directory = new PatientDeviceAssociationDirectory(store, () => new Date(now));
  return { directory, setTime: (value: number) => { now = value; } };
}

it('preserves the previous patient’s observations after a device is moved to another patient', async () => {
  const { directory, setTime } = fixture();
  const link = await directory.associate({ id: first, deviceReference, target: patient });
  await expect(directory.associate({ id: first, deviceReference, target: patient })).resolves.toEqual(link);
  await expect(directory.associate({ id: second, deviceReference, target: animal })).rejects.toThrow(/already associated/i);

  setTime(later);
  await expect(directory.disassociate({ id: first, deviceReference, target: animal })).rejects.toThrow(/association/i);
  await directory.disassociate({ id: first, deviceReference, target: patient });
  await directory.associate({ id: second, deviceReference, target: animal });

  await expect(directory.associationAt(deviceReference, new Date(later - 1).toISOString())).resolves.toMatchObject({ id: first, target: patient });
  await expect(directory.associationAt(deviceReference, new Date(later).toISOString())).resolves.toMatchObject({ id: second, target: animal });
  await expect(directory.associationAt(deviceReference, new Date(hour - 1).toISOString())).resolves.toBeUndefined();
  await expect(directory.disassociate({ id: first, deviceReference, target: patient })).resolves.toMatchObject({
    id: first, effectiveUntil: new Date(later).toISOString(),
  });
  await expect(directory.associate({ id: first, deviceReference, target: patient })).resolves.toMatchObject({
    id: first, effectiveUntil: new Date(later).toISOString(),
  });
  await expect(directory.associationAt(deviceReference, new Date(later).toISOString())).resolves.toMatchObject({ id: second });
});
