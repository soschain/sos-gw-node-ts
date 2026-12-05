// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A trusted monitor sample resolves the patient at measurement time without taking patient identity from its payload.
import { ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { PatientDeviceAssociationDirectory, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { createPatientDeviceVitalSigns } from 'sos-sdk-core-ts/patient-device-vital-signs';

it('routes a temperature reading to the patient assigned at measurement time and denies unassigned or unsupported samples', async () => {
  const deviceReference = `urn:uuid:${example.wearableUuid}`;
  const target = { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid } as const;
  let now = example.organizationScopedResources.slotStart as string;
  let state: readonly PatientDeviceAssociation[] = [];
  const directory = new PatientDeviceAssociationDirectory({
    async read() { return state; },
    async findActive() { return state; },
    async transact(_reference, apply) {
      const change = apply(state);
      state = change.state;
      return change.result;
    },
  }, () => new Date(now));
  const vitalSigns = createPatientDeviceVitalSigns({
    directory,
    now: () => new Date(now),
    resolvePatientReference: async () => `Patient/${example.resourceUuid}`,
  });
  const registeredDevice = { reference: deviceReference, permittedKinds: ['temperature' as const] };
  const reading = { kind: 'temperature' as const, value: 38, entryId: example.resourceUuid, measuredAt: now };
  await expect(vitalSigns.project(registeredDevice, reading)).rejects.toThrow(/active patient association/i);

  await directory.associate({ id: example.resourceUuid, deviceReference, target });
  now = example.organizationScopedResources.slotEnd;
  await directory.disassociate({ id: example.resourceUuid, deviceReference, target });
  const result = await vitalSigns.project(registeredDevice, reading);
  expect(result.observation.primary.claims).toMatchObject({
    [ObservationClaim.Subject]: `Patient/${example.resourceUuid}`,
    [ObservationClaim.Device]: `Device/${example.wearableUuid}`,
  });
  expect(result.association.target).toEqual(target);
  await expect(vitalSigns.project(registeredDevice, { ...reading, measuredAt: now })).rejects.toThrow(/active patient association/i);
  await expect(vitalSigns.project(registeredDevice, { ...reading, kind: 'heart-rate' })).rejects.toThrow(/does not support/i);
});
