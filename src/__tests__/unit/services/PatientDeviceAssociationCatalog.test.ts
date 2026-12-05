// Flow contract: only a device configured for the patient's provider and species can be associated.
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { configurePatientDeviceAssociationCatalog } from '../../../bootstrap/patient-device-association-catalog';

const reference = `urn:uuid:${example.wearableUuid}`;
const otherProvider = `${example.didWeb}:other-provider`;
const human = { issuer: example.didWeb, target: { kind: 'person' as const } };
const veterinary = { issuer: otherProvider, target: { kind: 'animal' as const } };

it('allows only devices configured by the issuing provider for the patient species', async () => {
  const veterinaryDevice = `urn:uuid:${example.resourceUuid}`;
  const catalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([
    { issuer: example.didWeb, reference, patientKinds: ['person'], name: 'Temperature monitor' },
    { issuer: otherProvider, reference: veterinaryDevice, patientKinds: ['animal'] },
  ]));
  if (!catalogue) throw new Error('Expected a configured device catalogue.');
  await expect(catalogue(human)).resolves.toEqual([{ reference, name: 'Temperature monitor' }]);
  await expect(catalogue(veterinary)).resolves.toEqual([{ reference: veterinaryDevice }]);
  await expect(catalogue({ ...human, target: veterinary.target })).resolves.toEqual([]);
  await expect(catalogue({ ...veterinary, target: human.target })).resolves.toEqual([]);
});

it('leaves the feature disabled without a catalogue and rejects invalid or duplicate configuration', () => {
  expect(configurePatientDeviceAssociationCatalog('')).toBeUndefined();
  expect(configurePatientDeviceAssociationCatalog('[]')).toBeUndefined();
  const entry = { issuer: example.didWeb, reference, patientKinds: ['animal', 'person'] };
  for (const input of [
    '{',
    JSON.stringify({ ...entry }),
    JSON.stringify([{ ...entry, reference: example.wearableUuid }]),
    JSON.stringify([{ ...entry, patientKinds: [] }]),
    JSON.stringify([{ ...entry, patientKinds: ['unknown'] }]),
    JSON.stringify([{ ...entry, type: 'uncoded' }]),
    JSON.stringify([entry, { ...entry, issuer: otherProvider }]),
  ]) {
    expect(() => configurePatientDeviceAssociationCatalog(input)).toThrow(/PATIENT_DEVICE_CATALOG_JSON/u);
  }
});
