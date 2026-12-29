// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Association inventory is filtered by provider and species. The configured observation sender is verified separately.
// An opted-in personal device accepts only its declared upload metrics on its own provider index.
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { VitalSignCode } from 'fhir-data-utils-ts/vital-sign-observations';
import { configurePatientDeviceAssociationCatalog } from '../../../bootstrap/patient-device-association-catalog';

const reference = `urn:uuid:${example.wearableUuid}`;
const otherProvider = `${example.didWeb}:other-provider`;
const senderDid = `${example.didWeb}:observation-sender`;
const observationDefinitionUrl = 'https://manufacturer.example/monitoring/version-2.json';

it('opts a personal device into controller upload only for its declared provider and metrics', () => {
  const registration = { issuer: example.didWeb, reference, patientKinds: ['person'], controllerObservationUpload: true,
    observationCodes: [VitalSignCode.heartRate, VitalSignCode.oxygenSaturation] };
  const catalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([registration]))!;
  const source = { issuer: example.didWeb, reference };
  expect(catalogue.isControllerObservationDevice(source, ['heart-rate', 'oxygen-saturation'])).toBe(true);
  expect(catalogue.isControllerObservationDevice(source, ['heart-rate', 'temperature'])).toBe(false);
  expect(catalogue.isControllerObservationDevice({ ...source, issuer: otherProvider }, ['heart-rate'])).toBe(false);
  expect(() => configurePatientDeviceAssociationCatalog(JSON.stringify([{ ...registration, ownerOrganizationDid: otherProvider }])))
    .toThrow(/personal device/);
  expect(() => configurePatientDeviceAssociationCatalog(JSON.stringify([{ ...registration, observationCodes: undefined }])))
    .toThrow(/explicit observationCodes/);
});
const human = { issuer: example.didWeb, target: { kind: 'person' as const } };
const veterinary = { issuer: otherProvider, target: { kind: 'animal' as const } };

it('allows only devices configured by the issuing provider for the patient species', async () => {
  const veterinaryDevice = `urn:uuid:${example.resourceUuid}`;
  const catalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([
    { issuer: example.didWeb, reference, patientKinds: ['person'], name: 'Temperature monitor', observationSenderDid: senderDid,
      observationCodes: [VitalSignCode.temperature], observationDefinitionUrl },
    { issuer: otherProvider, reference: veterinaryDevice, patientKinds: ['animal'] },
  ]));
  if (!catalogue) throw new Error('Expected a configured device catalogue.');
  await expect(catalogue.listDevices(human)).resolves.toEqual([{
    reference, name: 'Temperature monitor', observationCodes: [VitalSignCode.temperature], observationDefinitionUrl,
  }]);
  await expect(catalogue.listDevices(veterinary)).resolves.toEqual([{ reference: veterinaryDevice }]);
  await expect(catalogue.listDevices({ ...human, target: veterinary.target })).resolves.toEqual([]);
  await expect(catalogue.listDevices({ ...veterinary, target: human.target })).resolves.toEqual([]);

  const source = { issuer: example.didWeb, reference, senderDid };
  expect(catalogue.isObservationSender(source)).toBe(true);
  expect(catalogue.isObservationSender(source, ['temperature'])).toBe(true);
  expect(catalogue.isObservationSender(source, ['temperature', 'heart-rate'])).toBe(false);
  expect(catalogue.isObservationSender({ ...source, senderDid: example.didWeb })).toBe(false);
  expect(catalogue.isObservationSender({ ...source, issuer: otherProvider })).toBe(false);
  expect(catalogue.isObservationSender({ issuer: otherProvider, reference: veterinaryDevice, senderDid })).toBe(false);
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
    JSON.stringify([{ ...entry, observationSenderDid: 'invalid' }]),
    JSON.stringify([{ ...entry, ownerOrganizationDid: 'invalid' }]),
    JSON.stringify([{ ...entry, retired: 'true' }]),
    JSON.stringify([{ ...entry, observationSenderDid: senderDid, observationCodes: [] }]),
    JSON.stringify([{ ...entry, observationSenderDid: senderDid, observationCodes: [VitalSignCode.systolic] }]),
    JSON.stringify([{ ...entry, observationSenderDid: senderDid, observationCodes: [VitalSignCode.temperature, VitalSignCode.temperature] }]),
    JSON.stringify([{ ...entry, observationCodes: [VitalSignCode.temperature] }]),
    JSON.stringify([{ ...entry, observationDefinitionUrl }]),
    JSON.stringify([{ ...entry, observationSenderDid: senderDid, observationCodes: [VitalSignCode.temperature],
      observationDefinitionUrl: 'https://manufacturer.example/definition?credential=fixture' }]),
    JSON.stringify([entry, { ...entry, issuer: otherProvider }]),
  ]) {
    expect(() => configurePatientDeviceAssociationCatalog(input)).toThrow(/PATIENT_DEVICE_CATALOG_JSON/u);
  }
});

it('identifies equipment registered to the professional’s organization separately from the index provider and sender', async () => {
  const ownerOrganizationDid = `${example.didWeb}:clinical-organization`;
  const legacyReference = `urn:uuid:${example.resourceUuid}`;
  const catalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([
    { issuer: human.issuer, reference, patientKinds: ['person'], ownerOrganizationDid, observationSenderDid: senderDid },
    { issuer: human.issuer, reference: legacyReference, patientKinds: ['person'] },
  ]));
  if (!catalogue) throw new Error('Expected a configured device catalogue.');
  const owned = { ...human, ownerOrganizationDid };
  const providerAsOwner = { ...owned, ownerOrganizationDid: human.issuer };
  const senderAsOwner = { ...owned, ownerOrganizationDid: senderDid };
  const differentProvider = { ...owned, ...veterinary };
  await expect(catalogue.listDevices(owned)).resolves.toEqual([{ reference, ownerOrganizationDid }]);
  await expect(catalogue.listDevices(providerAsOwner)).resolves.toEqual([]);
  await expect(catalogue.listDevices(senderAsOwner)).resolves.toEqual([]);
  await expect(catalogue.listDevices(differentProvider)).resolves.toEqual([]);
  await expect(catalogue.listDevices(human)).resolves.toEqual([{ reference, ownerOrganizationDid }, { reference: legacyReference }]);
});

it('offers one clinic device across explicitly listed indexes with an owner reservation and approved sender', async () => {
  const ownerOrganizationDid = `${example.didWeb}:clinical-organization`;
  const entry = { issuer: human.issuer, reference, patientKinds: ['person', 'animal'],
    additionalIndexProviderDids: [veterinary.issuer], observationSenderDid: senderDid };
  expect(() => configurePatientDeviceAssociationCatalog(JSON.stringify([entry]))).toThrow(/ownerOrganizationDid/u);
  expect(() => configurePatientDeviceAssociationCatalog(JSON.stringify([
    { ...entry, ownerOrganizationDid, additionalIndexProviderDids: [human.issuer] },
  ]))).toThrow(/additionalIndexProviderDids/u);
  const catalogue = configurePatientDeviceAssociationCatalog(JSON.stringify([{ ...entry, ownerOrganizationDid }]))!;
  await expect(catalogue.listDevices(human)).resolves.toEqual([{ reference, ownerOrganizationDid, ownerReservationRequired: true }]);
  await expect(catalogue.listDevices(veterinary)).resolves.toEqual([{ reference, ownerOrganizationDid, ownerReservationRequired: true }]);
  expect(catalogue.isObservationSender({ issuer: veterinary.issuer, reference, senderDid })).toBe(true);
  expect(catalogue.isObservationSender({ issuer: veterinary.issuer, reference, senderDid }, ['temperature', 'heart-rate'])).toBe(true);
  expect(catalogue.isObservationSender({ issuer: ownerOrganizationDid, reference, senderDid })).toBe(false);
  expect(catalogue.isObservationSender({ issuer: veterinary.issuer, reference, senderDid: ownerOrganizationDid })).toBe(false);
  expect(catalogue.allowsEquipmentReservation(ownerOrganizationDid, human.issuer, reference, 'reserve')).toBe(true);
  expect(catalogue.allowsEquipmentReservation(ownerOrganizationDid, veterinary.issuer, reference, 'reserve')).toBe(true);
  expect(catalogue.allowsEquipmentReservation(senderDid, veterinary.issuer, reference, 'reserve')).toBe(false);
  expect(catalogue.allowsEquipmentReservation(ownerOrganizationDid, senderDid, reference, 'reserve')).toBe(false);
});
