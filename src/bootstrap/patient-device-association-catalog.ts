import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import type { VitalSignKind } from 'fhir-data-utils-ts/vital-sign-observations';
import type { PatientDeviceChoice } from '../services/PatientDeviceAssociationCommands';
import type { EquipmentReservationOperation } from '../managers/EquipmentReservationManager';
import { deviceObservationKinds } from './patient-device-observation-codes';

type PatientKind = PatientDeviceAssociation['target']['kind'];
type PatientProvider = Readonly<{ issuer: string; target: { kind: PatientKind }; ownerOrganizationDid?: string }>;
type DeviceRegistration = Readonly<{
  device: PatientDeviceChoice;
  patientKinds: ReadonlySet<PatientKind>;
  ownerOrganizationDid?: string;
}>;
export type DeviceObservationSender = Readonly<{ issuer: string; reference: string; senderDid: string }>;
const didWeb = /^did:web:[^\s/?#]{1,1015}$/u;

function validKind(value: unknown): value is PatientKind {
  return value === 'person' || value === 'animal';
}

/** Each physical device has one registration, with explicit indexes and supported patient types. */
export function configurePatientDeviceAssociationCatalog(config: string | undefined) {
  if (!config?.trim()) return undefined;
  const key = 'PATIENT_DEVICE_CATALOG_JSON';
  let input: unknown;
  try {
    input = JSON.parse(config);
  } catch {
    throw new Error(`${key} must be valid JSON.`);
  }
  if (!Array.isArray(input)) throw new Error(`${key} must be an array of device registrations.`);
  if (!input.length) return undefined;
  const references = new Set<string>();
  const devicesByProvider = new Map<string, DeviceRegistration[]>();
  const indexesByDevice = new Map<string, readonly string[]>();
  const observationSenders = new Map<string, { did: string; kinds?: ReadonlySet<VitalSignKind> }>();
  const controllerObservationKinds = new Map<string, ReadonlySet<VitalSignKind>>();
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(`${key} contains an invalid device registration.`);
    const { issuer, reference, patientKinds, name, type, observationSenderDid, ownerOrganizationDid, additionalIndexProviderDids,
      retired, observationCodes, observationDefinitionUrl, controllerObservationUpload } = item as Record<string, unknown>;
    if (typeof issuer !== 'string' || !didWeb.test(issuer)
      || !isPatientDeviceReference(reference) || !Array.isArray(patientKinds) || !patientKinds.length
      || !patientKinds.every(validKind) || references.has(reference)) {
      throw new Error(`${key} requires a provider DID, a unique canonical device reference and supported patient kinds.`);
    }
    if ((name !== undefined && (typeof name !== 'string' || !name.trim() || name.length > 120))
      || (type !== undefined && (typeof type !== 'string' || !/^[^|\s]+\|[^|\s]+$/u.test(type)))) {
      throw new Error(`${key} accepts an optional device name and a device type in system|code format.`);
    }
    if (ownerOrganizationDid !== undefined
      && (typeof ownerOrganizationDid !== 'string' || !didWeb.test(ownerOrganizationDid))) {
      throw new Error(`${key} requires ownerOrganizationDid to be a did:web.`);
    }
    if (retired !== undefined && typeof retired !== 'boolean') throw new Error(`${key} requires retired to be a boolean.`);
    const indexDids = [issuer];
    if (additionalIndexProviderDids !== undefined) {
      if (!ownerOrganizationDid) throw new Error(`${key} requires ownerOrganizationDid for equipment shared across indexes.`);
      if (!Array.isArray(additionalIndexProviderDids) || !additionalIndexProviderDids.length
        || additionalIndexProviderDids.some(did => typeof did !== 'string' || !didWeb.test(did) || did === issuer)
        || new Set(additionalIndexProviderDids).size !== additionalIndexProviderDids.length) {
        throw new Error(`${key} requires distinct additionalIndexProviderDids.`);
      }
      indexDids.push(...additionalIndexProviderDids);
    }
    indexesByDevice.set(reference, indexDids);
    let admittedKinds: ReadonlySet<VitalSignKind> | undefined;
    let declaredCodes: readonly string[] | undefined;
    if (observationCodes !== undefined) {
      if ((!observationSenderDid && controllerObservationUpload !== true) || !Array.isArray(observationCodes) || !observationCodes.length) {
        throw new Error(`${key} requires an observation sender or controller upload and a nonempty observationCodes list.`);
      }
      const kinds = observationCodes.map(code => typeof code === 'string' ? deviceObservationKinds.get(code) : undefined);
      if (!kinds.every(kind => kind !== undefined) || new Set(kinds).size !== kinds.length) {
        throw new Error(`${key} requires distinct supported primary vital sign observationCodes in system|code format.`);
      }
      admittedKinds = new Set(kinds);
      declaredCodes = observationCodes;
    }
    if (controllerObservationUpload !== undefined && typeof controllerObservationUpload !== 'boolean') {
      throw new Error(`${key} requires controllerObservationUpload to be a boolean.`);
    }
    if (controllerObservationUpload === true) {
      if (ownerOrganizationDid || !admittedKinds) {
        throw new Error(`${key} requires a personal device and explicit observationCodes for controller upload.`);
      }
      controllerObservationKinds.set(reference, admittedKinds);
    }
    let definitionUrl: string | undefined;
    if (observationDefinitionUrl !== undefined) {
      if (!declaredCodes || typeof observationDefinitionUrl !== 'string' || /[\s<>]/u.test(observationDefinitionUrl)
        || !URL.canParse(observationDefinitionUrl)) {
        throw new Error(`${key} requires observationCodes and a public HTTPS observationDefinitionUrl.`);
      }
      const url = new URL(observationDefinitionUrl);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
        throw new Error(`${key} requires a public HTTPS observationDefinitionUrl without credentials, query or fragment.`);
      }
      definitionUrl = url.href;
    }
    if (observationSenderDid !== undefined) {
      if (typeof observationSenderDid !== 'string' || !didWeb.test(observationSenderDid)) {
        throw new Error(`${key} requires observationSenderDid to be a did:web.`);
      }
      observationSenders.set(reference, { did: observationSenderDid, kinds: admittedKinds });
    }
    references.add(reference);
    const registration: DeviceRegistration = {
      device: { reference, ...(typeof name === 'string' && { name: name.trim() }), ...(typeof type === 'string' && { type }),
        ...(declaredCodes && { observationCodes: declaredCodes }),
        ...(definitionUrl && { observationDefinitionUrl: definitionUrl }),
        ...(ownerOrganizationDid && { ownerOrganizationDid }), ...(indexDids.length > 1 && { ownerReservationRequired: true }),
        ...(retired === true && { retired: true }) },
      patientKinds: new Set(patientKinds),
      ownerOrganizationDid,
    };
    for (const indexDid of indexDids) {
      const devices = devicesByProvider.get(indexDid) ?? [];
      devices.push(registration);
      devicesByProvider.set(indexDid, devices);
    }
  }
  return {
    allowsEquipmentReservation(ownerDid: string, indexDid: string, reference: string, operation: EquipmentReservationOperation) {
      return devicesByProvider.get(indexDid)?.some(entry => entry.device.reference === reference && entry.ownerOrganizationDid === ownerDid
        && (operation !== 'reserve' || !entry.device.retired)) ?? false;
    },
    async listDevices({ issuer, target, ownerOrganizationDid }: PatientProvider): Promise<readonly PatientDeviceChoice[]> {
      return (devicesByProvider.get(issuer) ?? [])
        .filter(entry => entry.patientKinds.has(target.kind)
          && (ownerOrganizationDid === undefined || entry.ownerOrganizationDid === ownerOrganizationDid))
        .map(entry => entry.device);
    },
    isObservationSender({ issuer, reference, senderDid }: DeviceObservationSender, kinds: readonly VitalSignKind[] = []) {
      const sender = observationSenders.get(reference);
      const admittedKinds = sender?.kinds;
      return indexesByDevice.get(reference)?.includes(issuer) === true && sender?.did === senderDid
        && (!admittedKinds || kinds.every(kind => admittedKinds.has(kind)));
    },
    isControllerObservationDevice({ issuer, reference }: Omit<DeviceObservationSender, 'senderDid'>, kinds: readonly VitalSignKind[]) {
      const admittedKinds = controllerObservationKinds.get(reference);
      return indexesByDevice.get(reference)?.includes(issuer) === true && admittedKinds !== undefined
        && kinds.length > 0 && kinds.every(kind => admittedKinds.has(kind));
    },
    equipmentIndexes: (reference: string) => indexesByDevice.get(reference),
  };
}
