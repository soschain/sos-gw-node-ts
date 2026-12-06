import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import type { PatientDeviceChoice } from '../services/PatientDeviceAssociationCommands';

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

/** The host authorizes each physical device under one current provider and its supported patient types. */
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
  const observationSenders = new Map<string, { issuer: string; senderDid: string }>();
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(`${key} contains an invalid device registration.`);
    const { issuer, reference, patientKinds, name, type, observationSenderDid, ownerOrganizationDid } = item as Record<string, unknown>;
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
    if (observationSenderDid !== undefined) {
      if (typeof observationSenderDid !== 'string' || !didWeb.test(observationSenderDid)) {
        throw new Error(`${key} requires observationSenderDid to be a did:web.`);
      }
      observationSenders.set(reference, { issuer, senderDid: observationSenderDid });
    }
    references.add(reference);
    const devices = devicesByProvider.get(issuer) ?? [];
    devices.push({
      device: { reference, ...(typeof name === 'string' && { name: name.trim() }), ...(typeof type === 'string' && { type }),
        ...(ownerOrganizationDid && { ownerOrganizationDid }) },
      patientKinds: new Set(patientKinds),
      ownerOrganizationDid,
    });
    devicesByProvider.set(issuer, devices);
  }
  return {
    async listDevices({ issuer, target, ownerOrganizationDid }: PatientProvider): Promise<readonly PatientDeviceChoice[]> {
      return (devicesByProvider.get(issuer) ?? [])
        .filter(entry => entry.patientKinds.has(target.kind)
          && (ownerOrganizationDid === undefined || entry.ownerOrganizationDid === ownerOrganizationDid))
        .map(entry => entry.device);
    },
    isObservationSender({ issuer, reference, senderDid }: DeviceObservationSender) {
      const registration = observationSenders.get(reference);
      return registration?.issuer === issuer && registration.senderDid === senderDid;
    },
  };
}
