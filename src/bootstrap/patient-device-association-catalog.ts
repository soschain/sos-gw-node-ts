import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import type { PatientDeviceChoice } from '../services/PatientDeviceAssociationCommands';

type PatientKind = PatientDeviceAssociation['target']['kind'];
type PatientProvider = Readonly<{ issuer: string; target: { kind: PatientKind } }>;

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
  const devicesByProvider = new Map<string, { device: PatientDeviceChoice; patientKinds: ReadonlySet<PatientKind> }[]>();
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(`${key} contains an invalid device registration.`);
    const { issuer, reference, patientKinds, name, type } = item as Record<string, unknown>;
    if (typeof issuer !== 'string' || !/^did:web:[^\s/?#]{1,1015}$/u.test(issuer)
      || !isPatientDeviceReference(reference) || !Array.isArray(patientKinds) || !patientKinds.length
      || !patientKinds.every(validKind) || references.has(reference)) {
      throw new Error(`${key} requires a provider DID, a unique canonical device reference and supported patient kinds.`);
    }
    if ((name !== undefined && (typeof name !== 'string' || !name.trim() || name.length > 120))
      || (type !== undefined && (typeof type !== 'string' || !/^[^|\s]+\|[^|\s]+$/u.test(type)))) {
      throw new Error(`${key} accepts an optional device name and a device type in system|code format.`);
    }
    references.add(reference);
    const devices = devicesByProvider.get(issuer) ?? [];
    devices.push({ device: { reference, ...(typeof name === 'string' && { name: name.trim() }),
      ...(typeof type === 'string' && { type }) }, patientKinds: new Set(patientKinds) });
    devicesByProvider.set(issuer, devices);
  }
  return async ({ issuer, target }: PatientProvider): Promise<readonly PatientDeviceChoice[]> =>
    (devicesByProvider.get(issuer) ?? []).filter(entry => entry.patientKinds.has(target.kind)).map(entry => entry.device);
}
