import { isPatientDeviceReference, type PatientDeviceAssociation } from '../services/PatientDeviceAssociationDirectory';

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
  const devices = new Map<string, { issuer: string; patientKinds: ReadonlySet<PatientKind> }>();
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(`${key} contains an invalid device registration.`);
    const { issuer, reference, patientKinds } = item as Record<string, unknown>;
    if (typeof issuer !== 'string' || !/^did:web:[^\s/?#]{1,1015}$/u.test(issuer)
      || !isPatientDeviceReference(reference) || !Array.isArray(patientKinds) || !patientKinds.length
      || !patientKinds.every(validKind) || devices.has(reference)) {
      throw new Error(`${key} requires a provider DID, a unique canonical device reference and supported patient kinds.`);
    }
    devices.set(reference, { issuer, patientKinds: new Set(patientKinds) });
  }
  return async ({ issuer, target }: PatientProvider, reference: string): Promise<boolean> => {
    const device = devices.get(reference);
    return device?.issuer === issuer && device.patientKinds.has(target.kind);
  };
}
