import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { validate as isUuid } from 'uuid';
import { buildMobilityDeviceLink, type MobilityDeviceLink } from 'sos-data-utils-ts/location-proximity';

type PatientTarget = Readonly<{ kind: 'person' | 'animal'; reference: string }>;
type AssociationIntent = Readonly<{ id: string; deviceReference: string; target: PatientTarget }>;
export type PatientDeviceAssociation = MobilityDeviceLink & AssociationIntent;

type DeviceAssociationState = readonly PatientDeviceAssociation[];
type AssociationChange = Readonly<{ state: DeviceAssociationState; result: PatientDeviceAssociation }>;

/** Provider-scoped storage. A transaction serializes changes for one registered device. */
export type PatientDeviceAssociationStore = Readonly<{
  read(deviceReference: string): Promise<DeviceAssociationState>;
  findActive(patientReference: string): Promise<DeviceAssociationState>;
  transact(deviceReference: string, operation: (current: DeviceAssociationState) => AssociationChange): Promise<PatientDeviceAssociation>;
}>;

function sameTarget(left: PatientTarget, right: PatientTarget): boolean {
  return left.kind === right.kind && left.reference === right.reference;
}

export function isPatientDeviceReference(reference: unknown): reference is string {
  return typeof reference === 'string' && reference.startsWith('urn:uuid:')
    && reference === reference.toLowerCase() && isUuid(reference.slice('urn:uuid:'.length));
}

function validateDevice(reference: string): void {
  if (!isPatientDeviceReference(reference)) {
    throw new TypeError('A canonical device reference is required.');
  }
}

function validateIntent(intent: AssociationIntent): void {
  validateDevice(intent.deviceReference);
  if (!isUuid(intent.id) || intent.id !== intent.id.toLowerCase()
    || (intent.target.kind !== 'person' && intent.target.kind !== 'animal')
    || !intent.target.reference || intent.target.reference !== intent.target.reference.trim()) {
    throw new TypeError('An association ID and verified patient reference are required.');
  }
}

/** Lifecycle for a registered device and an already-authorized patient. */
export class PatientDeviceAssociationDirectory {
  constructor(
    private readonly store: PatientDeviceAssociationStore,
    private readonly clock: () => Date = () => new Date(),
  ) {}

  async associate(intent: AssociationIntent): Promise<PatientDeviceAssociation> {
    validateIntent(intent);
    return this.store.transact(intent.deviceReference, state => {
      const existing = state.find(record => record.id === intent.id);
      if (existing) {
        if (!sameTarget(existing.target, intent.target)) throw new ManagerError('The association ID is already in use.', IssueType.Conflict);
        return { state, result: existing };
      }
      const previous = state.at(-1);
      if (previous && !previous.effectiveUntil) throw new ManagerError('The device is already associated.', IssueType.Conflict);
      const effectiveFrom = this.clock().toISOString();
      if (previous?.effectiveUntil && effectiveFrom < previous.effectiveUntil) {
        throw new ManagerError('The association time precedes the previous handover.', IssueType.Conflict);
      }
      const result = {
        ...intent,
        ...buildMobilityDeviceLink({ ...intent, effectiveFrom }),
        target: { ...intent.target },
      };
      return { state: [...state, result], result };
    });
  }

  async disassociate(intent: AssociationIntent): Promise<PatientDeviceAssociation> {
    validateIntent(intent);
    return this.store.transact(intent.deviceReference, state => {
      const index = state.findIndex(record => record.id === intent.id);
      const existing = state[index];
      if (!existing || !sameTarget(existing.target, intent.target)) throw new ManagerError('The association was not found.', IssueType.NotFound);
      if (existing.effectiveUntil) return { state, result: existing };
      const effectiveUntil = this.clock().toISOString();
      if (effectiveUntil < existing.effectiveFrom) throw new ManagerError('The disassociation time precedes the association.', IssueType.Conflict);
      // A cancellation in the same clock tick creates an empty measurement window.
      const result = { ...existing, effectiveUntil };
      return { state: state.map((record, row) => row === index ? result : record), result };
    });
  }

  async listActive(target: PatientTarget): Promise<DeviceAssociationState> {
    const now = this.clock().toISOString();
    const matches = await this.store.findActive(target.reference);
    return matches.filter(record => sameTarget(record.target, target)
      && record.effectiveUntil === undefined && record.effectiveFrom <= now);
  }

  async isAssigned(deviceReference: string): Promise<boolean> {
    validateDevice(deviceReference);
    const last = (await this.store.read(deviceReference)).at(-1);
    return last !== undefined && last.effectiveUntil === undefined;
  }

  async associationAt(deviceReference: string, measuredAt: string): Promise<PatientDeviceAssociation | undefined> {
    validateDevice(deviceReference);
    if (!/T.*(?:Z|[+-]\d{2}:\d{2})$/u.test(measuredAt)) {
      throw new TypeError('A measurement time with a time zone is required.');
    }
    const time = new Date(measuredAt).toISOString();
    return (await this.store.read(deviceReference)).find(record => record.effectiveFrom <= time
      && (record.effectiveUntil === undefined || time < record.effectiveUntil));
  }
}
