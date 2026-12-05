import {
  normalizeVitalSignDeviceBatch, type VitalSignDeviceReading, type VitalSignKind,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { PatientDeviceAssociation, PatientDeviceAssociationDirectory } from './PatientDeviceAssociationDirectory';

/** Trusted provider projection of the already authenticated measurement source. */
type RegisteredDevice = Readonly<{ reference: string; permittedKinds: readonly VitalSignKind[] }>;
type Options = Readonly<{
  directory: Pick<PatientDeviceAssociationDirectory, 'associationAt'>;
  resolvePatientReference(target: PatientDeviceAssociation['target']): Promise<string | undefined>;
  now?: () => Date;
}>;

/** Projects a reading against the device assignment at capture time. */
export function createPatientDeviceVitalSigns({ directory, resolvePatientReference, now = () => new Date() }: Options) {
  return {
    async project(device: RegisteredDevice, reading: VitalSignDeviceReading) {
      if (!device.permittedKinds.includes(reading.kind)) {
        throw new ManagerError('The registered device does not support this measurement.', IssueType.Forbidden);
      }
      const timestamp = Date.parse(reading.measuredAt);
      if (!Number.isFinite(timestamp) || timestamp > now().getTime()) {
        throw new ManagerError('The device measurement time is invalid.', IssueType.Invalid);
      }
      const association = await directory.associationAt(device.reference, reading.measuredAt);
      if (!association) throw new ManagerError('There was no active patient association for the measurement.', IssueType.Forbidden);

      const subjectReference = await resolvePatientReference(association.target);
      if (!subjectReference) throw new ManagerError('The assigned patient is unavailable.', IssueType.Forbidden);
      const deviceReference = `Device/${association.deviceReference.slice('urn:uuid:'.length)}`;
      const [observation] = normalizeVitalSignDeviceBatch({
        subjectReference,
        deviceReference,
        readings: [reading],
      });
      return { association, observation };
    },
  };
}
