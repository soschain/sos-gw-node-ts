import { isDeepStrictEqual } from 'node:util';
import { IssueType, ResourceTypesFhirR4, buildFlatClaimResourceEntry } from 'fhir-data-utils-ts';
import {
  ObservationClaim, parseObservationComponents, projectVitalSignObservationR4, type VitalSignObservationGraph,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { createPatientDeviceAssociationVault, PatientDeviceAssociationRecords } from './PatientDeviceAssociationVault';

export const patientDeviceObservationSection = 'patient-device-observations';
const observationPageSize = 100;
type Protection = Parameters<typeof createPatientDeviceAssociationVault>[1];

async function observationIndexes({ kms, vaultId }: Protection, subject: string, device: string) {
  const attributes = await kms.protectAttributesNameAndValue([
    { name: ObservationClaim.Subject, value: subject, type: 'string' },
    { name: ObservationClaim.Device, value: device, type: 'string' },
  ], vaultId);
  if (attributes.length !== 2 || attributes.some(({ name, value }) => !name || !value)) {
    throw new Error('The patient device observation could not be indexed.');
  }
  return attributes;
}

/** A composite measurement occupies one encrypted record, including all component quantities. */
function observationClaims(observation: VitalSignObservationGraph) {
  const { primary } = observation;
  const claims = { ...primary.claims };
  if (observation.components.length) {
    const components = parseObservationComponents(observation);
    const displays = components.map(({ display }) => display ?? '');
    delete claims[ObservationClaim.HasMember];
    claims[ObservationClaim.ComponentCode] = JSON.stringify(components.map(({ code }) => code));
    claims[ObservationClaim.ComponentValueQuantityNumber] = JSON.stringify(components.map(({ value }) => value));
    claims[ObservationClaim.ComponentValueQuantityUnit] = JSON.stringify(components.map(({ unit }) => unit));
    if (displays.every(Boolean)) claims[ObservationClaim.ComponentCodeDisplay] = JSON.stringify(displays);
  }
  const entry = buildFlatClaimResourceEntry({ entryId: primary.entryId, resourceType: primary.resourceType, claims });
  projectVitalSignObservationR4(entry);
  return entry.claims;
}

/** The same provider and device reading identifier can commit only one clinical capture. */
export async function recordPatientDeviceObservation(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  observation: VitalSignObservationGraph,
): Promise<void> {
  const claims = observationClaims(observation);
  const device = claims[ObservationClaim.Device];
  const { vaultId, kms } = protection;
  if (!device) throw new ManagerError('An attributed device is required.', IssueType.Invalid);
  const id = await kms.getHmacBase64Url(JSON.stringify([
    patientDeviceObservationSection, device, claims[ObservationClaim.Identifier],
  ]), vaultId);

  await records.transact(id, async (current, write) => {
    if (current) {
      if (!current.jwe || current.content !== undefined || current.status !== EntityLifecycleStatus.Active) {
        throw new Error('Invalid protected patient device observation.');
      }
      const stored = await kms.unprotectConfidentialData<{ claims: Record<string, string> }>(current, vaultId);
      if (!isDeepStrictEqual(stored.claims, claims)) {
        throw new ManagerError('The device reading identifier has already been used.', IssueType.Conflict);
      }
      return;
    }
    const attributes = await observationIndexes(protection, claims[ObservationClaim.Subject], device);
    const protectedRecord = await kms.protectConfidentialData({
      id, status: EntityLifecycleStatus.Active, sequence: 0, content: { claims }, indexed: { attributes },
    }, vaultId);
    if (!protectedRecord.jwe || protectedRecord.content !== undefined) {
      throw new Error('The patient device observation could not be protected.');
    }
    await write(protectedRecord);
  });
}

/** Callers authorize the exact patient and device before reading a bounded protected page. */
export async function readPatientDeviceObservations(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  subject: string,
  device: string,
  after?: string,
) {
  const [patientIndex, deviceIndex] = await observationIndexes(protection, subject, device);
  const rows = await records.find(patientIndex, { limit: observationPageSize + 1, after });
  const page = rows.slice(0, observationPageSize);
  const forDevice = page.filter(record => record.indexed?.attributes.some(({ name, value }) =>
    name === deviceIndex.name && value === deviceIndex.value));
  const observations = await Promise.all(forDevice.map(async record => {
    if (!record.jwe || record.content !== undefined || record.status !== EntityLifecycleStatus.Active) {
      throw new Error('Invalid protected patient device observation.');
    }
    const { claims } = await protection.kms.unprotectConfidentialData<{ claims: Record<string, string> }>(record, protection.vaultId);
    if (claims?.[ObservationClaim.Subject] !== subject || claims[ObservationClaim.Device] !== device) {
      throw new Error('Patient device observation does not match its protected index.');
    }
    const id = record.id.replaceAll('_', '.');
    const resourceType = ResourceTypesFhirR4.Observation;
    projectVitalSignObservationR4(buildFlatClaimResourceEntry({ entryId: id, resourceType, claims }));
    return { id, resourceType, meta: { claims } };
  }));
  return { observations, next: rows.length > observationPageSize ? page.at(-1)?.id : undefined };
}
