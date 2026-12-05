import { isDeepStrictEqual } from 'node:util';
import { IssueType, buildFlatClaimResourceEntry } from 'fhir-data-utils-ts';
import {
  ObservationClaim, parseObservationComponents, projectVitalSignObservationR4, type VitalSignObservationGraph,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { createPatientDeviceAssociationVault, PatientDeviceAssociationRecords } from './PatientDeviceAssociationVault';

export const patientDeviceObservationSection = 'patient-device-observations';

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
  { vaultId, kms }: Parameters<typeof createPatientDeviceAssociationVault>[1],
  observation: VitalSignObservationGraph,
): Promise<void> {
  const claims = observationClaims(observation);
  const device = claims[ObservationClaim.Device];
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
    const attributes = await kms.protectAttributesNameAndValue([
      { name: ObservationClaim.Subject, value: claims[ObservationClaim.Subject], type: 'string' },
      { name: ObservationClaim.Device, value: device, type: 'string' },
    ], vaultId);
    if (attributes.length !== 2 || attributes.some(({ name, value }) => !name || !value)) {
      throw new Error('The patient device observation could not be indexed.');
    }
    const protectedRecord = await kms.protectConfidentialData({
      id, status: EntityLifecycleStatus.Active, sequence: 0, content: { claims }, indexed: { attributes },
    }, vaultId);
    if (!protectedRecord.jwe || protectedRecord.content !== undefined) {
      throw new Error('The patient device observation could not be protected.');
    }
    await write(protectedRecord);
  });
}
