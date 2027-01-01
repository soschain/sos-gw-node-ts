import { isDeepStrictEqual } from 'node:util';
import { IssueType, ObservationStatuses, ResourceTypesFhirR4, buildFlatClaimResourceEntry, type ObservationStatus } from 'fhir-data-utils-ts';
import {
  ObservationClaim, projectVitalSignObservationR4, type VitalSignObservationGraph,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import {
  createPatientDeviceObservationWithdrawal,
  type PatientDeviceObservationWithdrawalReceipt,
  type PatientDeviceObservationWithdrawalRequest,
} from 'sos-sdk-core-ts/patient-device-observation-withdrawal';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { isPatientDeviceAssociationId } from 'sos-sdk-core-ts/patient-device-association-directory';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { createPatientDeviceAssociationVault, PatientDeviceAssociationRecords } from './PatientDeviceAssociationVault';

export const patientDeviceObservationSection = 'patient-device-observations';
const observationPageSize = 100;
type Protection = Parameters<typeof createPatientDeviceAssociationVault>[1];

async function observationIndexes({ kms, vaultId }: Protection, subject: string, device?: string, ownerOrganizationDid?: string) {
  // The subject index spans owners. The device index keeps each organization's
  // readings outside the patient-controlled partition.
  const attributesToProtect: Parameters<Protection['kms']['protectAttributesNameAndValue']>[0] = [
    { name: ObservationClaim.Subject, value: subject, type: 'string' },
  ];
  if (device !== undefined) attributesToProtect.push(
    { name: ObservationClaim.Device, value: ownerOrganizationDid ? JSON.stringify([device, ownerOrganizationDid]) : device, type: 'string' },
  );
  const attributes = await kms.protectAttributesNameAndValue(attributesToProtect, vaultId);
  if (attributes.length !== attributesToProtect.length || attributes.some(({ name, value }) => !name || !value)) {
    throw new Error('The patient device observation could not be indexed.');
  }
  return attributes;
}

function componentStorageId({ kms, vaultId }: Protection, parentId: string, reference: string) {
  return kms.getHmacBase64Url(JSON.stringify([patientDeviceObservationSection, parentId, reference]), vaultId);
}

type FlatObservationClaims = Readonly<Record<string, string>>;

async function decryptObservationClaims(protection: Protection, row: ConfidentialStorageDoc) {
  if (!row.jwe || row.content !== undefined) throw new Error('Invalid protected patient device observation.');
  return (await protection.kms.unprotectConfidentialData<{ claims: Record<string, string> }>(
    row, protection.vaultId,
  )).claims;
}

export function recordPatientDeviceObservation(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  observation: VitalSignObservationGraph,
  ownerOrganizationDid?: string,
): Promise<void> {
  return recordPatientDeviceObservationCollection(records, protection, [{ observation, ownerOrganizationDid }]);
}

/** Commit the new captures together while preserving existing captures on an identical replay. */
export async function recordPatientDeviceObservationCollection(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  observations: readonly { observation: VitalSignObservationGraph; ownerOrganizationDid?: string }[],
): Promise<void> {
  const { vaultId, kms } = protection;
  const captures = await Promise.all(observations.map(async ({ observation, ownerOrganizationDid }) => {
    projectVitalSignObservationR4(observation);
    const { primary } = observation;
    const device = primary.claims[ObservationClaim.Device];
    if (!device) throw new ManagerError('An attributed device is required.', IssueType.Invalid);
    const id = await kms.getHmacBase64Url(JSON.stringify([
      patientDeviceObservationSection, device, primary.claims[ObservationClaim.Identifier],
    ]), vaultId);
    const components = await Promise.all(observation.components.map(async entry => ({
      id: await componentStorageId(protection, id, entry.reference), claims: entry.claims,
    })));
    return { id, claims: primary.claims, device, ownerOrganizationDid, components };
  }));
  const ids = captures.flatMap(capture => [capture.id, ...capture.components.map(component => component.id)]);
  if (new Set(ids).size !== ids.length) {
    throw new ManagerError('The collection repeats a device reading identifier.', IssueType.Invalid);
  }

  await records.transactRecords(ids, async transaction => {
    const pending: ConfidentialStorageDoc[] = [];
    async function addRecord(id: string, claims: FlatObservationClaims, indexed?: ConfidentialStorageDoc['indexed']) {
      const protectedRecord = await kms.protectConfidentialData({
        id, status: EntityLifecycleStatus.Active, sequence: 0, content: { claims }, ...(indexed && { indexed }),
      }, vaultId);
      if (!protectedRecord.jwe || protectedRecord.content !== undefined) {
        throw new Error('The patient device observation could not be protected.');
      }
      pending.push(protectedRecord);
    }

    for (const { id, claims, device, ownerOrganizationDid, components } of captures) {
      const current = await transaction.read(id);
      if (current) {
        if (current.status !== EntityLifecycleStatus.Active && current.status !== EntityLifecycleStatus.EnteredInError) {
          throw new Error('Invalid protected patient device observation.');
        }
        if (!isDeepStrictEqual(await decryptObservationClaims(protection, current), claims)) {
          throw new ManagerError('The device reading identifier has already been used.', IssueType.Conflict);
        }
        for (const component of components) {
          const stored = await transaction.read(component.id);
          if (!stored || stored.status !== EntityLifecycleStatus.Active) throw new Error('Missing protected observation component.');
          if (!isDeepStrictEqual(await decryptObservationClaims(protection, stored), component.claims)) {
            throw new ManagerError('The device reading identifier has already been used.', IssueType.Conflict);
          }
        }
        continue;
      }
      const attributes = await observationIndexes(protection, claims[ObservationClaim.Subject], device, ownerOrganizationDid);
      await addRecord(id, claims, { attributes });
      for (const component of components) {
        if (await transaction.read(component.id)) throw new Error('Unexpected protected observation component.');
        await addRecord(component.id, component.claims);
      }
    }
    if (pending.length) await transaction.commit(pending);
  });
}

/** Withdraw the indexed link and write its audit receipt atomically, retaining the original encrypted capture. */
export async function withdrawPatientDeviceObservations(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  patientReference: string,
  actorReference: string,
  request: PatientDeviceObservationWithdrawalRequest,
  now?: () => Date,
): Promise<PatientDeviceObservationWithdrawalReceipt> {
  const { kms, vaultId } = protection;
  const [, patientDeviceIndex] = await observationIndexes(protection, patientReference, `Device/${request.deviceReference.slice('urn:uuid:'.length)}`);
  return createPatientDeviceObservationWithdrawal({
    now,
    authorize: async () => actorReference,
    async transact(apply) {
      const receiptId = await kms.getHmacBase64Url(JSON.stringify([
        patientDeviceObservationSection, 'withdrawal', request.operationId,
      ]), vaultId);
      const ids = request.observations.map(({ id }) => id.replaceAll('.', '_'));
      return records.transactRecords([receiptId, ...ids], transaction => {
        const sources = new Map<string, ConfidentialStorageDoc>();
        return apply({
          async read(id) {
            const source = await transaction.read(id.replaceAll('.', '_'));
            if (!source) return undefined;
            if (!source.jwe || source.content !== undefined
              || (source.status !== EntityLifecycleStatus.Active && source.status !== EntityLifecycleStatus.EnteredInError)) {
              throw new Error('Invalid protected patient device observation.');
            }
            if (source.status === EntityLifecycleStatus.Active && !source.indexed?.attributes.some(attribute =>
              attribute.name === patientDeviceIndex.name && attribute.value === patientDeviceIndex.value)) return undefined;
            const { claims } = await kms.unprotectConfidentialData<{ claims: Record<string, string> }>(source, vaultId);
            const device = claims[ObservationClaim.Device];
            if (claims[ObservationClaim.Subject] !== patientReference || !device?.startsWith('Device/')) return undefined;
            sources.set(id, source);
            return {
              id, subjectReference: request.subjectReference, deviceReference: `urn:uuid:${device.slice(7)}`,
              status: source.status === EntityLifecycleStatus.EnteredInError ? ObservationStatuses.EnteredInError
                : claims[ObservationClaim.Status] as ObservationStatus,
              revision: source.sequence, measuredAt: claims[ObservationClaim.EffectiveDateTime],
            };
          },
          async readReceipt() {
            const prior = await transaction.read(receiptId);
            if (!prior) return undefined;
            if (!prior.jwe || prior.content !== undefined) throw new Error('Invalid protected device withdrawal receipt.');
            return (await kms.unprotectConfidentialData<{ receipt: PatientDeviceObservationWithdrawalReceipt }>(prior, vaultId)).receipt;
          },
          async commit(receipt) {
            const audit = await kms.protectConfidentialData({
              id: receiptId, status: EntityLifecycleStatus.Active, sequence: 0, content: { receipt },
            }, vaultId);
            if (!audit.jwe || audit.content !== undefined) throw new Error('The device withdrawal receipt could not be protected.');
            const withdrawn = receipt.observations.map(({ id, previousRevision }) => {
              const source = sources.get(id);
              if (!source) throw new Error('The protected device observation was not read.');
              const { indexed: _indexed, ...capture } = source;
              return { ...capture, status: EntityLifecycleStatus.EnteredInError, sequence: previousRevision + 1 };
            });
            await transaction.commit([audit, ...withdrawn]);
          },
        });
      });
    },
  }).withdraw(request);
}

async function readActiveObservationClaims(protection: Protection, row: ConfidentialStorageDoc) {
  if (row.status !== EntityLifecycleStatus.Active) throw new Error('Invalid protected patient device observation.');
  return decryptObservationClaims(protection, row);
}

/** Discover a known device only if its authorized owner partition has a retained reading. */
export async function hasPatientDeviceObservations(records: PatientDeviceAssociationRecords, protection: Protection,
  subject: string, device: string, ownerOrganizationDid?: string) {
  const [, index] = await observationIndexes(protection, subject, device, ownerOrganizationDid);
  const [row] = await records.find(index, { limit: 1 });
  if (!row) return false;
  const claims = await readActiveObservationClaims(protection, row);
  if (claims?.[ObservationClaim.Subject] !== subject || claims[ObservationClaim.Device] !== device) {
    throw new Error('Patient device observation does not match its protected index.');
  }
  return true;
}

/** Read the patient's retained sources across owners, including devices no longer in the catalogue. */
export async function listEmergencyDeviceObservationSources(records: PatientDeviceAssociationRecords, protection: Protection,
  subject: string, after?: string) {
  const [subjectIndex] = await observationIndexes(protection, subject);
  const batchSize = observationPageSize;
  let rowCursor: string | undefined;
  let deviceIds: string[] = [];
  for (;;) {
    const rows = await records.find(subjectIndex, { limit: batchSize, after: rowCursor });
    const candidates = await Promise.all(rows.map(async row => {
      const claims = await readActiveObservationClaims(protection, row);
      const device = claims?.[ObservationClaim.Device];
      const id = device?.slice('Device/'.length);
      if (claims?.[ObservationClaim.Subject] !== subject || !device?.startsWith('Device/') || !isPatientDeviceAssociationId(id)) {
        throw new Error('Patient device observation does not match its protected source index.');
      }
      return id;
    }));
    // The public cursor is a device UUID. Retain only the next page's smallest
    // distinct IDs while traversing the existing observation records.
    deviceIds = [...new Set([...deviceIds, ...candidates.filter(id => !after || id > after)])]
      .sort().slice(0, observationPageSize + 1);
    if (rows.length < batchSize) break;
    rowCursor = rows.at(-1)!.id;
  }
  const result = deviceIds.slice(0, observationPageSize);
  return {
    devices: result.map(id => ({ reference: `urn:uuid:${id}` })),
    next: deviceIds.length > observationPageSize ? result.at(-1) : undefined,
  };
}

/** Callers authorize the exact patient and device before reading a bounded protected page. */
export async function readPatientDeviceObservations(
  records: PatientDeviceAssociationRecords,
  protection: Protection,
  subject: string,
  device: string,
  after?: string,
  { emergencyRead, ownerOrganizationDid }: Readonly<{ emergencyRead?: true; ownerOrganizationDid?: string }> = {},
) {
  // The patient index spans owners, including historical assignments. The
  // decrypted device and subject still constrain an emergency response.
  const [subjectIndex, deviceIndex] = await observationIndexes(protection, subject, device, ownerOrganizationDid);
  const rows = await records.find(emergencyRead ? subjectIndex : deviceIndex, { limit: observationPageSize + 1, after });
  const page = rows.slice(0, observationPageSize);
  const panels = await Promise.all(page.map(async record => {
    const claims = await readActiveObservationClaims(protection, record);
    if (claims?.[ObservationClaim.Subject] !== subject || (!emergencyRead && claims[ObservationClaim.Device] !== device)) {
      throw new Error('Patient device observation does not match its protected index.');
    }
    if (claims[ObservationClaim.Device] !== device) return undefined;
    const id = record.id.replaceAll('_', '.');
    const resourceType = ResourceTypesFhirR4.Observation;
    const primary = buildFlatClaimResourceEntry({ entryId: id, resourceType, claims });
    const membership = claims[ObservationClaim.HasMember];
    const references = membership?.split(',').map(reference => reference.trim()) ?? [];
    if (membership !== undefined && (references.length !== 2 || new Set(references).size !== references.length)) {
      throw new Error('Invalid protected observation component references.');
    }
    const components = await Promise.all(references.map(async reference => {
      const componentId = await componentStorageId(protection, record.id, reference);
      const component = await records.read(componentId);
      if (!component || component.id !== componentId) throw new Error('Missing protected observation component.');
      const componentClaims = await readActiveObservationClaims(protection, component);
      const entryId = componentClaims[ObservationClaim.Identifier];
      if (`Observation/${entryId}` !== reference || componentClaims[ObservationClaim.Status] !== undefined
        || componentClaims[ObservationClaim.Device] !== device || componentClaims[ObservationClaim.Subject] !== subject
        || componentClaims[ObservationClaim.EffectiveDateTime] !== claims[ObservationClaim.EffectiveDateTime]) {
        throw new Error('Invalid protected observation component.');
      }
      return buildFlatClaimResourceEntry({ entryId, resourceType, claims: componentClaims });
    }));
    projectVitalSignObservationR4({ primary, components, entries: [primary, ...components] });
    return {
      observation: { id, resourceType, meta: { versionId: String(record.sequence), claims } },
      components: components.map(entry => ({ id: entry.entryId, resourceType, meta: { claims: entry.claims } })),
    };
  }));
  const components = panels.flatMap(panel => panel?.components ?? []);
  return {
    observations: panels.flatMap(panel => panel ? [panel.observation] : []),
    ...(components.length > 0 ? { components } : {}),
    next: rows.length > observationPageSize ? page.at(-1)?.id : undefined,
  };
}
