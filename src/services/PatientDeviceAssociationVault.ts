import { DeviceUseStatementClaim } from 'fhir-data-utils-ts/claims';
import type { ConfidentialStorageDoc, IndexedAttribute } from 'sos-data-utils-ts/confidential-storage';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import {
  isPatientDeviceAssociationId,
  type EquipmentAssignmentRecord,
  type EquipmentAssignmentStore,
  type PatientDeviceAssociation,
  type PatientDeviceAssociationStore,
} from 'sos-sdk-core-ts/patient-device-association-directory';

export const patientDeviceAssociationSection = 'patient-device-associations';
export const equipmentAssignmentReservationSection = 'equipment-assignment-reservations';

export interface PatientDeviceRecordsTransaction {
  read(id: string): Promise<ConfidentialStorageDoc | undefined>;
  commit(records: readonly ConfidentialStorageDoc[]): Promise<void> | void;
}

export interface PatientDeviceAssociationRecords {
  read(id: string): Promise<ConfidentialStorageDoc | undefined>;
  find(attribute: IndexedAttribute, page?: Readonly<{ limit: number; after?: string }>): Promise<ConfidentialStorageDoc[]>;
  transact<T>(
    id: string,
    apply: (current: ConfidentialStorageDoc | undefined, write: (record: ConfidentialStorageDoc) => Promise<void> | void) => Promise<T>,
  ): Promise<T>;
  transactRecords<T>(ids: readonly string[], apply: (transaction: PatientDeviceRecordsTransaction) => Promise<T>): Promise<T>;
}

type Options = Readonly<{
  vaultId: string;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData' | 'protectAttributesNameAndValue'>;
}>;

/** Protect the owner-side routing reservation independently of clinical records in the patient index. */
export function createEquipmentAssignmentVault(
  records: Pick<PatientDeviceAssociationRecords, 'read' | 'transact'>,
  { vaultId, kms }: Options,
): EquipmentAssignmentStore {
  const key = (reference: string) => kms.getHmacBase64Url(JSON.stringify([equipmentAssignmentReservationSection, reference]), vaultId);

  async function read(record: ConfidentialStorageDoc | undefined, id: string): Promise<readonly EquipmentAssignmentRecord[]> {
    if (!record) return [];
    if (record.id !== id || record.status !== EntityLifecycleStatus.Active || !record.jwe || record.content !== undefined) {
      throw new Error('Invalid protected equipment reservation.');
    }
    const { reservations } = await kms.unprotectConfidentialData<{ reservations: unknown }>(record, vaultId);
    if (!Array.isArray(reservations) || !reservations.length
      || reservations.some((item, index) => !item || typeof item !== 'object'
        || !isPatientDeviceAssociationId(item.associationId) || typeof item.indexDid !== 'string'
        || !/^did:web:[^\s/?#*]{1,1015}$/u.test(item.indexDid)
        || (item.released !== true && (item.released !== undefined || index !== reservations.length - 1))
        || Object.keys(item).length !== (item.released === true ? 3 : 2))
      || new Set(reservations.map(item => item.associationId)).size !== reservations.length) {
      throw new Error('Invalid protected equipment reservation history.');
    }
    return reservations;
  }

  return {
    async read(reference) {
      const id = await key(reference);
      return read(await records.read(id), id);
    },
    async transact(reference, update) {
      const id = await key(reference);
      await records.transact(id, async (current, write) => {
        const previous = await read(current, id);
        const reservations = update(previous);
        if (reservations === previous) return;
        const protectedRecord = await kms.protectConfidentialData({
          id,
          status: EntityLifecycleStatus.Active,
          sequence: (current?.sequence ?? -1) + 1,
          content: { reservations },
        }, vaultId);
        if (!protectedRecord.jwe || protectedRecord.content !== undefined) {
          throw new Error('The equipment reservation could not be protected.');
        }
        await write(protectedRecord);
      });
    },
  };
}

/** Protect association history under the device provider's logical vault identity. */
export function createPatientDeviceAssociationVault(
  records: PatientDeviceAssociationRecords,
  { vaultId, kms }: Options,
): PatientDeviceAssociationStore {
  const key = (reference: string) => kms.getHmacBase64Url(JSON.stringify([patientDeviceAssociationSection, reference]), vaultId);

  async function patientIndex(reference: string): Promise<IndexedAttribute> {
    const [indexed] = await kms.protectAttributesNameAndValue([
      { name: DeviceUseStatementClaim.Subject, value: reference, type: 'string' },
    ], vaultId);
    if (!indexed?.name || !indexed.value) throw new Error('The patient reference could not be indexed.');
    return { name: indexed.name, value: indexed.value };
  }

  async function decrypt(record: ConfidentialStorageDoc | undefined, expectedReference?: string) {
    if (!record) return [];
    if (record.status !== EntityLifecycleStatus.Active || !record.jwe || record.content !== undefined) {
      throw new Error('Invalid protected device association.');
    }
    const { associations } = await kms.unprotectConfidentialData<{ associations: readonly PatientDeviceAssociation[] }>(record, vaultId);
    const reference = expectedReference ?? associations?.[0]?.deviceReference;
    if (!Array.isArray(associations) || !associations.length || !reference || record.id !== await key(reference)
      || associations.some(link => link.deviceReference !== reference)) {
      throw new Error('Invalid device association history.');
    }
    return associations;
  }

  return {
    async read(reference) {
      const id = await key(reference);
      return decrypt(await records.read(id), reference);
    },
    async findActive(patientReference) {
      const matching = await records.find(await patientIndex(patientReference));
      const results = await Promise.all(matching.map(async record => (await decrypt(record)).at(-1)));
      return results.filter((link): link is PatientDeviceAssociation =>
        link?.target.reference === patientReference && link.effectiveUntil === undefined);
    },
    async transact(reference, operation) {
      const id = await key(reference);
      return records.transact(id, async (current, write) => {
        const previous = await decrypt(current, reference);
        const change = operation(previous);
        if (change.state !== previous) {
          const latest = change.state.at(-1);
          const attributes = latest && latest.effectiveUntil === undefined ? [await patientIndex(latest.target.reference)] : [];
          const protectedRecord = await kms.protectConfidentialData({
            id,
            status: EntityLifecycleStatus.Active,
            sequence: (current?.sequence ?? -1) + 1,
            content: { associations: change.state },
            indexed: { attributes },
          }, vaultId);
          if (!protectedRecord.jwe || protectedRecord.content !== undefined) {
            throw new Error('The device association could not be protected.');
          }
          await write(protectedRecord);
        }
        return change.result;
      });
    },
  };
}
