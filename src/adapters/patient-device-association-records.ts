import type { Firestore } from 'firebase-admin/firestore';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import { patientDeviceAssociationSection, type PatientDeviceAssociationRecords } from '../services/PatientDeviceAssociationVault';
import { getEnvSectionId } from '../utils/section-env';

/** One adapter per provider in the process-owned local runtime. */
export function createPatientDeviceAssociationMemoryRecords(
  repository: VaultMemRepository,
  collection: string,
): PatientDeviceAssociationRecords {
  const section = getEnvSectionId(patientDeviceAssociationSection);
  const read = (id: string) => repository.get<ConfidentialStorageDoc>(collection, id, section);
  let pending = Promise.resolve();

  return {
    read,
    async find(filter) {
      const candidates = await repository.listContainersInSection<ConfidentialStorageDoc>(collection, section);
      return candidates.filter(record => record.indexed?.attributes.some(attribute =>
        attribute.name === filter.name && attribute.value === filter.value));
    },
    transact(id, operation) {
      const result = pending.then(async () => operation(await read(id), async record => {
        if (!await repository.put(collection, [record], section)) {
          throw new Error('The device association could not be saved.');
        }
      }));
      pending = result.then(() => undefined, () => undefined);
      return result;
    },
  };
}

/** The provider's physical vault serializes writes across deployed replicas. */
export function createPatientDeviceAssociationFirestoreRecords(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collection: string,
): PatientDeviceAssociationRecords {
  const sectionId = getEnvSectionId(patientDeviceAssociationSection);
  const section = firestore.collection(collection).doc(sectionId);
  const records = section.collection('documents');
  return {
    async read(id) {
      return (await records.doc(id).get()).data() as ConfidentialStorageDoc | undefined;
    },
    async find(attribute) {
      const result = await records.where('indexed.attributes', 'array-contains', attribute).get();
      return result.docs.map(doc => doc.data() as ConfidentialStorageDoc);
    },
    transact(id, operation) {
      const reference = records.doc(id);
      return firestore.runTransaction(async transaction => {
        const record = (await transaction.get(reference)).data() as ConfidentialStorageDoc | undefined;
        return operation(record, updated => {
          transaction.set(section, { id: sectionId }, { merge: true });
          transaction.set(reference, updated);
        });
      });
    },
  };
}
