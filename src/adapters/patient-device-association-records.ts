import { FieldPath, type Firestore } from 'firebase-admin/firestore';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import type { PostgresVaultRepository } from '../database/repositories/postgres/postgres.vault.repository';
import { patientDeviceAssociationSection, type PatientDeviceAssociationRecords, type PatientDeviceRecordsTransaction } from '../services/PatientDeviceAssociationVault';
import { getEnvSectionId } from '../utils/section-env';

/** One adapter per provider in the process-owned local runtime. */
export function createPatientDeviceAssociationMemoryRecords(
  repository: VaultMemRepository,
  collection: string,
  sectionName = patientDeviceAssociationSection,
): PatientDeviceAssociationRecords {
  const section = getEnvSectionId(sectionName);
  const read = (id: string) => repository.get<ConfidentialStorageDoc>(collection, id, section);
  function transactRecords<T>(ids: readonly string[], operation: (transaction: PatientDeviceRecordsTransaction) => Promise<T>) {
    const keys = [...new Set(ids)].sort();
    function acquire(index: number): Promise<T> {
      const key = keys[index];
      if (key !== undefined) {
        return repository.runExclusiveDocumentUpdate(collection, section, key, () => acquire(index + 1));
      }
      return operation({
        read,
        async commit(records) {
          if (!await repository.put(collection, [...records], section)) {
            throw new Error('The patient device records could not be saved.');
          }
        },
      });
    }
    return acquire(0);
  }
  return {
    read,
    async find(filter, page) {
      const candidates = await repository.listContainersInSection<ConfidentialStorageDoc>(collection, section);
      const matches = candidates.filter(record => record.indexed?.attributes.some(attribute =>
        attribute.name === filter.name && attribute.value === filter.value));
      if (!page) return matches;
      return matches.filter(record => !page.after || record.id > page.after)
        .sort((left, right) => left.id < right.id ? -1 : left.id > right.id ? 1 : 0).slice(0, page.limit);
    },
    transact(id, operation) {
      return transactRecords([id], async transaction => operation(await transaction.read(id), record => transaction.commit([record])));
    },
    transactRecords,
  };
}

/** The provider's physical vault serializes writes across deployed replicas. */
export function createPatientDeviceAssociationFirestoreRecords(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collection: string,
  sectionName = patientDeviceAssociationSection,
): PatientDeviceAssociationRecords {
  const sectionId = getEnvSectionId(sectionName);
  const section = firestore.collection(collection).doc(sectionId);
  const records = section.collection('documents');
  function transactRecords<T>(ids: readonly string[], operation: (transaction: PatientDeviceRecordsTransaction) => Promise<T>) {
    const references = [...new Set(ids)].map(id => records.doc(id));
    return firestore.runTransaction(async transaction => {
      const snapshots = await transaction.getAll(...references);
      const current = new Map(snapshots.map(snapshot => [snapshot.id, snapshot.data() as ConfidentialStorageDoc | undefined]));
      return operation({
        async read(id) { return current.get(id); },
        commit(updated) {
          transaction.set(section, { id: sectionId }, { merge: true });
          for (const record of updated) transaction.set(records.doc(record.id), record);
        },
      });
    });
  }
  return {
    async read(id) {
      return (await records.doc(id).get()).data() as ConfidentialStorageDoc | undefined;
    },
    async find(attribute, page) {
      let query = records.where('indexed.attributes', 'array-contains', attribute);
      if (page) {
        query = query.orderBy(FieldPath.documentId()).limit(page.limit);
        if (page.after) query = query.startAfter(page.after);
      }
      const result = await query.get();
      return result.docs.map(doc => doc.data() as ConfidentialStorageDoc);
    },
    transact(id, operation) {
      return transactRecords([id], async transaction => operation(await transaction.read(id), record => transaction.commit([record])));
    },
    transactRecords,
  };
}

/** PostgreSQL owns the transaction across all records in an assignment or correction. */
export function createPatientDeviceAssociationPostgresRecords(
  repository: PostgresVaultRepository,
  collection: string,
  sectionName = patientDeviceAssociationSection,
): PatientDeviceAssociationRecords {
  const section = getEnvSectionId(sectionName);
  function transactRecords<T>(_ids: readonly string[], operation: (transaction: PatientDeviceRecordsTransaction) => Promise<T>) {
    return repository.transactDocuments<ConfidentialStorageDoc, T>(collection, section, ({ read, write }) =>
      operation({ read, commit: write }));
  }
  return {
    read: id => repository.get<ConfidentialStorageDoc>(collection, id, section),
    find: (attribute, page) => repository.query<ConfidentialStorageDoc>(collection, { sectionId: section, where: [attribute] }, { page }),
    transact(id, operation) {
      return transactRecords([id], async transaction => operation(await transaction.read(id), record => transaction.commit([record])));
    },
    transactRecords,
  };
}
