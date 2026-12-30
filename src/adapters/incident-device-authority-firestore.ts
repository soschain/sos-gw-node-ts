import type { Firestore } from '@google-cloud/firestore';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IncidentDeviceAuthority, type IncidentDeviceAuthorityOptions } from '../services/IncidentDeviceAuthority';
import type { FirestoreVaultRepository } from '../database/repositories/firestore/firestore.vault.repository';

/** A Firestore transaction fences disclosure across independent Gateway replicas. */
export class IncidentDeviceAuthorityFirestore extends IncidentDeviceAuthority {
  constructor(
    firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
    options: IncidentDeviceAuthorityOptions,
    repository: Pick<FirestoreVaultRepository, 'transactVaultDocumentsWithGuard'>,
    resolveCollection: (vaultId: string) => Promise<string | undefined>,
  ) {
    const grants = firestore.collection(`${options.namespace}-grants`);
    const audits = firestore.collection(`${options.namespace}-audits`);
    super({
      async read({ grantId }) {
        return (await grants.doc(grantId).get()).data() as ConfidentialStorageDoc | undefined;
      },
      transact({ grantId }, operation) {
        const reference = grants.doc(grantId);
        return firestore.runTransaction(async transaction => {
          const current = (await transaction.get(reference)).data() as ConfidentialStorageDoc | undefined;
          return operation(current, (kind, document) => {
            if (kind === 'grant') transaction.set(reference, document);
            else transaction.create(audits.doc(document.id), document);
          });
        });
      },
      async storeAuthorizedReading({ vaultId, grantId }, { address, document }, authorize) {
        const collection = await resolveCollection(vaultId);
        if (!collection) throw new Error('The regional incident index is unavailable.');
        return repository.transactVaultDocumentsWithGuard<ConfidentialStorageDoc, boolean>(
          collection, [address], grants.doc(grantId), async (tx, current) => {
            if (!await authorize(current)) return false;
            if (!tx.read(address)) tx.write(address, document);
            return true;
          },
        );
      },
    }, options);
  }
}
