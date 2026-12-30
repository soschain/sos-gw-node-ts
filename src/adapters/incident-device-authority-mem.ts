import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import type { VaultDocumentTransaction } from '../database/repositories/vault/vault.repository';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IncidentDeviceAuthority, type IncidentDeviceAuthorityOptions } from '../services/IncidentDeviceAuthority';
import { getEnvSectionId } from '../utils/section-env';

/** One instance per all-local runtime, using the same vault as the measurement source. */
export class IncidentDeviceAuthorityMem extends IncidentDeviceAuthority {
  constructor(
    repository: VaultMemRepository,
    options: IncidentDeviceAuthorityOptions,
    resolveCollection: (vaultId: string) => Promise<string | undefined> = async vaultId => vaultId,
  ) {
    const grants = getEnvSectionId(`${options.namespace}-grants`);
    const audits = getEnvSectionId(`${options.namespace}-audits`);
    const collection = async (vaultId: string) => {
      const name = await resolveCollection(vaultId);
      if (!name) throw new Error('The regional incident index is unavailable.');
      return name;
    };
    super({
      async read({ vaultId, grantId }) {
        return repository.get<ConfidentialStorageDoc>(await collection(vaultId), grantId, grants);
      },
      async transact({ vaultId, grantId }, operation, auditId) {
        const grant = { sectionId: grants, documentId: grantId };
        const addresses = auditId ? [grant, { sectionId: audits, documentId: auditId }] : [grant];
        return repository.transactVaultDocuments(
          await collection(vaultId), addresses, (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) =>
            operation(tx.read(grant), (kind, document) => {
              tx.write(kind === 'grant' ? grant : { sectionId: audits, documentId: document.id }, document);
            }),
        );
      },
      async storeAuthorizedReading({ vaultId, grantId }, { address, document }, authorize) {
        const grant = { sectionId: grants, documentId: grantId };
        return repository.transactVaultDocuments<ConfidentialStorageDoc, boolean>(
          await collection(vaultId), [grant, address], async tx => {
            if (!await authorize(tx.read(grant))) return false;
            if (!tx.read(address)) tx.write(address, document);
            return true;
          },
        );
      },
    }, options);
  }
}
