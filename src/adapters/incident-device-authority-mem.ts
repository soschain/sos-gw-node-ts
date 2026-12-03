import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IncidentDeviceAuthority, type IncidentDeviceAuthorityOptions } from '../services/IncidentDeviceAuthority';
import { getEnvSectionId } from '../utils/section-env';

/** One instance per all-local runtime, using the same vault as the measurement source. */
export class IncidentDeviceAuthorityMem extends IncidentDeviceAuthority {
  constructor(repository: VaultMemRepository, options: IncidentDeviceAuthorityOptions) {
    const grants = getEnvSectionId(`${options.namespace}-grants`);
    const audits = getEnvSectionId(`${options.namespace}-audits`);
    let pending = Promise.resolve();
    super({
      read: ({ vaultId, grantId }) => repository.get<ConfidentialStorageDoc>(vaultId, grantId, grants),
      transact({ vaultId, grantId }, operation) {
        const transaction = pending.then(async () => {
          const current = await repository.get<ConfidentialStorageDoc>(vaultId, grantId, grants);
          return operation(current, async (kind, document) => {
            if (!await repository.put(vaultId, [document], kind === 'grant' ? grants : audits)) {
              throw new Error('Could not save incident device authority.');
            }
          });
        });
        pending = transaction.then(() => undefined, () => undefined);
        return transaction;
      },
    }, options);
  }
}
