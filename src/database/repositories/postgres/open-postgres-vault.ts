import type { IServerConfig } from '../../../config';
import type { IConfidentialBlobStore } from '../../storage/IConfidentialBlobStore';
import { createPostgresPool } from './postgres.client';
import { ensurePostgresVaultSchema } from './postgres.schema';
import { PostgresVaultRepository } from './postgres.vault.repository';

/** Own the PostgreSQL pool and repository as one Vault runtime resource. */
export async function openPostgresVault(
  hostCollectionName: string,
  config: IServerConfig['postgres'],
  blobStore?: IConfidentialBlobStore,
  openPool = createPostgresPool,
) {
  const pool = openPool(config);
  let closing: Promise<void> | undefined;
  const close = () => closing ??= pool.end();
  try {
    await ensurePostgresVaultSchema(pool, config?.schema);
    const repository = new PostgresVaultRepository(pool, hostCollectionName, config?.schema, blobStore);
    return { repository, close };
  } catch (error) {
    await close().catch(() => undefined);
    throw error;
  }
}
