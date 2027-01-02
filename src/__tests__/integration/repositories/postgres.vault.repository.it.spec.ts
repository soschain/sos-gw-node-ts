// Flow contract: PostgreSQL preserves confidential vault records, indexed lookup, and patient-device transactions across repository instances. The shared Vault opener initializes the schema, uses that same repository and closes its pool exactly once.
import { DataType, newDb } from 'pg-mem';
import type { Pool } from 'pg';
import { buildExampleConfidentialJwe, buildExampleConfidentialStorageDoc } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { PostgresVaultRepository } from '../../../database/repositories/postgres/postgres.vault.repository';
import { openPostgresVault } from '../../../database/repositories/postgres/open-postgres-vault';
import { ensurePostgresVaultSchema } from '../../../database/repositories/postgres/postgres.schema';
import { getEnvSectionId } from '../../../utils/section-env';
import type { IConfidentialBlobStore } from '../../../database/storage/IConfidentialBlobStore';
import { StorageAdapterConfidentialBlobStore } from '../../../database/storage/storage-adapter-confidential-blob.store';
import { IpfsStorageAdapter } from '../../../database/storage/ipfs.storage.adapter';
import { CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV } from '../../../database/repositories/vault/confidential-storage-persistence';
import { createPatientDeviceAssociationPostgresRecords } from '../../../adapters/patient-device-association-records';

const HOST_COLLECTION = 'host-system-eu_vat_esx0000000x_system';
const TENANT_VAULT_ID = 'health-care_acme';
const SMALL_INLINE_THRESHOLD_BYTES = '64';
const LARGE_CIPHERTEXT = 'x'.repeat(512);

class InMemoryConfidentialBlobStore implements IConfidentialBlobStore {
  readonly provider = 'mem';
  private readonly blobs = new Map<string, Uint8Array>();

  async put(dataBytes: Uint8Array, contentType: string) {
    const blobRef = `blob-${this.blobs.size + 1}`;
    this.blobs.set(blobRef, dataBytes);
    return { blobRef, locator: `mem://${blobRef}`, contentType };
  }

  async get(blobRef: string) {
    const dataBytes = this.blobs.get(blobRef);
    if (!dataBytes) {
      throw new Error(`Missing test blob '${blobRef}'.`);
    }
    return { dataBytes, contentType: 'application/jose+json' };
  }
}

function expectHydratedConfidentialDoc(actual: unknown, expectedInlineDoc: ReturnType<typeof buildExampleConfidentialStorageDoc>): void {
  expect(actual).toEqual(expectedInlineDoc);
  expect((actual as { blob?: unknown }).blob).toBeUndefined();
}

function createPool(): Pool {
  const db = newDb({ autoCreateForeignKeyIndices: true });
  db.public.registerFunction({
    name: 'current_database',
    implementation: () => 'pg_mem',
  });
  db.public.registerFunction({
    name: 'pg_advisory_xact_lock',
    args: [DataType.bigint],
    returns: DataType.integer,
    impure: true,
    // PostgreSQL itself exercises lock contention in the real bootstrap proof.
    implementation: () => 0,
  });
  const adapter = db.adapters.createPg();
  return new adapter.Pool();
}

describe('PostgresVaultRepository (Integration)', () => {
  let pool: Pool;
  let repository: PostgresVaultRepository;
  let blobStore: InMemoryConfidentialBlobStore;
  const testConfidentialDoc = buildExampleConfidentialStorageDoc();

  beforeEach(async () => {
    delete process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV];
    pool = createPool();
    await ensurePostgresVaultSchema(pool, 'vault_test');
    blobStore = new InMemoryConfidentialBlobStore();
    repository = new PostgresVaultRepository(pool, HOST_COLLECTION, 'vault_test', blobStore);
  });

  afterEach(async () => {
    await pool.end();
  });

  it('reads a committed device record and its protected index through another repository instance', async () => {
    const records = createPatientDeviceAssociationPostgresRecords(repository, TENANT_VAULT_ID);
    const attribute = { name: 'protected-name', value: 'protected-value' };
    const document = buildExampleConfidentialStorageDoc({ indexed: { attributes: [attribute] } });
    await records.transact(document.id, async (current, save) => {
      expect(current).toBeUndefined();
      await save(document);
    });

    const reopened = new PostgresVaultRepository(pool, HOST_COLLECTION, 'vault_test', blobStore);
    const readback = createPatientDeviceAssociationPostgresRecords(reopened, TENANT_VAULT_ID);
    expect(await readback.read(document.id)).toEqual(document);
    expect(await readback.find(attribute, { limit: 1 })).toEqual([document]);
    expect(await readback.find(attribute, { limit: 1, after: document.id })).toEqual([]);
  });

  it('opens the shared repository over the supplied pool and closes it once', async () => {
    const sharedPool = createPool();
    const originalClose = sharedPool.end.bind(sharedPool);
    let closes = 0;
    sharedPool.end = async () => { closes++; await originalClose(); };
    const vault = await openPostgresVault(HOST_COLLECTION, {schema: 'shared_vault'}, undefined, () => sharedPool);
    try {
      expect(await vault.repository.put(TENANT_VAULT_ID, [{id: 'shared-record'}])).toBe(true);
      await expect(vault.repository.get(TENANT_VAULT_ID, 'shared-record')).resolves.toEqual({id: 'shared-record'});
    } finally {
      await Promise.all([vault.close(), vault.close()]);
    }
    expect(closes).toBe(1);
  });

  it('indexes a repeated attribute once and keeps the strongest uniqueness requirement', async () => {
    const attribute = { name: 'protected-card-index', value: 'protected-card-value' };
    const document = buildExampleConfidentialStorageDoc({
      indexed: { attributes: [attribute, { ...attribute, unique: true }, attribute] },
    });
    const records = createPatientDeviceAssociationPostgresRecords(repository, TENANT_VAULT_ID);
    await records.transact(document.id, async (_current, save) => save(document));

    expect(await records.find(attribute, { limit: 2 })).toEqual([document]);
    const indexes = await pool.query(
      'SELECT is_unique FROM "vault_test"."vault_document_indexes" WHERE document_id = $1',
      [document.id],
    );
    expect(indexes.rows).toEqual([{ is_unique: true }]);
  });

  it('puts a ConfidentialStorageDoc into a section and gets it back by id', async () => {
    const sectionId = getEnvSectionId('employees');

    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc], sectionId);
    const retrievedDoc = await repository.get(TENANT_VAULT_ID, testConfidentialDoc.id, sectionId);

    expectHydratedConfidentialDoc(retrievedDoc, testConfidentialDoc);

    const rawStored = await pool.query(
      'SELECT payload_json FROM "vault_test"."vault_documents" WHERE collection_name = $1 AND section_id = $2 AND document_id = $3',
      [TENANT_VAULT_ID, sectionId, testConfidentialDoc.id],
    );
    expect(rawStored.rows[0].payload_json.jwe).toBeDefined();
    expect(rawStored.rows[0].payload_json.blob).toBeUndefined();
  });

  it('updates an existing document when put is called again with the same id', async () => {
    const updatedDoc = buildExampleConfidentialStorageDoc({
      sequence: 1,
      jwe: {
        ...buildExampleConfidentialJwe(),
        ciphertext: 'updated',
      },
    });

    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc]);
    await repository.put(TENANT_VAULT_ID, [updatedDoc]);

    const retrievedDoc = await repository.get(TENANT_VAULT_ID, testConfidentialDoc.id);
    expectHydratedConfidentialDoc(retrievedDoc, updatedDoc);
  });

  it('externalizes oversized JWE payloads when the global inline threshold is lowered', async () => {
    process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV] = SMALL_INLINE_THRESHOLD_BYTES;
    const sectionId = getEnvSectionId('employees');
    const largeDoc = buildExampleConfidentialStorageDoc({
      jwe: {
        ...buildExampleConfidentialJwe(),
        ciphertext: LARGE_CIPHERTEXT,
      },
    });

    await repository.put(TENANT_VAULT_ID, [largeDoc], sectionId);

    const rawStored = await pool.query(
      'SELECT payload_json FROM "vault_test"."vault_documents" WHERE collection_name = $1 AND section_id = $2 AND document_id = $3',
      [TENANT_VAULT_ID, sectionId, largeDoc.id],
    );
    expect(rawStored.rows[0].payload_json.jwe).toBeUndefined();
    expect(rawStored.rows[0].payload_json.blob).toMatchObject({
      provider: 'mem',
      contentType: 'application/jose+json',
    });
  });

  it('supports the postgres + ipfs storage profile for oversized confidential payloads', async () => {
    process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV] = SMALL_INLINE_THRESHOLD_BYTES;
    const sectionId = getEnvSectionId('employees');
    const largeDoc = buildExampleConfidentialStorageDoc({
      jwe: {
        ...buildExampleConfidentialJwe(),
        ciphertext: LARGE_CIPHERTEXT,
      },
    });
    const storedBytes = new Map<string, Uint8Array>();
    const ipfsFetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input));
      const mfsPath = url.searchParams.get('arg') || '';
      const blobRef = mfsPath.split('/').pop() || '';
      if (url.pathname.endsWith('/files/write')) {
        storedBytes.set(blobRef, new Uint8Array(Buffer.from(JSON.stringify(largeDoc.jwe))));
        return new Response('{}', { status: 200 });
      }
      if (url.pathname.endsWith('/files/stat')) {
        return new Response(JSON.stringify({ Hash: `bafy-${blobRef}` }), { status: 200 });
      }
      if (url.pathname.endsWith('/files/read')) {
        const dataBytes = storedBytes.get(blobRef);
        if (!dataBytes) {
          return new Response('not found', { status: 404, statusText: 'Not Found' });
        }
        return new Response(Buffer.from(dataBytes), { status: 200 });
      }
      throw new Error(`Unexpected fetch call: ${url.toString()}`);
    }) as typeof fetch;
    const blobStore = new StorageAdapterConfidentialBlobStore(
      new IpfsStorageAdapter({
        apiUrl: 'http://127.0.0.1:5001',
        gatewayUrl: 'http://127.0.0.1:8080',
        fetchImpl: ipfsFetch,
      }),
      'ipfs',
    );
    repository = new PostgresVaultRepository(pool, HOST_COLLECTION, 'vault_test', blobStore);

    await repository.put(TENANT_VAULT_ID, [largeDoc], sectionId);

    const rawStored = await pool.query(
      'SELECT payload_json FROM "vault_test"."vault_documents" WHERE collection_name = $1 AND section_id = $2 AND document_id = $3',
      [TENANT_VAULT_ID, sectionId, largeDoc.id],
    );
    expect(rawStored.rows[0].payload_json.jwe).toBeUndefined();
    expect(rawStored.rows[0].payload_json.blob).toMatchObject({
      provider: 'ipfs',
      blobRef: expect.stringMatching(/^z/),
      contentType: 'application/jose+json',
    });

    const hydrated = await repository.get(TENANT_VAULT_ID, largeDoc.id, sectionId);
    expect(hydrated).toMatchObject({
      ...largeDoc,
      blob: {
        provider: 'ipfs',
        blobRef: rawStored.rows[0].payload_json.blob.blobRef,
      },
    });
    expect((hydrated as { jwe?: unknown }).jwe).toEqual(largeDoc.jwe);
  });

  it('finds a document by indexed attributes using the where query format', async () => {
    const sectionId = getEnvSectionId('employees');
    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc], sectionId);

    const results = await repository.query(TENANT_VAULT_ID, {
      sectionId,
      where: [{ name: 'hmac_for_email', value: 'hmac_for_test@example.com' }],
    });

    expect(results).toHaveLength(1);
    expectHydratedConfidentialDoc(results[0], testConfidentialDoc);
  });

  it('finds a document by indexed attributes using the legacy equals query format', async () => {
    const sectionId = getEnvSectionId('employees');
    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc], sectionId);

    const results = await repository.query(TENANT_VAULT_ID, {
      section: sectionId,
      equals: {
        'indexed.attributes': {
          name: 'hmac_for_email',
          value: 'hmac_for_test@example.com',
        },
      },
    });

    expect(results).toHaveLength(1);
    expectHydratedConfidentialDoc(results[0], testConfidentialDoc);
  });

  it('finds documents only when all query conditions match', async () => {
    const sectionId = getEnvSectionId('employees');
    const secondDoc = buildExampleConfidentialStorageDoc({
      id: 'doc-2',
      indexed: {
        attributes: [
          { name: 'hmac_for_role', value: 'hmac_for_admin' },
          { name: 'hmac_for_email', value: 'hmac_for_other@example.com', unique: true },
        ],
      },
    });
    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc, secondDoc], sectionId);

    const results = await repository.query(TENANT_VAULT_ID, {
      sectionId,
      where: [
        { name: 'hmac_for_role', value: 'hmac_for_admin' },
        { name: 'hmac_for_email', value: 'hmac_for_test@example.com' },
      ],
    });

    expect(results).toHaveLength(1);
    expectHydratedConfidentialDoc(results[0], testConfidentialDoc);
  });

  it('marks a document as deleted and purge clears deleted rows physically', async () => {
    const sectionId = getEnvSectionId('employees');
    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc], sectionId);

    const deleted = await repository.delete(TENANT_VAULT_ID, testConfidentialDoc.id, sectionId);
    const afterDelete = await repository.get(TENANT_VAULT_ID, testConfidentialDoc.id, sectionId);
    const listAfterDelete = await repository.getContainersInSection(TENANT_VAULT_ID, sectionId);

    expect(deleted).toBe(true);
    expect(afterDelete).toBeUndefined();
    expect(listAfterDelete).toHaveLength(0);

    const purged = await repository.purge(TENANT_VAULT_ID);
    expect(purged).toBe(true);

    const rawResult = await pool.query(
      'SELECT COUNT(*)::int AS count FROM "vault_test"."vault_documents" WHERE collection_name = $1',
      [TENANT_VAULT_ID],
    );
    expect(rawResult.rows[0].count).toBe(0);
  });

  it('resolves logical vault existence through the host tenants section', async () => {
    await repository.createNewVault({ id: HOST_COLLECTION });
    await repository.put(
      HOST_COLLECTION,
      [{ id: TENANT_VAULT_ID, tenant: 'acme' } as any],
      getEnvSectionId('tenants'),
    );

    await repository.put(TENANT_VAULT_ID, [testConfidentialDoc], getEnvSectionId('employees'));

    await expect(repository.vaultExists('host')).resolves.toBe(true);
    await expect(repository.vaultExists(TENANT_VAULT_ID)).resolves.toBe(true);
    await expect(repository.vaultExists('health-care_missing')).resolves.toBe(false);
  });
});
