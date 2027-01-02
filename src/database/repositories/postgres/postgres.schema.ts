import { createHash } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';

function quoteIdentifier(identifier: string): string {
  return `"${identifier.replace(/"/g, '""')}"`;
}

export function resolvePostgresSchema(schema?: string): string {
  return schema && schema.trim() ? schema.trim() : 'public';
}

export async function ensurePostgresVaultSchema(pool: Pool, schema?: string): Promise<void> {
  const schemaName = resolvePostgresSchema(schema);
  const lockKey = createHash('sha256').update('sos-vault-schema:').update(schemaName).digest().readBigInt64BE().toString();
  const client = await pool.connect();
  let discardClient = false;
  try {
    // A caller that waits for another opener must observe the DDL it committed.
    await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await client.query('SELECT pg_advisory_xact_lock($1::bigint)', [lockKey]);
    await createVaultObjects(client, quoteIdentifier(schemaName));
    await client.query('COMMIT');
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      discardClient = true;
    }
    throw error;
  } finally {
    client.release(discardClient);
  }
}

async function createVaultObjects(client: PoolClient, qualifiedSchema: string): Promise<void> {
  await client.query(`CREATE SCHEMA IF NOT EXISTS ${qualifiedSchema}`);
  await client.query(`
    CREATE TABLE IF NOT EXISTS ${qualifiedSchema}.vaults (
      collection_name TEXT PRIMARY KEY,
      config_json JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await client.query(`
    CREATE TABLE IF NOT EXISTS ${qualifiedSchema}.vault_sections (
      collection_name TEXT NOT NULL,
      section_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (collection_name, section_id),
      FOREIGN KEY (collection_name)
        REFERENCES ${qualifiedSchema}.vaults(collection_name)
        ON DELETE CASCADE
    )
  `);
  await client.query(`
    CREATE TABLE IF NOT EXISTS ${qualifiedSchema}.vault_documents (
      collection_name TEXT NOT NULL,
      section_id TEXT NOT NULL,
      document_id TEXT NOT NULL,
      payload_json JSONB NOT NULL,
      deleted_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (collection_name, section_id, document_id),
      FOREIGN KEY (collection_name, section_id)
        REFERENCES ${qualifiedSchema}.vault_sections(collection_name, section_id)
        ON DELETE CASCADE
    )
  `);
  await client.query(`
    CREATE TABLE IF NOT EXISTS ${qualifiedSchema}.vault_document_indexes (
      collection_name TEXT NOT NULL,
      section_id TEXT NOT NULL,
      document_id TEXT NOT NULL,
      attr_name TEXT NOT NULL,
      attr_value TEXT NOT NULL,
      is_unique BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (collection_name, section_id, document_id, attr_name, attr_value),
      FOREIGN KEY (collection_name, section_id, document_id)
        REFERENCES ${qualifiedSchema}.vault_documents(collection_name, section_id, document_id)
        ON DELETE CASCADE
    )
  `);
  await client.query(`
    CREATE INDEX IF NOT EXISTS idx_vault_documents_section
      ON ${qualifiedSchema}.vault_documents (collection_name, section_id)
  `);
  await client.query(`
    CREATE INDEX IF NOT EXISTS idx_vault_documents_retention
      ON ${qualifiedSchema}.vault_documents (collection_name, section_id, (payload_json -> 'retentionExpiresAtSeconds'))
      WHERE (payload_json -> 'retentionExpiresAtSeconds') IS NOT NULL
  `);
  await client.query(`
    CREATE INDEX IF NOT EXISTS idx_vault_indexes_lookup
      ON ${qualifiedSchema}.vault_document_indexes (collection_name, section_id, attr_name, attr_value)
  `);
  await client.query(`
    CREATE INDEX IF NOT EXISTS idx_vault_indexes_document
      ON ${qualifiedSchema}.vault_document_indexes (collection_name, section_id, document_id)
  `);
  await client.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_vault_indexes_unique_attr
      ON ${qualifiedSchema}.vault_document_indexes (collection_name, section_id, attr_name, attr_value)
      WHERE is_unique = true
  `);
}