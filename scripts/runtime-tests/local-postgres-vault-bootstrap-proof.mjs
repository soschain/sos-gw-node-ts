// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// 1. Start independent Vault openers against one empty local PostgreSQL schema.
// 2. Write through the opened Vault, close the writers and reopen for authoritative readback.
// 3. Force a broken schema definition, confirm bootstrap rolled back, and retry after repair.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { openPostgresVault } from '../../build/database/repositories/postgres/open-postgres-vault.js';

const databaseUrl = new URL(process.env.SOS_TEST_POSTGRES_URL ?? '');
assert.equal(databaseUrl.protocol, 'postgresql:');
assert.equal(databaseUrl.hostname, '127.0.0.1');

const config = {
  host: databaseUrl.hostname,
  port: Number(databaseUrl.port),
  database: databaseUrl.pathname.slice(1),
  user: decodeURIComponent(databaseUrl.username),
  password: decodeURIComponent(databaseUrl.password),
  ssl: false,
  maxPoolSize: 1,
};
const control = new Pool(config);
const run = randomUUID().replaceAll('-', '');
const schema = `vault_bootstrap_${run}`;
const brokenSchema = `vault_rollback_${run}`;
const host = `host-${run}`;
const vaultId = `vault-${run}`;
const resources = [];
const open = async target => {
  const resource = await openPostgresVault(host, {...config, schema: target});
  resources.push(resource);
  return resource;
};

try {
  const isolation = await control.query('SHOW default_transaction_isolation');
  assert.equal(isolation.rows[0].default_transaction_isolation, 'repeatable read');
  const simultaneous = await Promise.allSettled(Array.from({length: 8}, () => open(schema)));
  assert.deepEqual(simultaneous.filter(result => result.status === 'rejected').map(result => result.reason.code), [],
    'Every opener must succeed while the shared schema is empty.');

  const stored = {id: randomUUID()};
  assert.equal(await simultaneous[0].value.repository.put(vaultId, [stored]), true);
  await Promise.all(resources.splice(0).map(resource => resource.close()));
  const reopened = await open(schema);
  assert.deepEqual(await reopened.repository.get(vaultId, stored.id), stored);

  await control.query(`CREATE SCHEMA "${brokenSchema}"`);
  // A missing key on this pre-existing table forces later Vault DDL to fail.
  await control.query(`CREATE TABLE "${brokenSchema}".vault_sections (collection_name text, section_id text)`);
  await assert.rejects(open(brokenSchema), {code: '42830'});
  const rolledBack = await control.query('SELECT to_regclass($1) AS table', [`${brokenSchema}.vaults`]);
  assert.equal(rolledBack.rows[0].table, null, 'Earlier table creation must roll back with the failed bootstrap.');
  await control.query(`DROP TABLE "${brokenSchema}".vault_sections`);
  const recovered = await open(brokenSchema);
  assert.equal(await recovered.repository.put(vaultId, [stored]), true);
  assert.deepEqual(await recovered.repository.get(vaultId, stored.id), stored);
  assert.deepEqual(await reopened.repository.get(vaultId, stored.id), stored);
  console.log('Eight concurrent Vault openers, cold readback and atomic rollback passed.');
} finally {
  await Promise.all(resources.map(resource => resource.close()));
  try {
    await control.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    await control.query(`DROP SCHEMA IF EXISTS "${brokenSchema}" CASCADE`);
  } finally {
    await control.end();
  }
}
