// Flow contract: concurrent writers preserve both updates in PostgreSQL, a failed batch rolls back, and a fresh process reads both the protected records and their index.
import assert from 'node:assert/strict';
import pg from 'pg';
import { buildExampleConfidentialStorageDoc } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { createPatientDeviceAssociationPostgresRecords } from '../../build/adapters/patient-device-association-records.js';
import { PostgresVaultRepository } from '../../build/database/repositories/postgres/postgres.vault.repository.js';
import { ensurePostgresVaultSchema } from '../../build/database/repositories/postgres/postgres.schema.js';

const [action, fixtureId] = process.argv.slice(2);
assert.ok(['write', 'read'].includes(action) && /^[a-f0-9]{32}$/u.test(fixtureId ?? ''), 'Select write or read and a unique 32-hex fixture identifier.');
assert.equal(process.env.POSTGRES_HOST, '127.0.0.1');
const schema = `device_probe_${fixtureId}`;
const poolOptions = {
  host: process.env.POSTGRES_HOST,
  port: Number(process.env.POSTGRES_PORT),
  user: process.env.POSTGRES_USER,
  password: process.env.POSTGRES_PASSWORD,
  database: process.env.POSTGRES_DB,
  connectionTimeoutMillis: 5000,
};
const primary = new pg.Pool(poolOptions);
const peer = new pg.Pool(poolOptions);
const openRecords = pool => createPatientDeviceAssociationPostgresRecords(new PostgresVaultRepository(pool, schema, schema), schema);
const records = openRecords(primary);
const concurrent = openRecords(peer);
const indexed = { attributes: buildExampleConfidentialStorageDoc().indexed.attributes.filter(attribute => !attribute.unique) };
const device = buildExampleConfidentialStorageDoc({ indexed });
const withdrawal = buildExampleConfidentialStorageDoc({ indexed, id: example.resourceUuid });
const rolledBack = buildExampleConfidentialStorageDoc({ indexed, id: example.wearableUuid });
const increment = async (current, write) => {
  assert.ok(current?.jwe);
  await write({ ...current, sequence: current.sequence + 1 });
};

try {
  if (action === 'write') {
    await ensurePostgresVaultSchema(primary, schema);
    await records.transactRecords([device.id, withdrawal.id], transaction => transaction.commit([device, withdrawal]));
    await Promise.all([records.transact(device.id, increment), concurrent.transact(device.id, increment)]);

    const abort = new Error('Abort the fixture batch.');
    await assert.rejects(records.transactRecords([device.id, rolledBack.id], async transaction => {
      const current = await transaction.read(device.id);
      assert.equal(current.sequence, 2);
      await transaction.commit([{ ...current, sequence: 3 }, rolledBack]);
      throw abort;
    }), error => error === abort);
  }

  assert.deepEqual(await concurrent.read(device.id), { ...device, sequence: 2 });
  assert.deepEqual(await concurrent.read(withdrawal.id), withdrawal);
  assert.equal(await concurrent.read(rolledBack.id), undefined);
  const attribute = { name: device.indexed.attributes[0].name, value: device.indexed.attributes[0].value };
  const [first] = await concurrent.find(attribute, { limit: 1 });
  const [second] = await concurrent.find(attribute, { limit: 1, after: first.id });
  assert.deepEqual(new Set([first.id, second.id]), new Set([device.id, withdrawal.id]));
  assert.deepEqual(await concurrent.find(attribute, { limit: 1, after: second.id }), []);
  console.log(JSON.stringify({ action, sequence: 2, records: 2, rolledBack: true }));
} finally {
  if (action === 'read') await primary.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await Promise.all([primary.end(), peer.end()]);
}
