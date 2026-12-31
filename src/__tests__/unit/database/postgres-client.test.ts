// Flow contract: the configured Vault pool reads independently mounted password and trust files, enables certificate checks, and rejects ambiguous credentials or TLS-disabled trust settings before connecting.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPostgresPool } from '../../../database/repositories/postgres/postgres.client';
import { readOperationalPostgresConfig } from '../../../config/server-config';

describe('mounted PostgreSQL Vault identity', () => {
  const fixture = mkdtempSync(join(tmpdir(), 'sos-vault-pool-'));
  const passwordFile = join(fixture, 'password');
  const sslCaFile = join(fixture, 'ca.crt');
  const password = 'synthetic-pool-access';
  const certificate = 'synthetic CA file';
  const environment = {
    POSTGRES_HOST: 'vault.example.test', POSTGRES_PORT: '5432', POSTGRES_DB: 'vault',
    POSTGRES_USER: 'vault_runtime', POSTGRES_SSL: 'true',
    POSTGRES_SSL_CA_FILE: sslCaFile, POSTGRES_PASSWORD_FILE: passwordFile,
  };

  beforeAll(() => {
    writeFileSync(passwordFile, password + '\n', { mode: 0o600 });
    writeFileSync(sslCaFile, certificate);
  });
  afterAll(() => rmSync(fixture, { recursive: true, force: true }));

  it('binds mounted trust and password files to the real PostgreSQL pool', async () => {
    const config = readOperationalPostgresConfig(environment);
    expect(config).toMatchObject({host: 'vault.example.test', ssl: true, sslCaFile, passwordFile});
    const pool = createPostgresPool(config);
    try {
      expect(pool.options).toMatchObject({
        host: 'vault.example.test', password,
        ssl: { ca: Buffer.from(certificate), rejectUnauthorized: true },
      });
    } finally {
      await pool.end();
    }
  });

  it('refuses disabled TLS, relative paths and ambiguous passwords before connecting', () => {
    const config = readOperationalPostgresConfig(environment);
    expect(() => createPostgresPool({ ...config, ssl: false })).toThrow(/requires PostgreSQL TLS/);
    expect(() => createPostgresPool({ ...config, sslCaFile: 'ca.crt' })).toThrow(/absolute/);
    expect(() => createPostgresPool({ ...config, password: 'different-source' })).toThrow(/one PostgreSQL password source/);
    expect(() => createPostgresPool({ ...config, passwordFile: join(fixture, 'missing') })).toThrow(/password file/);
  });
});
