import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { checkServerIdentity } from 'node:tls';
import { Pool, type PoolConfig } from 'pg';
import type { IServerConfig } from '../../../config';

function readMountedFile(path: string, purpose: 'password' | 'TLS CA'): Buffer {
  if (!isAbsolute(path)) {
    throw new Error('The PostgreSQL ' + purpose + ' file requires an absolute path.');
  }
  try {
    return readFileSync(path);
  } catch {
    throw new Error('The PostgreSQL ' + purpose + ' file could not be read.');
  }
}

export function createPostgresPool(config?: IServerConfig['postgres']): Pool {
  const { host, port, database, user, passwordFile, ssl, sslCaFile, maxPoolSize } = config ?? {};
  let password = config?.password;
  if (passwordFile !== undefined) {
    if (password) throw new Error('Configure only one PostgreSQL password source.');
    password = readMountedFile(passwordFile, 'password').toString('utf8').replace(/\r?\n$/u, '');
    if (!password) throw new Error('The PostgreSQL password file is empty.');
  }

  const poolConfig: PoolConfig = { host, port, database, user, password, max: maxPoolSize };
  if (sslCaFile !== undefined) {
    if (!ssl) throw new Error('A PostgreSQL CA file requires PostgreSQL TLS.');
    if (!host?.trim()) throw new Error('PostgreSQL TLS verification requires a configured host.');
    const ca = readMountedFile(sslCaFile, 'TLS CA');
    if (!ca.length) throw new Error('The PostgreSQL TLS CA file is empty.');
    poolConfig.ssl = {
      ca,
      rejectUnauthorized: true,
      checkServerIdentity: (_servername, peer) => checkServerIdentity(host, peer),
    };
  } else if (ssl) {
    poolConfig.ssl = { rejectUnauthorized: false };
  }

  return new Pool(poolConfig);
}
