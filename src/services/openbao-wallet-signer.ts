import { createPublicKey, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

type WalletIssuer = Readonly<{
  tenantVaultId: string;
  tenantDid: string;
  credentialSigningAlgorithm?: string;
}>;

type OpenBaoWalletConfig = Readonly<{
  origin: string;
  mount: string;
  keyName: string;
  keyVersion: number;
  keyId: string;
  tenantVaultId: string;
  tenantDid: string;
  publicJwk: JsonWebKey;
}>;

const segment = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;
const keyReference = /^[^\s\p{Cc}]{1,256}$/u;
const algorithm = 'ML-DSA-65';
const unavailable = () => new Error('OpenBao wallet signing is unavailable.');

async function readSignature(response: Response, prefix: string): Promise<Buffer> {
  const reader = response.body?.getReader();
  if (!reader) throw unavailable();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      length += chunk.value.byteLength;
      if (length > 16 * 1024) {
        await reader.cancel();
        throw unavailable();
      }
      chunks.push(chunk.value);
    }
  } finally {
    reader.releaseLock();
  }
  const signature: unknown = JSON.parse(Buffer.concat(chunks, length).toString('utf8'))?.data?.signature;
  if (typeof signature !== 'string' || !signature.startsWith(prefix)) throw unavailable();
  const encoded = signature.slice(prefix.length);
  const decoded = Buffer.from(encoded, 'base64');
  if (decoded.length !== 3309 || decoded.toString('base64') !== encoded) throw unavailable();
  return decoded;
}

export function createOpenBaoWalletSigner(config: OpenBaoWalletConfig, getToken: () => Promise<string>) {
  const { origin, mount, keyName, keyVersion, keyId, tenantVaultId, tenantDid, publicJwk } = config;
  const endpoint = new URL(origin);
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.pathname !== '/'
    || endpoint.search || endpoint.hash || typeof mount !== 'string' || !segment.test(mount)
    || typeof keyName !== 'string' || !segment.test(keyName) || typeof keyId !== 'string' || !keyReference.test(keyId)
    || typeof tenantVaultId !== 'string' || !tenantVaultId || typeof tenantDid !== 'string' || !tenantDid.startsWith('did:')
    || !Number.isSafeInteger(keyVersion) || keyVersion < 1 || !publicJwk || publicJwk.kty !== 'AKP'
    || publicJwk.alg !== algorithm || Object.keys(publicJwk).length !== 3 || !('pub' in publicJwk)) {
    throw new Error('Invalid OpenBao wallet signer configuration.');
  }
  const publicKey = createPublicKey({ key: publicJwk, format: 'jwk' });
  const url = new URL(`/v1/${mount}/sign/${keyName}`, endpoint);
  const version = `vault:v${keyVersion}:`;

  function keyFor(tenant: WalletIssuer) {
    if (tenant.tenantVaultId !== tenantVaultId || tenant.tenantDid !== tenantDid
      || tenant.credentialSigningAlgorithm !== algorithm) throw unavailable();
    return { ...publicJwk, kid: keyId, alg: algorithm };
  }

  return {
    keyFor,
    async sign(tenant: WalletIssuer, encodedPayload: string, header: Readonly<Record<string, unknown>>) {
      keyFor(tenant);
      if (encodedPayload.length > 512 * 1024 || !/^[A-Za-z0-9_-]+$/u.test(encodedPayload)) throw unavailable();
      const encodedHeader = Buffer.from(JSON.stringify({ ...header, alg: algorithm, kid: keyId })).toString('base64url');
      const message = Buffer.from(`${encodedHeader}.${encodedPayload}`);
      try {
        const token = (await getToken()).trim();
        if (!token) throw unavailable();
        const response = await fetch(url, {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
          headers: { 'x-vault-token': token, 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ input: message.toString('base64'), key_version: keyVersion }),
        });
        if (!response.ok) {
          await response.body?.cancel();
          throw unavailable();
        }
        const signature = await readSignature(response, version);
        if (!verify(null, message, publicKey, signature)) throw unavailable();
        return `${message.toString()}.${signature.toString('base64url')}`;
      } catch {
        throw unavailable();
      }
    },
  };
}

export type OpenBaoWalletSigner = ReturnType<typeof createOpenBaoWalletSigner>;

export function readOpenBaoWalletSigner(environment: NodeJS.ProcessEnv, networkMode: string,
  profile?: { credentialSigningAlgorithm?: string }) {
  const json = environment.PROFESSIONAL_WALLET_OPENBAO_JSON;
  const tokenFile = environment.PROFESSIONAL_WALLET_OPENBAO_TOKEN_FILE;
  if (!json && !tokenFile) return undefined;
  const config: OpenBaoWalletConfig | null = JSON.parse(json ?? 'null');
  if (!config || config.mount !== `sos-${networkMode}` || !tokenFile || !isAbsolute(tokenFile)
    || profile?.credentialSigningAlgorithm !== algorithm) {
    throw new Error('Invalid OpenBao professional wallet deployment configuration.');
  }
  return createOpenBaoWalletSigner(config, () => readFile(tokenFile, 'utf8'));
}
