import { randomUUID } from 'node:crypto';
import { canonicalRequestDigest, verifyPinnedJwt, type PinnedVerificationKeySet } from 'antifraud-data-utils-ts/clearing-house';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import type { ProfessionalQualification } from 'antifraud-data-utils-ts/identity-assurance';
import { isJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import type { EmployerIdentityWalletApproval, EmployerQualificationWalletApproval } from '../managers/ProfessionalWalletIssuanceManager';
import type { EmployerWalletProfile } from '../routes/professional-wallet';

type RegisteredEmployee = Parameters<EmployerIdentityWalletApproval['readApproval']>[0];
type Config = Readonly<{
  tenantDid: string;
  issuer: string;
  endpoint: string;
  jwks: PinnedVerificationKeySet;
  reviewedIdentity?: EmployerWalletProfile;
  reviewedQualification?: EmployerWalletProfile;
}>;

function isRecord(input: unknown): input is Record<string, unknown> {
  return !!input && typeof input === 'object' && !Array.isArray(input);
}

function isProfile(profile: unknown): profile is EmployerWalletProfile {
  return isRecord(profile) && typeof profile.configurationId === 'string' && /^[A-Za-z0-9_-]{1,100}$/u.test(profile.configurationId)
    && typeof profile.vct === 'string' && /^https:\/\/[^\s#?]+$/u.test(profile.vct)
    && (profile.credentialSigningAlgorithm === undefined || profile.credentialSigningAlgorithm === 'ES256'
      || profile.credentialSigningAlgorithm === 'ES384' || profile.credentialSigningAlgorithm === 'ML-DSA-65');
}

export function readReviewedWalletAuthority(environment: NodeJS.ProcessEnv, allowLoopbackTest = false): Config | undefined {
  const serialized = environment.PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON;
  if (!serialized) return undefined;
  const invalid = () => new Error('Invalid reviewed wallet authority configuration.');
  let parsed: unknown;
  try { parsed = JSON.parse(serialized); } catch { throw invalid(); }
  if (!isRecord(parsed) || typeof parsed.tenantDid !== 'string' || !/^did:[^\s]+$/u.test(parsed.tenantDid)
    || typeof parsed.issuer !== 'string' || !parsed.issuer || typeof parsed.endpoint !== 'string'
    || !isRecord(parsed.jwks) || !Array.isArray(parsed.jwks.keys) || !parsed.jwks.keys.length) throw invalid();
  let endpoint: URL;
  try { endpoint = new URL(parsed.endpoint); } catch { throw invalid(); }
  const loopbackTest = allowLoopbackTest && process.env.NODE_ENV === 'test' && endpoint.protocol === 'http:'
    && endpoint.hostname === '127.0.0.1';
  if ((endpoint.protocol !== 'https:' && !loopbackTest) || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) throw invalid();
  const keys = parsed.jwks.keys;
  if (keys.some(key => !isRecord(key) || typeof key.kid !== 'string' || !key.kid
    || ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'].some(name => Object.hasOwn(key, name)))
    || new Set(keys.map(key => key.kid)).size !== keys.length) throw invalid();
  const { reviewedIdentity, reviewedQualification } = parsed;
  if ((reviewedIdentity === undefined && reviewedQualification === undefined)
    || (reviewedIdentity !== undefined && !isProfile(reviewedIdentity))
    || (reviewedQualification !== undefined && !isProfile(reviewedQualification))) throw invalid();
  return { tenantDid: parsed.tenantDid, issuer: parsed.issuer, endpoint: endpoint.href, jwks: { keys }, reviewedIdentity, reviewedQualification };
}

async function readBoundedJwt(response: Response): Promise<string> {
  if (!response.body || response.headers.get('content-type')?.split(';')[0].trim() !== 'application/jwt') {
    throw new Error('Reviewed wallet authority must return a signed JWT.');
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const result = await reader.read();
      if (result.done) break;
      length += result.value.byteLength;
      if (length > 65_536) {
        await reader.cancel();
        throw new Error('Reviewed wallet authority receipt exceeds its size limit.');
      }
      chunks.push(result.value);
    }
    return Buffer.concat(chunks).toString('utf8').trim();
  } finally { reader.releaseLock(); }
}

/** Current reviewed identity and qualification evidence are read through a pinned tenant authority. */
export function createReviewedWalletAuthority(config: Config, options: {
  sign(employee: RegisteredEmployee, claims: Record<string, unknown>): Promise<string>;
  cryptography?: ICryptography;
  now?: () => number;
}) {
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  async function read(employee: RegisteredEmployee, configurationId: string) {
    if (employee.tenantDid !== config.tenantDid) return undefined;
    const body = { tenant_did: employee.tenantDid, employee_id: employee.employeeId,
      holder_reference: employee.actorDid, client_id: employee.clientId, configuration_id: configurationId, nonce: randomUUID() };
    const requestHash = canonicalRequestDigest(body);
    const issuedAt = now();
    const assertion = await options.sign(employee, { iss: employee.tenantDid, sub: employee.tenantDid,
      aud: config.endpoint, iat: issuedAt, exp: issuedAt + 60, jti: randomUUID(), request_hash: requestHash });
    const response = await fetch(config.endpoint, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: { 'content-type': 'application/json', accept: 'application/jwt', authorization: `Bearer ${assertion}`, 'cache-control': 'no-store' },
      body: JSON.stringify(body),
    });
    if (response.status === 404) return undefined;
    if (!response.ok) throw new Error('Reviewed wallet authority is unavailable.');
    const payload = await verifyPinnedJwt(await readBoundedJwt(response), config.jwks, config.issuer, now(), {
      audience: employee.tenantDid, cryptography: options.cryptography,
    });
    if (payload.aud !== employee.tenantDid || payload.sub !== employee.actorDid || payload.request_hash !== requestHash
      || !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) || payload.exp! <= payload.iat!
      || payload.exp! - payload.iat! > 60 || typeof payload.revision !== 'string' || !payload.revision.trim()
      || !isJwkThumbprintSha256Urn(payload.wallet_key_thumbprint)) {
      throw new Error('Reviewed wallet receipt does not match the current request.');
    }
    return { payload, binding: { revision: payload.revision, walletKeyThumbprint: payload.wallet_key_thumbprint as string } };
  }

  const identity = config.reviewedIdentity;
  const qualification = config.reviewedQualification;
  return {
    reviewedIdentity: identity && {
      ...identity,
      async readApproval(employee: RegisteredEmployee) {
        const result = await read(employee, identity.configurationId);
        if (!result) return undefined;
        const { claims } = result.payload;
        if (!isRecord(claims) || Object.values(claims).some(value => typeof value !== 'string')) {
          throw new Error('Reviewed identity claims are invalid.');
        }
        return { ...result.binding, claims: claims as Readonly<Record<string, string>> };
      },
    },
    reviewedQualification: qualification && {
      ...qualification,
      async readApproval(employee: RegisteredEmployee) {
        const result = await read(employee, qualification.configurationId);
        if (!result) return undefined;
        if (!isRecord(result.payload.qualification)) throw new Error('Reviewed qualification claims are invalid.');
        // The issuance manager validates the canonical qualification and exact subject before using it.
        return { ...result.binding, qualification: result.payload.qualification as ProfessionalQualification };
      },
    },
  };
}
