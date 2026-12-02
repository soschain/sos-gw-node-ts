// Flow contract: the ordinary Gateway startup loads its operator-owned wallet
// provider, requires the tenant's reviewed profiles, and exposes only the
// wallet configurations validated against the exact authorization-server policy.
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportJWK, generateKeyPair } from 'jose';
import request from 'supertest';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { startServer } from '../../server';

it('boots the configured tenant issuer and advertises both reviewed employer credential types', async () => {
  const previous = process.env;
  const directory = await mkdtemp(join(tmpdir(), 'professional-wallet-startup-'));
  const origin = new URL(e.httpsBaseUrl).origin;
  const issuer = origin + '/authorization';
  const profile = { tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care',
    configurationId: 'occupation', vct: origin + '/types/occupation' };
  const reviewedIdentity = { configurationId: 'employer-identity', vct: origin + '/types/employer-identity' };
  const reviewedQualification = { configurationId: 'employer-qualification', vct: origin + '/types/employer-qualification' };
  const path = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const resource = origin + path;
  const credentialScope = 'reviewed-employer';
  const jwksUri = issuer + '/jwks';
  const factory = join(directory, 'provider.mjs');
  const metadata = {
    authorizationServer: { issuer, jwks_uri: jwksUri, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token',
      pushed_authorization_request_endpoint: issuer + '/par', response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'], code_challenge_methods_supported: ['S256'], dpop_signing_alg_values_supported: ['ES256'] },
    protectedResource: { resource, authorization_servers: [issuer], scopes_supported: [credentialScope],
      dpop_bound_access_tokens_required: true, dpop_signing_alg_values_supported: ['ES256'] },
  };
  process.env = { ...previous, HOST_EXTERNAL_DOMAIN: new URL(origin).host,
    PROFESSIONAL_WALLET_PROFILE_JSON: JSON.stringify(profile), PROFESSIONAL_WALLET_OFFER_SECRET: randomBytes(32).toString('base64url'),
    PROFESSIONAL_WALLET_AUTHORIZATION_PROVIDER_PATH: factory };
  delete process.env.PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON;
  delete process.env.PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL;
  delete process.env.PROFESSIONAL_WALLET_PRESENTATION_REQUEST_ORIGIN;

  let runtime: Awaited<ReturnType<typeof startServer>> | undefined;
  try {
    await expect(startServer({ listen: false })).rejects.toThrow(/configured review authority is required/i);
    process.env.PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL = origin + '/verifier';
    await expect(startServer({ listen: false })).rejects.toThrow(/certificate-backed wallet issuer/i);
    delete process.env.PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL;
    const keys = await generateKeyPair('ES256');
    process.env.PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON = JSON.stringify({
      tenantDid: e.didWeb, endpoint: origin + '/reviews', issuer: origin + '/review-authority',
      reviewedIdentity, reviewedQualification,
      jwks: { keys: [{ ...await exportJWK(keys.publicKey), alg: 'ES256', kid: e.resourceUuid }] },
    });
    await writeFile(factory, `
      export function createWalletAuthorizationCodeProvider() {
        return {
          configurationIds: ${JSON.stringify([reviewedIdentity.configurationId, reviewedQualification.configurationId])},
          verification: { accessTokenSigningAlgorithm: 'ES256',
            policy: ${JSON.stringify({ authorizationServerIssuer: issuer, resourceAudience: resource, credentialScope, jwksUri })} },
          discovery: ${JSON.stringify(metadata)},
          async prepareLaunch() { return undefined; },
          async resolveCommand() { return undefined; },
        };
      }
    `);
    runtime = await startServer({ listen: false });
    const response = await request(runtime.app).get('/.well-known/openid-credential-issuer' + path).expect(200);
    expect(response.body.credential_issuer).toBe(resource);
    expect(response.body.authorization_servers).toEqual([resource, issuer]);
    expect(response.body.credential_configurations_supported).toMatchObject({
      [profile.configurationId]: { vct: profile.vct },
      [reviewedIdentity.configurationId]: { vct: reviewedIdentity.vct, scope: credentialScope },
      [reviewedQualification.configurationId]: { vct: reviewedQualification.vct, scope: credentialScope },
    });
    expect(response.body.credential_configurations_supported[profile.configurationId]).not.toHaveProperty('scope');
    await request(runtime.app).post(path + '/_present').send({}).expect(404);
  } finally {
    await runtime?.shutdown();
    process.env = previous;
    await rm(directory, { recursive: true, force: true });
  }
});
