import { createOpenId4VciIssuer, type WalletIssuanceCommand, type WalletOfferStore } from 'antifraud-sdk-node-ts';
import * as walletSdk from 'antifraud-sdk-node-ts';
import { Router, type RequestHandler } from 'express';
import { type ProfessionalCredentialSigningAlgorithm, type ProfessionalWalletIssuanceManager, type ProfessionalWalletTenant, WalletAuthorizationError } from '../managers/ProfessionalWalletIssuanceManager';
import type { ITenantsManager } from '../managers/ITenantsManager';
import { getTenantVaultId } from '../utils/tenant';
import { validateProfessionalWalletIssuerCertificate } from '../utils/professional-wallet-certificate';

const walletHolderProofAlgorithms = ['ES256', 'ES384', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65'] as const;
type WalletHolderProofAlgorithm = typeof walletHolderProofAlgorithms[number];

type WalletProfile = Readonly<{
  tenantId: string;
  jurisdiction: string;
  sector: string;
  configurationId: string;
  vct: string;
  credentialSigningAlgorithm?: ProfessionalCredentialSigningAlgorithm;
  holderProofAlgorithms?: readonly WalletHolderProofAlgorithm[];
}>;

export type EmployerWalletProfile = Pick<WalletProfile, 'configurationId' | 'vct' | 'credentialSigningAlgorithm' | 'holderProofAlgorithms'>;

/** Requests the ES256 credential key at tenant provisioning if an enabled SD-JWT profile needs it. */
export function resolveProfessionalWalletEs256TenantVaultId(
  occupation?: WalletProfile,
  ...reviewedProfiles: (EmployerWalletProfile | undefined)[]
): string | undefined {
  if (occupation && [occupation, ...reviewedProfiles].some(profile => profile && (profile.credentialSigningAlgorithm ?? 'ES256') === 'ES256')) {
    return getTenantVaultId(occupation.sector, occupation.tenantId);
  }
  return undefined;
}

/** Separation between a verified external access token and current tenant approval. */
export type ProfessionalWalletAuthorizationCode = Readonly<{
  verification: Readonly<{
    policy: Readonly<{ authorizationServerIssuer: string; resourceAudience: string; credentialScope: string; jwksUri: string }>;
    accessTokenSigningAlgorithm: 'ES256' | 'RS256';
    fetch?: typeof fetch;
    reserveProof(reference: string, ttlSeconds: number): Promise<boolean>;
  }>;
  configurationIds: readonly string[];
  /** Register the approved command with the external authorization server and return opaque issuer state. */
  prepareLaunch?(tenant: ProfessionalWalletTenant, command: WalletIssuanceCommand): Promise<string | undefined>;
  /** Trusted authorization-server and protected-resource metadata selected by the host. */
  discovery?: Readonly<{ authorizationServer: unknown; protectedResource: unknown }>;
  resolveCommand(access: Readonly<{ issuer: string; subject: string; clientId: string; tokenId: string; expiresAt: number }>,
    tenant: ProfessionalWalletTenant): Promise<WalletIssuanceCommand | undefined>;
}>;

type WalletProfileProof = Readonly<{ clientId: string; presentation: string }>;
type AgeIssuerContext = Pick<ProfessionalWalletTenant, 'tenantDid' | 'tenantVaultId' | 'authorizationAudience'>;
type WalletHolderKey = Parameters<Parameters<typeof createOpenId4VciIssuer>[0]['issue']>[1];
type AgeCredentialIssuer = Readonly<{
  configurationId: string;
  doctype: string;
  authorize(context: AgeIssuerContext, input: WalletProfileProof): Promise<WalletIssuanceCommand>;
  issue(context: AgeIssuerContext, command: WalletIssuanceCommand, holderKey: WalletHolderKey): Promise<string | undefined>;
}>;

function isProfile(value: unknown): value is WalletProfile {
  const profile = value as WalletProfile | undefined;
  return Boolean(profile && typeof profile.tenantId === 'string' && /^[A-Za-z0-9_-]{1,100}$/u.test(profile.tenantId)
    && profile.tenantId !== 'host' && typeof profile.jurisdiction === 'string' && /^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(profile.jurisdiction)
    && typeof profile.sector === 'string' && /^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(profile.sector)
    && typeof profile.configurationId === 'string' && /^[A-Za-z0-9_-]{1,100}$/u.test(profile.configurationId)
    && (profile.credentialSigningAlgorithm === undefined || profile.credentialSigningAlgorithm === 'ES256'
      || profile.credentialSigningAlgorithm === 'ES384' || profile.credentialSigningAlgorithm === 'ML-DSA-65')
    && (profile.holderProofAlgorithms === undefined || (Array.isArray(profile.holderProofAlgorithms)
      && profile.holderProofAlgorithms.length > 0
      && new Set(profile.holderProofAlgorithms).size === profile.holderProofAlgorithms.length
      && profile.holderProofAlgorithms.every(algorithm => walletHolderProofAlgorithms.includes(algorithm))))
    && typeof profile.vct === 'string' && /^https:\/\/[^\s#?]+$/u.test(profile.vct));
}

export function readProfessionalWalletProfile(environment: NodeJS.ProcessEnv) {
  const profileJson = environment.PROFESSIONAL_WALLET_PROFILE_JSON;
  const encodedSecret = environment.PROFESSIONAL_WALLET_OFFER_SECRET;
  const publicOrigin = environment.PROFESSIONAL_WALLET_PUBLIC_ORIGIN;
  const certificatesJson = environment.PROFESSIONAL_WALLET_ISSUER_CERTIFICATES_JSON;
  if (!profileJson && !encodedSecret && !publicOrigin && !certificatesJson) return undefined;
  const profile: unknown = JSON.parse(profileJson || 'null');
  const secret = Buffer.from(encodedSecret ?? '', 'base64url');
  if (!isProfile(profile) || secret.length < 32 || secret.toString('base64url') !== encodedSecret) {
    throw new Error('Invalid professional wallet issuer configuration.');
  }
  const issuerCertificates: unknown = certificatesJson ? JSON.parse(certificatesJson) : undefined;
  return { profile, secret, publicOrigin, issuerCertificates };
}

function hasOnly(body: unknown, names: string[]): body is Record<string, unknown> {
  return Boolean(body && typeof body === 'object' && !Array.isArray(body)
    && Object.keys(body).length === names.length && names.every(name => Object.hasOwn(body, name)));
}

export function createProfessionalWalletRouter(options: {
  profile: WalletProfile;
  apiBase: string;
  publicOrigin?: string;
  secret: Uint8Array;
  issuerCertificates?: unknown;
  store: WalletOfferStore;
  manager: Pick<ProfessionalWalletIssuanceManager, 'begin' | 'reserve' | 'issue'>;
  proofOfAge?: AgeCredentialIssuer;
  reviewedIdentity?: EmployerWalletProfile;
  reviewedQualification?: EmployerWalletProfile;
  authorizationCode?: ProfessionalWalletAuthorizationCode;
  presentation?: Readonly<{
    start: ProfessionalWalletIssuanceManager['startPresentation'];
    check: ProfessionalWalletIssuanceManager['checkPresentation'];
  }>;
  tenants: Pick<ITenantsManager, 'isTenantOperational' | 'getTenantDid'>;
}) {
  const router = Router({ caseSensitive: true, strict: true });
  const { profile, manager, tenants, proofOfAge, reviewedIdentity, reviewedQualification, authorizationCode } = options;
  const reviewedProfiles = [reviewedIdentity, reviewedQualification].filter((candidate): candidate is EmployerWalletProfile => Boolean(candidate));
  const profiles = [profile, ...reviewedProfiles];
  const sdkProofAlgorithms = (walletSdk as { walletHolderProofAlgorithms?: readonly string[] }).walletHolderProofAlgorithms;
  if (profiles.some(profile => profile.holderProofAlgorithms?.some(algorithm => algorithm !== 'ES256'
    && !sdkProofAlgorithms?.includes(algorithm)))) {
    throw new Error('Configured holder proof algorithms require a compatible Antifraud SDK.');
  }
  if (reviewedProfiles.some(candidate => !isProfile({ ...profile, ...candidate }))
      || new Set(profiles.map(candidate => candidate.vct)).size !== profiles.length) {
    throw new Error('Invalid or overlapping employer wallet credential types.');
  }
  const configurationIds = profiles.map(candidate => candidate.configurationId);
  if (proofOfAge) configurationIds.push(proofOfAge.configurationId);
  if (new Set(configurationIds).size !== configurationIds.length) {
    throw new Error('Wallet credentials require distinct wallet configurations.');
  }
  const professionalProfiles = new Map(profiles.map(candidate => [candidate.configurationId, candidate]));
  const tenantVaultId = getTenantVaultId(profile.sector, profile.tenantId);
  const root = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const apiOrigin = new URL(options.apiBase);
  const publicOrigin = new URL(options.publicOrigin ?? apiOrigin.origin);
  const loopback = ['127.0.0.1', 'localhost'].includes(apiOrigin.hostname) && publicOrigin.hostname === apiOrigin.hostname;
  if (publicOrigin.protocol !== 'https:' || publicOrigin.href !== publicOrigin.origin + '/'
    || (publicOrigin.origin !== apiOrigin.origin && !loopback)) {
    throw new Error('Professional wallet issuer requires the public HTTPS gateway origin.');
  }
  const authorizationAudience = new URL(root + '/_authorize', apiOrigin).href;
  const ageAction = root + '/_authorize-proof-of-age';
  const ageAudience = new URL(ageAction, apiOrigin).href;
  const credentialIssuer = new URL(root, publicOrigin).href;
  const issuerCertificate = options.issuerCertificates === undefined ? undefined
    : validateProfessionalWalletIssuerCertificate(options.issuerCertificates, credentialIssuer);
  const certificateMatches = (selected: EmployerWalletProfile) =>
    issuerCertificate?.algorithm === (selected.credentialSigningAlgorithm ?? 'ES256');
  if (issuerCertificate && !profiles.some(certificateMatches)) {
    throw new Error('Professional wallet issuer certificates require a matching ECDSA credential configuration.');
  }
  if (options.presentation && (!issuerCertificate || !reviewedProfiles.some(certificateMatches))) throw new Error('Professional wallet presentations require a certificate-backed reviewed credential.');
  async function tenant(configurationId: string): Promise<ProfessionalWalletTenant | undefined> {
    const selected = professionalProfiles.get(configurationId);
    if (!selected) return undefined;
    const tenantDid = await tenants.getTenantDid(tenantVaultId);
    if (!tenantDid || !await tenants.isTenantOperational(tenantVaultId)) return undefined;
    const credentialSigningAlgorithm = selected.credentialSigningAlgorithm ?? 'ES256';
    return { tenantVaultId, tenantDid, authorizationAudience, configurationId, vct: selected.vct,
      credentialSigningAlgorithm, ...(issuerCertificate && certificateMatches(selected) && { issuerCertificate }) };
  }

  const externalConfigurations = new Set(authorizationCode?.configurationIds);
  if (authorizationCode && !Object.hasOwn(walletSdk, 'createCredentialAuthorizationCodeVerifier')) {
    throw new Error('Professional authorization-code issuance requires an Antifraud SDK with authorization-code support.');
  }
  if (authorizationCode && (!externalConfigurations.size || [...externalConfigurations].some(id =>
    !reviewedProfiles.some(reviewed => reviewed.configurationId === id)))) {
    throw new Error('External authorization requires an enabled reviewed wallet configuration.');
  }
  const credentialConfigurations = Object.fromEntries([...professionalProfiles.values()].map(selected => [
    selected.configurationId, {
      format: 'dc+sd-jwt' as const,
      vct: selected.vct,
      ...(authorizationCode && externalConfigurations.has(selected.configurationId) && {
        scope: authorizationCode.verification.policy.credentialScope,
      }),
      credential_signing_alg_values_supported: [selected.credentialSigningAlgorithm ?? 'ES256'],
      ...(selected.holderProofAlgorithms && { holderProofAlgorithms: selected.holderProofAlgorithms }),
    },
  ]));
  const ageCredentialConfiguration = proofOfAge && {
    format: 'mso_mdoc' as const,
    doctype: proofOfAge.doctype,
    credential_signing_alg_values_supported: [-7],
  };
  const externalAuthorization = authorizationCode && {
    verification: authorizationCode.verification,
    ...(authorizationCode.discovery && { discovery: authorizationCode.discovery }),
    configurationIds: [...externalConfigurations],
    async resolveCommand(access: Parameters<ProfessionalWalletAuthorizationCode['resolveCommand']>[0], configurationId: string) {
      if (!externalConfigurations.has(configurationId)) return undefined;
      const context = await tenant(configurationId);
      return context && authorizationCode.resolveCommand(access, context);
    },
  };
  const issuer = createOpenId4VciIssuer({
    credentialIssuer, store: options.store, secret: options.secret,
    ...(externalAuthorization && { authorizationCode: externalAuthorization }),
    credentialConfigurations: {
      ...credentialConfigurations,
      ...(proofOfAge && ageCredentialConfiguration && { [proofOfAge.configurationId]: ageCredentialConfiguration }),
    },
    async issue(command, holderKey, configurationId) {
      const context = await tenant(configurationId === proofOfAge?.configurationId ? profile.configurationId : configurationId);
      if (!context) return undefined;
      try {
        if (proofOfAge && configurationId === proofOfAge.configurationId) {
          return await proofOfAge.issue({ ...context, authorizationAudience: ageAudience }, command, holderKey);
        }
        return (await manager.issue(context, command, holderKey)).credential;
      } catch (error) {
        if (error instanceof WalletAuthorizationError) return undefined;
        throw error;
      }
    },
  });

  const createAuthorizationCodeOffer = 'createAuthorizationCodeOffer' in issuer
    && typeof issuer.createAuthorizationCodeOffer === 'function' ? issuer.createAuthorizationCodeOffer : undefined;
  if (authorizationCode?.discovery && !createAuthorizationCodeOffer) {
    throw new Error('Configured wallet discovery requires an Antifraud SDK with external issuer metadata support.');
  }
  if (authorizationCode?.prepareLaunch && !authorizationCode.discovery) {
    throw new Error('Wallet launch requires validated authorization-server discovery.');
  }

  function authorizeOffer(
    prepare: (context: ProfessionalWalletTenant, input: WalletProfileProof) => Promise<Readonly<{
      command: WalletIssuanceCommand; configurationId: string;
    }>>,
    allowConfigurationSelection = false,
  ): RequestHandler {
    return async (request, response) => {
      response.set('Cache-Control', 'no-store');
      if (!request.is('application/json')) return response.status(415).json({ error: 'invalid_request' });
      const body: unknown = request.body;
      const external = allowConfigurationSelection
        && hasOnly(body, ['client_id', 'vp_token', 'credential_configuration_id', 'grant_type']);
      const fields = hasOnly(body, ['client_id', 'vp_token'])
        || (allowConfigurationSelection && hasOnly(body, ['client_id', 'vp_token', 'credential_configuration_id']))
        || (external && body.grant_type === 'authorization_code');
      if (!fields || typeof body.client_id !== 'string' || !body.client_id || body.client_id.length > 256
        || typeof body.vp_token !== 'string' || !body.vp_token || body.vp_token.length > 32_768) {
        return response.status(400).json({ error: 'invalid_request' });
      }
      const requestedConfiguration = body.credential_configuration_id;
      if (requestedConfiguration !== undefined &&
        (typeof requestedConfiguration !== 'string' || !/^[A-Za-z0-9_-]{1,100}$/u.test(requestedConfiguration))) {
        return response.status(400).json({ error: 'invalid_request' });
      }
      const prepareLaunch = authorizationCode?.prepareLaunch;
      if (external && (!requestedConfiguration || !externalConfigurations.has(requestedConfiguration)
        || !prepareLaunch || !createAuthorizationCodeOffer)) {
        return response.status(403).json({ error: 'access_denied' });
      }
      try {
        const context = await tenant(requestedConfiguration ?? profile.configurationId);
        if (context) {
          const { command, configurationId } = await prepare(context, { clientId: body.client_id, presentation: body.vp_token });
          if (external && prepareLaunch && createAuthorizationCodeOffer && configurationId === requestedConfiguration) {
            const issuerState = await prepareLaunch(context, command);
            if (issuerState) {
              return response.status(201).json({ credentialOffer: createAuthorizationCodeOffer(configurationId, issuerState) });
            }
          } else if (!external) {
            return response.status(201).json(await issuer.prepare(command, configurationId));
          }
        }
      } catch { /* Never disclose device, evidence or ledger details. */ }
      return response.status(403).json({ error: 'access_denied' });
    };
  }

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/_authorize:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Prepare a tenant wallet offer for a registered professional profile
   *     description: Accepts a short-lived signed registered-profile presentation for the configured tenant and exact authorization audience. A configuration ID may select an enabled reviewed employer identity or qualification credential. A supported authorization_code request returns an offer containing server-issued state.
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             additionalProperties: false
   *             required: [client_id, vp_token]
   *             properties:
   *               client_id: { type: string }
   *               vp_token: { type: string }
   *               credential_configuration_id: { type: string, pattern: '^[A-Za-z0-9_-]{1,100}$' }
   *               grant_type: { type: string, enum: [authorization_code] }
   *     responses:
   *       '201': { description: Tenant credential offer URL and one-use transaction code or an authorization-code credential offer object }
   *       '400': { description: Invalid request format }
   *       '403': { description: Professional authorization unavailable }
   *       '415': { description: Expected JSON }
   */
  router.post(root + '/_authorize', authorizeOffer(async (context, input) => {
    const reference = await manager.begin(context, input);
    return manager.reserve(context, reference);
  }, true));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/_present:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Start or check a reviewed professional wallet presentation
   *     description: A fresh registered-profile proof targets this exact endpoint. The first call returns the wallet request and a Gateway reference. Each check submits that reference with a fresh proof from the same profile. A terminal result can be read once.
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             additionalProperties: false
   *             required: [client_id, vp_token, credential_configuration_id]
   *             properties:
   *               client_id: { type: string, maxLength: 256 }
   *               vp_token: { type: string, maxLength: 32768 }
   *               credential_configuration_id: { type: string, pattern: '^[A-Za-z0-9_-]{1,100}$' }
   *               reference: { type: string, pattern: '^[A-Za-z0-9_-]{43}$' }
   *     responses:
   *       '200': { description: Current review outcome }
   *       '201': { description: Wallet request and Gateway reference }
   *       '400': { description: Invalid request }
   *       '403': { description: Professional presentation unavailable }
   *       '404': { description: Professional presentation verifier unavailable }
   *       '415': { description: Expected JSON }
   */
  const presentation = options.presentation;
  const presentationPath = root + '/_present';
  const presentationAudience = new URL(presentationPath, apiOrigin).href;
  router.post(presentationPath, async (request, response) => {
    response.set('Cache-Control', 'no-store');
    if (!presentation) return response.status(404).json({ error: 'not_found' });
    if (!request.is('application/json')) return response.status(415).json({ error: 'invalid_request' });
    const body: unknown = request.body;
    const polling = hasOnly(body, ['client_id', 'vp_token', 'credential_configuration_id', 'reference']);
    if ((!polling && !hasOnly(body, ['client_id', 'vp_token', 'credential_configuration_id']))
      || typeof body.client_id !== 'string' || !body.client_id || body.client_id.length > 256
      || typeof body.vp_token !== 'string' || !body.vp_token || body.vp_token.length > 32_768
      || typeof body.credential_configuration_id !== 'string' || !/^[A-Za-z0-9_-]{1,100}$/u.test(body.credential_configuration_id)
      || (polling && (typeof body.reference !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(body.reference)))) {
      return response.status(400).json({ error: 'invalid_request' });
    }
    try {
      const context = await tenant(body.credential_configuration_id);
      if (context?.issuerCertificate && reviewedProfiles.some(profile => profile.configurationId === context.configurationId)) {
        const selected = { ...context, authorizationAudience: presentationAudience };
        const proof = { clientId: body.client_id, presentation: body.vp_token };
        return typeof body.reference === 'string'
          ? response.status(200).json(await presentation.check(selected, { ...proof, reference: body.reference }))
          : response.status(201).json(await presentation.start(selected, proof));
      }
    } catch { /* Keep verifier data and review authority private. */ }
    return response.status(403).json({ error: 'access_denied' });
  });

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/_authorize-proof-of-age:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Prepare an offer for the registered member's own Proof of Age
   *     description: Available when a tenant's trusted Proof of Age issuer is configured. The server supplies the evidence.
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             additionalProperties: false
   *             required: [client_id, vp_token]
   *             properties:
   *               client_id: { type: string }
   *               vp_token: { type: string }
   *     responses:
   *       '201': { description: Tenant credential offer URL and one-use transaction code }
   *       '400': { description: Invalid request format }
   *       '403': { description: Holder or evidence not authorized }
   *       '404': { description: Proof of Age issuer unavailable }
   *       '415': { description: Expected JSON }
   */
  if (proofOfAge) {
    router.post(ageAction, authorizeOffer(async (context, input) => ({
      command: await proofOfAge.authorize({ ...context, authorizationAudience: ageAudience }, input),
      configurationId: proofOfAge.configurationId,
    })));
  }

  const walletProtocol: RequestHandler = async (request, response) => {
    try {
      const headers = new Headers();
      const contentType = request.get('content-type');
      const authorization = request.get('authorization');
      const dpop = request.get('dpop');
      if (contentType) headers.set('content-type', contentType);
      if (authorization) headers.set('authorization', authorization);
      if (dpop) headers.set('dpop', dpop);
      let body: string | undefined;
      if (request.method === 'POST' && request.is('application/x-www-form-urlencoded')) {
        const form = new URLSearchParams();
        for (const [key, value] of Object.entries(request.body ?? {})) {
          if (typeof value !== 'string') {
            return response.set('Cache-Control', 'no-store').status(400).json({ error: 'invalid_request' });
          }
          form.append(key, value);
        }
        body = form.toString();
      } else if (request.method === 'POST' && request.is('application/json')) {
        body = JSON.stringify(request.body);
      }
      const url = new URL(publicOrigin.origin + request.path);
      const result = await issuer.handle(new globalThis.Request(url, { method: request.method, headers, body }));
      if (!result) return response.status(404).end();
      for (const [header, value] of result.headers) response.set(header, value);
      return response.status(result.status).send(await result.text());
    } catch {
      return response.set('Cache-Control', 'no-store').status(503).json({ error: 'temporarily_unavailable' });
    }
  };

  /**
   * @openapi
   * /.well-known/openid-credential-issuer/{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet:
   *   get:
   *     tags: [2. Device and Identity Registration]
   *     summary: Read OpenID4VCI Credential Issuer metadata for the tenant
   *     responses:
   *       '200': { description: 'Tenant issuer and its supported credentials, holder proof algorithms and endpoints' }
   * /.well-known/oauth-authorization-server/{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet:
   *   get:
   *     tags: [2. Device and Identity Registration]
   *     summary: Read the tenant authorization server metadata
   *     responses:
   *       '200': { description: Token endpoint and supported pre-authorized grant }
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/credential-offers/{reference}:
   *   get:
   *     tags: [2. Device and Identity Registration]
   *     summary: Read an unexpired one-use tenant credential offer
   *     responses:
   *       '200': { description: Issuer, credential configuration and pre-authorized grant }
   *       '404': { description: Unknown, expired or redeemed offer }
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/token:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Exchange a one-use pre-authorized code and transaction code for an access token
   *     responses:
   *       '200': { description: Short-lived access token }
   *       '400': { description: Invalid request, code or grant }
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/nonce:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Obtain a fresh holder-key challenge
   *     responses:
   *       '200': { description: Single-use credential nonce }
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/credential:
   *   post:
   *     tags: [2. Device and Identity Registration]
   *     summary: Issue a tenant-signed credential after verifying a wallet holder proof
   *     responses:
   *       '200': { description: Signed credential in the format of the selected tenant configuration }
   *       '400': { description: Invalid request, proof or nonce }
   *       '401': { description: Invalid or redeemed access token }
   */
  router.get('/.well-known/openid-credential-issuer' + root, walletProtocol);
  router.get('/.well-known/oauth-authorization-server' + root, walletProtocol);
  router.get(root + '/credential-offers/:reference', walletProtocol);
  router.post([root + '/token', root + '/nonce', root + '/credential'], walletProtocol);
  return router;
}
