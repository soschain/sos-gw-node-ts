// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A scoped professional proof creates one encrypted grant. Only the bound tenant signs after a
// fresh eligibility read, and the resulting credential binds the wallet key. Replays fail closed.
// External presentations also require current review authority and remain bound to the starting actor.
import { exportJWK, generateKeyPair, importJWK, jwtVerify } from 'jose';
import { toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { ProfessionalWalletIssuanceManager } from '../../../managers/ProfessionalWalletIssuanceManager';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { KmsService } from '../../../services/KmsService';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';

it('checks a reviewed wallet presentation only for the enrolled employee and consumes the result once', async () => {
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache, {
    es256CredentialTenantVaultId: e.tenantId,
  });
  await kms.init();
  try {
    await kms.provisionKeys(e.tenantId);
    const now = Math.floor(Date.now() / 1000);
    const { publicKey } = await generateKeyPair('ES256');
    const holderThumbprint = toJwkThumbprintSha256Urn(await exportJWK(publicKey));
    const tenant = {
      tenantVaultId: e.tenantId, tenantDid: e.didWeb, configurationId: 'reviewed-employer-identity',
      authorizationAudience: e.httpsBaseUrl + '/identity/wallet-presentation', vct: e.httpsBaseUrl + '/types/employer-identity',
    };
    const registeredClient = e.resourceUuid;
    const clientId = 'x509_hash:reference-verifier';
    const verifierTransaction = 'private-verifier-transaction';
    const requestUri = e.httpsBaseUrl + '/wallet/request.jwt/reference';
    let outcome: 'pending' | 'verified' = 'pending';
    let revision = 'current';
    let nonce = '';
    const presentationVerifier = {
      initialize: jest.fn(async (input: { nonce: string; dcqlQuery: unknown }) => {
        nonce = input.nonce;
        expect(input.dcqlQuery).toEqual({ credentials: [{
          id: tenant.configurationId, format: 'dc+sd-jwt',
          meta: { vct_values: [tenant.vct] }, require_cryptographic_holder_binding: true,
        }] });
        return { transaction_id: verifierTransaction, client_id: clientId, request_uri: requestUri, request_uri_method: 'get' as const };
      }),
      getBoundSdJwtResult: jest.fn(async (reference: string, expected: unknown) => {
        expect(reference).toBe(verifierTransaction);
        expect(expected).toEqual({ queryId: tenant.configurationId, issuer: e.didWeb, vct: tenant.vct,
          holderThumbprint, clientId, nonce });
        return { outcome };
      }),
    };
    const dependencies = {
      repository: vault, kms, replay: new ReplayProtectionStoreMem(), now: () => now, presentationVerifier,
      verify: async ({ clientId, presentation }: { clientId: string; presentation: string }) => ({
        clientId, actorDid: e.didWeb + ':employee:' + clientId, employeeId: clientId,
        role: HealthcareActorRoles.Paramedic, presentationId: presentation, expiresAt: now + 120,
      }),
      reviewedIdentity: {
        configurationId: tenant.configurationId,
        readApproval: async () => ({ revision, walletKeyThumbprint: holderThumbprint,
          claims: { [SchemaOrgPersonClaim.GivenName]: 'Reviewed' } }),
      },
    };
    const manager = new ProfessionalWalletIssuanceManager(dependencies);
    const started = await manager.startPresentation(tenant, { clientId: registeredClient, presentation: 'fresh-start' });
    expect(started).toEqual({
      reference: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/u),
      clientId, requestUri, requestUriMethod: 'get',
    });
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    const check = (proof: string, actor: string = registeredClient) =>
      manager.checkPresentation(tenant, { clientId: actor, presentation: proof, reference: started.reference });
    await expect(check('other-profile', 'not-the-starting-client')).rejects.toThrow(/unavailable/i);
    expect(presentationVerifier.getBoundSdJwtResult).not.toHaveBeenCalled();
    await expect(check('fresh-poll')).resolves.toEqual({ outcome: 'pending' });
    await expect(check('fresh-poll')).rejects.toThrow(/already used/i);
    revision = 'superseded';
    await expect(check('changed-review')).rejects.toThrow(/unavailable/i);
    expect(presentationVerifier.getBoundSdJwtResult).toHaveBeenCalledTimes(1);
    revision = 'current';
    outcome = 'verified';
    const checks = await Promise.allSettled([check('completion'), check('concurrent-completion')]);
    expect(checks.filter(result => result.status === 'fulfilled')).toEqual([{ status: 'fulfilled', value: { outcome: 'verified' } }]);
    await expect(check('after-completion')).rejects.toThrow(/unavailable/i);
  } finally {
    kms.destroy();
    vault.clear();
  }
});

it('rechecks active eligibility and signs one SD-JWT VC with the existing tenant signing key', async () => {
  const previous = process.env.LEGACY_SIGN_ALG;
  process.env.LEGACY_SIGN_ALG = 'ES384';
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache, {
    es256CredentialTenantVaultId: e.tenantId,
  });
  try {
    await kms.init();
    await kms.provisionKeys(e.tenantId);
    const now = Math.floor(Date.now() / 1000);
    const actorDid = `${e.didWeb}:employee`;
    const role = HealthcareActorRoles.GeneralistMedicalPractitioner;
    const configurationId = 'employee';
    const vct = `${e.httpsBaseUrl}/types/employee`;
    const tenant = { tenantVaultId: e.tenantId, tenantDid: e.didWeb,
      authorizationAudience: `${e.httpsBaseUrl}/identity/wallet-authorization`, configurationId, vct };
    let current = true;
    const manager = new ProfessionalWalletIssuanceManager({
      repository: vault, kms, replay: new ReplayProtectionStoreMem(),
      verify: async input => {
        expect(input.tenantDid).toBe(tenant.tenantDid);
        expect(input.authorizationAudience).toBe(tenant.authorizationAudience);
        if (!current) throw new Error('Professional licence inactive');
        return { actorDid, role, employeeId: e.resourceUuid, clientId: e.resourceUuid, presentationId: input.presentation, expiresAt: now + 300 };
      },
      now: () => now,
    });
    const begin = (presentationId: string) => manager.begin(tenant, { clientId: e.resourceUuid, presentation: presentationId });
    const unavailableTenant = { ...tenant, tenantVaultId: `${tenant.tenantVaultId}-es384` };
    await kms.provisionKeys(unavailableTenant.tenantVaultId);
    await expect(manager.begin(unavailableTenant, { clientId: e.resourceUuid, presentation: e.resourceUuid }))
      .rejects.toThrow(/signing key is unavailable/i);
    const p384Tenant = { ...unavailableTenant, configurationId: 'employee-p384', credentialSigningAlgorithm: 'ES384' as const };
    const p384Proof = await manager.begin(p384Tenant, { clientId: e.resourceUuid, presentation: e.resourceUuid + '-p384' });
    const p384Offer = await manager.reserve(p384Tenant, p384Proof);
    const p384Holder = await exportJWK((await generateKeyPair('ES384')).publicKey);
    const { credential: p384Credential } = await manager.issue(p384Tenant, p384Offer.command, p384Holder);
    const p384Key = await kms.getPublicVerificationKey(p384Tenant.tenantVaultId, 'ES384', 'vc_sign');
    const p384Result = await jwtVerify(p384Credential.split('~')[0], await importJWK(p384Key as Parameters<typeof importJWK>[0]), {
      algorithms: ['ES384'], issuer: tenant.tenantDid, typ: 'dc+sd-jwt', currentDate: new Date(now * 1000),
    });
    expect(p384Result.payload.cnf).toEqual({ jwk: p384Holder });
    const hostKey = await kms.getPublicVerificationKey('host', 'ES384', 'vc_sign');
    expect(hostKey).toMatchObject({ alg: 'ES384' });
    const first = await begin(e.resourceUuid);
    await expect(begin(e.resourceUuid)).rejects.toThrow(/already used/i);
    const firstOffer = await manager.reserve(tenant, first);
    const holder = await generateKeyPair('ES256');
    const holderKey = await exportJWK(holder.publicKey);
    const otherTenant = { ...tenant, tenantVaultId: `${e.tenantId}-other` };
    await expect(manager.reserve(otherTenant, first)).rejects.toThrow(/unavailable/i);
    current = false;
    await expect(manager.issue(tenant, firstOffer.command, holderKey)).rejects.toThrow(/no longer authorized/i);
    current = true;
    const second = await begin(`${e.resourceUuid}-second`);
    const { command } = await manager.reserve(tenant, second);
    expect(command).not.toHaveProperty('role');
    expect(command.subjectReference).not.toContain(actorDid);
    const results = await Promise.allSettled([manager.issue(tenant, command, holderKey), manager.issue(tenant, command, holderKey)]);
    const issued = results.find(result => result.status === 'fulfilled');
    expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
    expect(issued?.status).toBe('fulfilled');
    if (!issued || issued.status !== 'fulfilled') throw new Error('Credential was not issued');
    const key = await kms.getPublicVerificationKey(tenant.tenantVaultId, 'ES256', 'vc_sign');
    const { payload } = await jwtVerify(issued.value.credential.split('~')[0], await importJWK(key as any), {
      algorithms: ['ES256'], issuer: tenant.tenantDid, typ: 'dc+sd-jwt', currentDate: new Date(now * 1000),
    });
    expect(payload).toMatchObject({ vct, cnf: { jwk: holderKey }, jti: issued.value.issuanceId });
    expect(payload).toHaveProperty('_sd_alg', 'sha-256');
    const disclosure = issued.value.credential.split('~')[1];
    const [, name, value] = JSON.parse(Buffer.from(disclosure, 'base64url').toString('utf8'));
    expect([name, value]).toEqual(['hasOccupation', role]);
    expect(payload).not.toHaveProperty('hasOccupation');
    const dataSpaceTenant = { ...tenant, configurationId: 'employee-pqc', credentialSigningAlgorithm: 'ML-DSA-65' as const };
    const pqcAuthorization = await manager.begin(dataSpaceTenant, {
      clientId: e.resourceUuid, presentation: `${e.resourceUuid}-pqc`,
    });
    await expect(manager.reserve({ ...dataSpaceTenant, credentialSigningAlgorithm: 'ES256' as const }, pqcAuthorization))
      .rejects.toThrow(/unavailable/i);
    const pqcOffer = await manager.reserve(dataSpaceTenant, pqcAuthorization);
    const pqc = await manager.issue(dataSpaceTenant, pqcOffer.command, holderKey);
    const [pqcJwt] = pqc.credential.split('~');
    const pqcKey = await kms.getPublicVerificationKey(tenant.tenantVaultId, undefined, 'vc_sign');
    if (!pqcKey) throw new Error('Missing tenant credential assertion key');
    const pqcHeader = JSON.parse(Buffer.from(pqcJwt.split('.')[0], 'base64url').toString('utf8'));
    expect(pqcHeader).toMatchObject({ alg: 'ML-DSA-65', kid: pqcKey.kid });
    expect(await new CryptographyService(new AdapterCryptoSdkNode()).verifyJws(pqcJwt, pqcKey)).toBe(true);

  } finally {
    if (previous === undefined) delete process.env.LEGACY_SIGN_ALG;
    else process.env.LEGACY_SIGN_ALG = previous;
    kms.destroy();
    vault.clear();
  }
});

it('signs reviewed employer names only for the registered wallet key and exact evidence revision', async () => {
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache, {
    es256CredentialTenantVaultId: e.tenantId,
  });
  const actorDid = `${e.didWeb}:employee`;
  const expiresAt = Math.floor(Date.now() / 1000) + 60;
  const tenant = { tenantVaultId: e.tenantId, tenantDid: e.didWeb,
    authorizationAudience: `${e.httpsBaseUrl}/identity/wallet-authorization`,
    configurationId: 'reviewed-employer-identity', vct: `${e.httpsBaseUrl}/types/reviewed-employer-identity` };
  try {
    await kms.init();
    await kms.provisionKeys(e.tenantId);
    const walletKey = await exportJWK((await generateKeyPair('ES256')).publicKey);
    const unregisteredKey = await exportJWK((await generateKeyPair('ES256')).publicKey);
    const claims: Record<string, string> = { [SchemaOrgPersonClaim.GivenName]: 'Review', [SchemaOrgPersonClaim.FamilyName]: 'Example' };
    let approval = { revision: e.resourceUuid, walletKeyThumbprint: toJwkThumbprintSha256Urn(walletKey), claims };
    const manager = new ProfessionalWalletIssuanceManager({
      repository: vault, kms, replay: new ReplayProtectionStoreMem(),
      verify: async input => ({ actorDid, employeeId: e.resourceUuid, role: HealthcareActorRoles.GeneralistMedicalPractitioner,
        clientId: input.clientId, presentationId: input.presentation, expiresAt }),
      reviewedIdentity: { configurationId: tenant.configurationId, readApproval: async employee => {
        expect(employee).toEqual({ tenantDid: tenant.tenantDid, tenantVaultId: tenant.tenantVaultId,
          employeeId: e.resourceUuid, actorDid, clientId: e.resourceUuid });
        return approval;
      } },
    });
    const offer = async (label: string) => await manager.reserve(tenant,
      await manager.begin(tenant, { clientId: e.resourceUuid, presentation: `${e.resourceUuid}-${label}` }));
    const first = await offer('registered');
    await expect(manager.issue(tenant, first.command, unregisteredKey)).rejects.toThrow(/registered wallet/i);
    const issued = await manager.issue(tenant, first.command, walletKey);
    const [credential, ...encodedDisclosures] = issued.credential.split('~');
    const signingKey = await kms.getPublicVerificationKey(e.tenantId, 'ES256', 'vc_sign');
    const { payload } = await jwtVerify(credential, await importJWK(signingKey as Parameters<typeof importJWK>[0]), {
      algorithms: ['ES256'], issuer: tenant.tenantDid, typ: 'dc+sd-jwt',
    });
    expect(payload).toMatchObject({ vct: tenant.vct, cnf: { jwk: walletKey } });
    expect(payload).not.toHaveProperty('givenName');
    const disclosures = encodedDisclosures.filter(Boolean).map(value => JSON.parse(Buffer.from(value, 'base64url').toString()));
    expect(Object.fromEntries(disclosures.map(([, key, value]) => [key, value]))).toEqual({
      givenName: claims[SchemaOrgPersonClaim.GivenName], familyName: claims[SchemaOrgPersonClaim.FamilyName],
    });

    const stale = await offer('stale');
    approval = { ...approval, claims: { ...claims, [SchemaOrgPersonClaim.GivenName]: 'Changed' } };
    await expect(manager.issue(tenant, stale.command, walletKey)).rejects.toThrow(/approved employer evidence/i);
    approval = { ...approval, claims: { ...claims, [SchemaOrgPersonClaim.AlternateName]: 'Editable' } };
    await expect(offer('alternate-name')).rejects.toThrow(/approved employer identity/i);
  } finally {
    kms.destroy();
    vault.clear();
  }
});
