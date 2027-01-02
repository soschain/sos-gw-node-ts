// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// 1. Submit the signed registered-profile proof to its pinned tenant. 2. Read the tenant wallet offer
// and metadata. 3. Redeem the age offer with the wallet's key. Authorization is tenant-scoped.
// The manager uses encrypted test storage and never accepts browser-supplied evidence. Employer identity
// uses the same exchange and only returns approved names to the enrolled wallet key. A qualification uses the
// same protocol, must carry verified source issuer provenance and fails after a proof revision.
// 4. Prepare authorization-code offers in the human-care and veterinary profiles. A DPoP-bound
// token redeems only its reviewed configuration and resolves through the exact registered wallet.
// The tenant signs the resulting SD-JWT. Its authorized disclosure preserves source provenance.
// 5. Redeem with the public certificate for the tenant key. Reject a certificate for a different
// key before launching an offer. The trust anchor remains outside the credential.
// 6. Request a verifier transaction for the same reviewed profile. A key-binding presentation
// finishes only for the initiating client. A verifier token or a repeated result stays private.
// 7. Advertise opt-in proof algorithms, redeem a P-384 or ML-DSA wallet proof, and verify the exact tenant signature.
// 8. With the remote signer selected, verify that the route returns a credential signed by its pinned issuer key.
// 9. Redeem a certificate-backed ML-DSA-65 training credential. Bind it to the exact tenant key,
// preserve its HTTPS issuer and reject redemption under a certificate for a different ML-DSA-65 key.
// Present the issued credential with the enrolled key. Reject a different challenge and a withdrawn review.
import { jest } from '@jest/globals';
import { createOpenBaoWalletSigner } from '../../services/openbao-wallet-signer';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from 'jose';
import { toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { QualificationAuthorityKind, QualificationLifecycleStatus, QualificationType, QualificationVerificationStatus,
  type ProfessionalQualification } from 'antifraud-data-utils-ts/identity-assurance';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import * as walletSdk from 'antifraud-sdk-node-ts';
import express from 'express';
import request from 'supertest';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { ApprovedProofOfAgeVault } from 'sos-sdk-node-ts/approved-proof-of-age-vault';
import { TransactionalMemoryVaultRepository } from 'sos-sdk-node-ts/transactional-vault';
import { ProfessionalWalletIssuanceManager, WalletAuthorizationError } from '../../managers/ProfessionalWalletIssuanceManager';
import { ProofOfAgeWalletIssuanceManager } from '../../managers/ProofOfAgeWalletIssuanceManager';
import { createMemoryWalletOfferStore } from '../../adapters/professional-wallet-offer-store-mem';
import { createProfessionalWalletRouter, resolveProfessionalWalletEs256TenantVaultId } from '../../routes/professional-wallet';
import { ReplayProtectionStoreMem } from '../../adapters/replay-protection-store';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { KmsService } from '../../services/KmsService';
import { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import { getTenantVaultId } from '../../utils/tenant';

function issueTestWalletCertificates(hostname: string, ...publicKeys: JsonWebKey[]) {
  const directory = mkdtempSync(join(tmpdir(), 'wallet-issuer-certificate-'));
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    openssl('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-subj', '/CN=Wallet test trust anchor', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-days', '1', '-keyout', 'ca.key', '-out', 'ca.pem');
    const trustAnchor = openssl('x509', '-in', 'ca.pem', '-outform', 'DER').toString('base64');
    writeFileSync(join(directory, 'issuer.ext'), `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:${hostname}\n`);
    return publicKeys.map((jwk, index) => {
      writeFileSync(join(directory, 'tenant.pem'), createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'pem' }));
      const leaf = openssl('x509', '-new', '-force_pubkey', 'tenant.pem', '-CA', 'ca.pem', '-CAkey', 'ca.key',
        '-subj', '/CN=Wallet test credential issuer', '-extfile', 'issuer.ext', '-set_serial', String(index + 1),
        '-days', '1', '-outform', 'DER');
      return { certificateChain: [leaf.toString('base64')], trustAnchor };
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

it('publishes an offer and OpenID metadata only at its configured tenant', async () => {
  const profile = { tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care',
    configurationId: 'employee', credentialSigningAlgorithm: 'ML-DSA-65' as const, vct: `${e.httpsBaseUrl}/types/employee` };
  const apiBase = e.httpsBaseUrl;
  const expectedPath = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const secret = randomBytes(32);
  const reference = randomBytes(32).toString('base64url');
  const proof = 'signed-registered-profile-proof';
  const order: string[] = [];
  const manager = {
    begin: async (tenant, input) => {
      expect(tenant.authorizationAudience).toBe(new URL(expectedPath + '/_authorize', apiBase).href);
      expect(input).toEqual({ clientId: e.resourceUuid, presentation: proof });
      order.push('authorize');
      return reference;
    },
    reserve: async (_tenant, supplied) => {
      expect(supplied).toBe(reference);
      order.push('reserve');
      return { command: { actorReference: reference, subjectReference: reference,
        verificationTransactionId: reference, capability: 'identity.relationship.attest' as const },
        configurationId: profile.configurationId };
    },
    issue: async () => {
      order.push('issue');
      throw new WalletAuthorizationError('Professional authorization is no longer available');
    },
  } satisfies Parameters<typeof createProfessionalWalletRouter>[0]['manager'];
  const app = express().use(express.json()).use(createProfessionalWalletRouter({
    profile, apiBase, secret, store: createMemoryWalletOfferStore(), manager,
    tenants: { isTenantOperational: async () => true, getTenantDid: async () => e.didWeb },
  }));
  const credentials = { client_id: e.resourceUuid, vp_token: proof };
  expect((await request(app).post(expectedPath.replace(profile.tenantId, `${profile.tenantId}-other`) + '/_authorize').send(credentials)).status).toBe(404);
  const begin = await request(app).post(expectedPath + '/_authorize').send(credentials);
  expect(begin.status).toBe(201);
  expect(begin.headers['cache-control']).toBe('no-store');
  const issuer = new URL(expectedPath, apiBase).href;
  expect(begin.body.offerUri).toMatch(new RegExp('/credential-offers/[A-Za-z0-9_-]{43}$', 'u'));
  expect(begin.body.offerUri.startsWith(issuer + '/')).toBe(true);
  expect(begin.body.transactionCode).toMatch(/^\d{6}$/u);
  const metadata = await request(app).get('/.well-known/openid-credential-issuer' + expectedPath);
  expect(metadata.status).toBe(200);
  expect(metadata.body.credential_issuer).toBe(issuer);
  expect(metadata.body.credential_endpoint).toBe(issuer + '/credential');
  expect(metadata.body.credential_configurations_supported[profile.configurationId]).toMatchObject({
    credential_signing_alg_values_supported: [profile.credentialSigningAlgorithm],
    proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
  });
  const offer = await request(app).get(new URL(begin.body.offerUri).pathname);
  expect(offer.body.credential_issuer).toBe(issuer);
  expect(offer.body.credential_configuration_ids).toEqual([profile.configurationId]);
  expect((await request(app).post(expectedPath + '/_reserve')).status).toBe(404);
  expect((await request(app).post(expectedPath + '/_sign')).status).toBe(404);
  expect((await request(app).post(expectedPath + '/_authorize-proof-of-age').send(credentials)).status).toBe(404);
  expect(order).toEqual(['authorize', 'reserve']);
});

it('keeps an enabled age offer separate from the employee profile and rejects caller evidence', async () => {
  const profile = { tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care',
    configurationId: 'employee', vct: `${e.httpsBaseUrl}/types/employee` };
  const issuerPath = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const ageAction = issuerPath + '/_authorize-proof-of-age';
  const age = { configurationId: 'proof_of_age', doctype: 'eu.europa.ec.av.1' };
  const denyProfessional = async (): Promise<never> => { throw new Error('Employee issuer must not authorize age'); };
  const credentials = { client_id: e.resourceUuid, vp_token: 'signed-personal-member-presentation' };
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache);
  const tenantVaultId = getTenantVaultId(profile.sector, profile.tenantId);
  const holderReference = `${e.didWeb}:member`;
  const now = Math.floor(Date.now() / 1000);
  const keyPair = await generateKeyPair('ES256');
  const key = await exportJWK(keyPair.publicKey);
  try {
    await kms.init();
    await kms.provisionKeys(tenantVaultId);
    const projection = { docType: age.doctype, namespaces: { [age.doctype]: { age_over_18: true } } };
    const signerFixture = Buffer.from([0xa0]).toString('base64url');
    let signerCalls = 0;
    const holder = { tenantVaultId, holderReference };
    const reviewer = {};
    const reviews = new ApprovedProofOfAgeVault({
      store: new TransactionalMemoryVaultRepository(),
      verifyReview: async (participant, reviewId) => participant === reviewer && reviewId === e.resourceUuid
        ? { ...holder, revision: reviewId, expiresAt: (now + 60) * 1000, projection }
        : undefined,
      resolveHolder: async identity => {
        expect(identity).toEqual(holder);
        return holder;
      },
      now: () => now * 1000,
    });
    const ageManager = new ProofOfAgeWalletIssuanceManager({
      docType: age.doctype,
      kms, repository: vault, replay: new ReplayProtectionStoreMem(),
      verify: async context => {
        expect(context).toEqual({
          tenantDid: e.didWeb, tenantVaultId, authorizationAudience: new URL(ageAction, e.httpsBaseUrl).href,
          clientId: credentials.client_id, presentation: credentials.vp_token,
        });
        return { actorDid: holderReference, subjectDid: `${e.didWeb}:individual`,
          clientId: credentials.client_id, presentationId: credentials.vp_token, expiresAt: now + 60 };
      },
      readApprovedEvidence: holder => reviews.read(holder),
      sign: async (actual, holder) => {
        expect(actual).toEqual(projection);
        expect(holder).toEqual(key);
        signerCalls++;
        // The SDK's dedicated ISO mdoc test exercises the document signer.
        return signerFixture;
      },
      now: () => now,
    });
    const app = express().use(express.json()).use(express.urlencoded({ extended: false })).use(createProfessionalWalletRouter({
      profile, apiBase: e.httpsBaseUrl, secret: randomBytes(32), store: createMemoryWalletOfferStore(),
      tenants: { isTenantOperational: async () => true, getTenantDid: async () => e.didWeb },
      manager: { begin: denyProfessional, reserve: denyProfessional, issue: denyProfessional },
      proofOfAge: { ...age, authorize: ageManager.authorize.bind(ageManager), issue: ageManager.issue.bind(ageManager) },
    }));
    expect((await request(app).post(ageAction).send({ ...credentials, age_over_18: true })).status).toBe(400);
    expect((await request(app).post(ageAction).send(credentials)).status).toBe(403);
    await reviews.record(reviewer, e.resourceUuid);
    const begin = await request(app).post(ageAction).send(credentials);
    expect(begin.status).toBe(201);
    expect(begin.headers['cache-control']).toBe('no-store');
    const offer = await request(app).get(new URL(begin.body.offerUri).pathname);
    expect(offer.body.credential_configuration_ids).toEqual([age.configurationId]);
    const metadata = await request(app).get('/.well-known/openid-credential-issuer' + issuerPath);
    expect(metadata.body.credential_configurations_supported[age.configurationId]).toMatchObject({
      format: 'mso_mdoc', doctype: age.doctype, cryptographic_binding_methods_supported: ['cose_key'],
    });
    const [grantType] = Object.keys(offer.body.grants);
    const grant = await request(app).post(issuerPath + '/token').type('form').send({
      grant_type: grantType, 'pre-authorized_code': offer.body.grants[grantType]['pre-authorized_code'],
      tx_code: begin.body.transactionCode,
    });
    expect(grant.status).toBe(200);
    const nonce = await request(app).post(issuerPath + '/nonce');
    const proof = await new SignJWT({ nonce: nonce.body.c_nonce }).setAudience(offer.body.credential_issuer)
      .setIssuedAt(now).setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: key }).sign(keyPair.privateKey);
    const redeem = (configurationId: string) => request(app).post(issuerPath + '/credential')
      .set('Authorization', `Bearer ${grant.body.access_token}`)
      .send({ credential_configuration_id: configurationId, proofs: { jwt: [proof] } });
    expect((await redeem(profile.configurationId)).status).toBe(400);
    const issued = await redeem(age.configurationId);
    expect(issued.status).toBe(200);
    expect(issued.body).toEqual({ credentials: [{ credential: signerFixture }] });
    expect((await redeem(age.configurationId)).status).toBe(401);
    expect(signerCalls).toBe(1);
  } finally { kms.destroy(); vault.clear(); }
});

it.each([
  { kind: 'identity', issuerAlgorithm: 'ES256', holderAlgorithm: 'ES256' },
  { kind: 'qualification', issuerAlgorithm: 'ES384', holderAlgorithm: 'ES384' },
  { kind: 'identity', issuerAlgorithm: 'ES384', holderAlgorithm: 'Ed25519' },
  { kind: 'identity', issuerAlgorithm: 'ML-DSA-65', holderAlgorithm: 'ML-DSA-44' },
  { kind: 'identity', issuerAlgorithm: 'ML-DSA-65', holderAlgorithm: 'ML-DSA-65' },
  { kind: 'identity', issuerAlgorithm: 'ML-DSA-65', holderAlgorithm: 'ML-DSA-65', openBao: true },
  { kind: 'qualification', issuerAlgorithm: 'ML-DSA-65', holderAlgorithm: 'ML-DSA-65', certificate: true },
] as const)('redeems reviewed employer $kind with $holderAlgorithm and issues $issuerAlgorithm', async scenario => {
  const { kind, issuerAlgorithm, holderAlgorithm } = scenario;
  const labFile = 'openBao' in scenario ? process.env.SOS_OPENBAO_WALLET_ROUTE_LAB : undefined;
  const lab = labFile ? JSON.parse(readFileSync(labFile, 'utf8')) : undefined;
  const remoteKeys = 'openBao' in scenario && !lab ? generateKeyPairSync('ml-dsa-65') : undefined;
  const remotePublic = lab ? { ...lab.config.publicJwk, kid: lab.config.keyId }
    : remoteKeys && { ...remoteKeys.publicKey.export({ format: 'jwk' }), kid: e.resourceUuid };
  const profile = { tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care',
    configurationId: 'employee', credentialSigningAlgorithm: 'ML-DSA-65' as const, vct: `${e.httpsBaseUrl}/types/employee` };
  const reviewedIdentity = { configurationId: 'reviewed-employer-identity', credentialSigningAlgorithm: issuerAlgorithm,
    holderProofAlgorithms: holderAlgorithm === 'ES256' ? undefined : ['ES256', holderAlgorithm] as const, vct: `${e.httpsBaseUrl}/types/reviewed-employer-identity` };
  const reviewedQualification = { configurationId: 'reviewed-employer-qualification', credentialSigningAlgorithm: issuerAlgorithm,
    holderProofAlgorithms: holderAlgorithm === 'ES256' ? undefined : ['ES256', holderAlgorithm] as const, vct: `${e.httpsBaseUrl}/types/reviewed-employer-qualification` };
  const expectedProfile = kind === 'qualification' ? reviewedQualification : reviewedIdentity;
  const path = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const tenantVaultId = getTenantVaultId(profile.sector, profile.tenantId);
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache, {
    es256CredentialTenantVaultId: resolveProfessionalWalletEs256TenantVaultId(profile, reviewedIdentity, reviewedQualification),
  });
  const walletKeys = holderAlgorithm === 'Ed25519' ? generateKeyPairSync('ed25519')
    : holderAlgorithm.startsWith('ML-DSA-')
      ? generateKeyPairSync(holderAlgorithm === 'ML-DSA-44' ? 'ml-dsa-44' : 'ml-dsa-65')
      : generateKeyPairSync('ec', { namedCurve: holderAlgorithm === 'ES384' ? 'P-384' : 'P-256' });
  const wallet = walletKeys.publicKey.export({ format: 'jwk' });
  const now = Math.floor(Date.now() / 1000);
  const actorDid = `${e.didWeb}:employee`;
  const givenName = 'Review';
  const sourceIssuer = { organizationReference: e.httpsBaseUrl + '/issuer', legalIdentifier: e.resourceUuid, jurisdiction: profile.jurisdiction };
  const proofReference = e.httpsBaseUrl + '/protected-qualification-proof';
  const proof = { ...sourceIssuer, id: e.resourceUuid, authorityKind: QualificationAuthorityKind.QualificationIssuer,
    verificationStatus: QualificationVerificationStatus.Verified, verifiedAt: new Date(now * 1000).toISOString(), proofReference };
  const qualificationExpiry = now + 90;
  const qualification: ProfessionalQualification = {
    id: e.resourceUuid, subjectReference: actorDid, type: QualificationType.Certificate,
    identifier: { value: e.resourceUuid }, code: { system: e.httpsBaseUrl + '/example-codes', code: 'example-certificate' },
    issuer: sourceIssuer, lifecycleStatus: QualificationLifecycleStatus.Active, proofs: [proof],
    period: { end: new Date(qualificationExpiry * 1000).toISOString() },
  };
  let currentQualification: ProfessionalQualification = qualification;
  const signRequest = remoteKeys && jest.spyOn(globalThis, 'fetch').mockImplementation(async (_, request) => {
    const { input } = JSON.parse(String(request?.body));
    const signature = sign(null, Buffer.from(input, 'base64'), remoteKeys.privateKey);
    return Response.json({ data: { signature: 'vault:v1:' + signature.toString('base64') } });
  });
  const issuerSigner = lab
    ? createOpenBaoWalletSigner({ ...lab.config, tenantVaultId, tenantDid: e.didWeb }, async () => lab.token)
    : remoteKeys && createOpenBaoWalletSigner({
    origin: e.httpsBaseUrl, mount: 'sos-test', keyName: e.tenantId, keyVersion: 1,
    tenantVaultId, tenantDid: e.didWeb, keyId: e.resourceUuid, publicJwk: remoteKeys.publicKey.export({ format: 'jwk' }),
    }, async () => e.resourceUuid);

  try {
    await kms.init();
    await kms.provisionKeys(tenantVaultId);
    const signingKey = remotePublic ?? await kms.getPublicVerificationKey(tenantVaultId, issuerAlgorithm, 'vc_sign');
    if (!signingKey) throw new Error('Missing tenant wallet signing key');
    const issuerKey = createPublicKey({ key: signingKey as JsonWebKey, format: 'jwk' });
    const [issuerCertificates, unrelatedCertificates] = 'certificate' in scenario
      ? issueTestWalletCertificates(new URL(e.httpsBaseUrl).hostname, signingKey as JsonWebKey, wallet)
      : [];
    const verifierClient = 'x509_hash:training-verifier';
    let verifierNonce = '';
    let presentationResult: string | undefined;
    const presentationVerifier = issuerCertificates && new walletSdk.EudiVerifierClient({
      baseUrl: e.httpsBaseUrl,
      fetch: async (url, init) => {
        if (String(url) === e.httpsBaseUrl + '/ui/presentations' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body));
          verifierNonce = body.nonce;
          expect(body.dcql_query).toEqual({ credentials: [{
            id: expectedProfile.configurationId, format: 'dc+sd-jwt',
            meta: { vct_values: [expectedProfile.vct] }, require_cryptographic_holder_binding: true,
          }] });
          presentationResult = undefined;
          return Response.json({ transaction_id: e.resourceUuid, client_id: verifierClient,
            request_uri: e.httpsBaseUrl + '/wallet/request.jwt', request_uri_method: 'get' });
        }
        expect(String(url)).toBe(e.httpsBaseUrl + '/ui/presentations/' + e.resourceUuid);
        if (!presentationResult) return Response.json({ error: 'PresentationNotSubmitted' }, { status: 400 });
        const [issued, disclosure] = presentationResult.split('~');
        const [header, payload, signature] = issued.split('.');
        const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
        const issuerHeader = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
        const digest = createHash('sha256').update(disclosure, 'ascii').digest('base64url');
        if (issuerHeader.alg !== 'ML-DSA-65' || issuerHeader.typ !== 'dc+sd-jwt'
          || issuerHeader.x5c?.[0] !== issuerCertificates.certificateChain[0]
          || claims.iss !== e.httpsBaseUrl + path || claims.vct !== expectedProfile.vct
          || claims.exp <= Math.floor(Date.now() / 1000) || !claims._sd.includes(digest)
          || !verify(null, Buffer.from(header + '.' + payload, 'ascii'), issuerKey, Buffer.from(signature, 'base64url'))) {
          return Response.json({ error: 'access_denied' });
        }
        return Response.json({ vp_token: { [expectedProfile.configurationId]: [presentationResult] } });
      },
    });
    let expectedAudience = e.httpsBaseUrl + path + '/_authorize';
    const manager = new ProfessionalWalletIssuanceManager({
      repository: vault, kms, replay: new ReplayProtectionStoreMem(), issuerSigner, presentationVerifier,
      verify: async input => {
        expect(input).toMatchObject({ tenantVaultId, tenantDid: e.didWeb, authorizationAudience: expectedAudience });
        return { actorDid, employeeId: e.resourceUuid, role: HealthcareActorRoles.GeneralistMedicalPractitioner,
          clientId: input.clientId, expiresAt: now + 60, presentationId: input.presentation };
      },
      reviewedIdentity: { configurationId: reviewedIdentity.configurationId,
        readApproval: async employee => employee.employeeId === e.resourceUuid && employee.actorDid === actorDid ? {
          revision: e.resourceUuid, walletKeyThumbprint: toJwkThumbprintSha256Urn(wallet),
          claims: { [SchemaOrgPersonClaim.GivenName]: givenName },
        } : undefined,
      },
      reviewedQualification: { configurationId: reviewedQualification.configurationId,
        readApproval: async () => ({ revision: e.resourceUuid, walletKeyThumbprint: toJwkThumbprintSha256Urn(wallet),
          qualification: currentQualification }),
      },
    });
    const options = { profile, apiBase: e.httpsBaseUrl, secret: randomBytes(32), store: createMemoryWalletOfferStore(),
      tenants: { isTenantOperational: async () => true, getTenantDid: async () => e.didWeb }, manager,
      reviewedIdentity, reviewedQualification, issuerCertificates,
      ...(presentationVerifier && { presentation: {
        start: manager.startPresentation.bind(manager), check: manager.checkPresentation.bind(manager),
      } }) };
    const app = express().use(express.json()).use(express.urlencoded({ extended: false }))
      .use(createProfessionalWalletRouter(options));
    const input = { client_id: e.resourceUuid, vp_token: 'registered-employee-proof',
      credential_configuration_id: expectedProfile.configurationId };
    expect((await request(app).post(path + '/_authorize').send({ ...input, givenName: 'Caller-supplied' })).status).toBe(400);
    expect((await request(app).post(path + '/_authorize').send({
      ...input, credential_configuration_id: 'unconfigured',
    })).status).toBe(403);
    const metadata = await request(app).get('/.well-known/openid-credential-issuer' + path);
    expect(metadata.body.credential_configurations_supported[expectedProfile.configurationId]).toMatchObject({
      format: 'dc+sd-jwt', vct: expectedProfile.vct, credential_signing_alg_values_supported: [issuerAlgorithm],
      proof_types_supported: { jwt: { proof_signing_alg_values_supported: expectedProfile.holderProofAlgorithms ?? ['ES256'] } },
    });
    if (kind === 'qualification') {
      currentQualification = { ...qualification, subjectReference: e.didWeb };
      await request(app).post(path + '/_authorize').send(input).expect(403);
      currentQualification = { ...qualification, proofs: [{ ...proof, verificationStatus: QualificationVerificationStatus.Attested }] };
      await request(app).post(path + '/_authorize').send(input).expect(403);
      currentQualification = { ...qualification, lifecycleStatus: QualificationLifecycleStatus.Revoked };
      await request(app).post(path + '/_authorize').send(input).expect(403);
      currentQualification = qualification;
    }
    const prepareRedemption = async (presentation: string) => {
      const prepared = await request(app).post(path + '/_authorize').send({ ...input, vp_token: presentation }).expect(201);
      const { body: offer } = await request(app).get(new URL(prepared.body.offerUri).pathname).expect(200);
      expect(offer.credential_configuration_ids).toEqual([expectedProfile.configurationId]);
      const [grantType] = Object.keys(offer.grants);
      const { body: token } = await request(app).post(path + '/token').type('form').send({
        grant_type: grantType, 'pre-authorized_code': offer.grants[grantType]['pre-authorized_code'],
        tx_code: prepared.body.transactionCode,
      }).expect(200);
      const { body: nonce } = await request(app).post(path + '/nonce').expect(200);
      const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const header = encode({ alg: holderAlgorithm, typ: 'openid4vci-proof+jwt', jwk: wallet });
      const payload = encode({ nonce: nonce.c_nonce, aud: offer.credential_issuer, iat: now });
      const signingInput = Buffer.from(header + '.' + payload, 'ascii');
      const signature = holderAlgorithm === 'Ed25519' || holderAlgorithm.startsWith('ML-DSA-')
        ? sign(null, signingInput, walletKeys.privateKey)
        : sign(holderAlgorithm === 'ES384' ? 'sha384' : 'sha256', signingInput,
          { key: walletKeys.privateKey, dsaEncoding: 'ieee-p1363' });
      const walletProof = signingInput.toString('ascii') + '.' + signature.toString('base64url');
      return (credentialApp = app) => request(credentialApp).post(path + '/credential').set('Authorization', `Bearer ${token.access_token}`)
        .send({ credential_configuration_id: expectedProfile.configurationId, proofs: { jwt: [walletProof] } });
    };
    if (kind === 'qualification') {
      const redeemStale = await prepareRedemption(input.vp_token + '-stale');
      currentQualification = { ...qualification, proofs: [{ ...proof, proofReference: proofReference + '/replacement' }] };
      await redeemStale().expect(400, { error: 'credential_request_denied' });
      currentQualification = qualification;
    }
    if (unrelatedCertificates) {
      const wrongIssuer = express().use(express.json()).use(express.urlencoded({ extended: false }))
        .use(createProfessionalWalletRouter({ ...options, issuerCertificates: unrelatedCertificates }));
      const redeemWithWrongIssuer = await prepareRedemption(input.vp_token + '-wrong-issuer-key');
      await redeemWithWrongIssuer(wrongIssuer).expect(400, { error: 'credential_request_denied' });
    }
    const redeem = await prepareRedemption(input.vp_token);
    const { body: issued } = await redeem().expect(200);
    const [credential, disclosure] = issued.credentials[0].credential.split('~');
    const [headerPart, payloadPart, signaturePart] = credential.split('.');
    const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
    if (signRequest) expect(signRequest).toHaveBeenCalledTimes(1);
    expect(header).toMatchObject({ alg: issuerAlgorithm, typ: 'dc+sd-jwt', kid: signingKey?.kid });
    const signature = Buffer.from(signaturePart, 'base64url');
    const signed = Buffer.from(headerPart + '.' + payloadPart, 'ascii');
    expect(issuerAlgorithm === 'ML-DSA-65' ? verify(null, signed, issuerKey, signature)
      : verify(issuerAlgorithm === 'ES384' ? 'sha384' : 'sha256', signed,
        { key: issuerKey, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
    if (issuerCertificates) expect(header.x5c).toEqual(issuerCertificates.certificateChain);
    expect(payload).toMatchObject({
      iss: issuerCertificates ? e.httpsBaseUrl + path : e.didWeb, vct: expectedProfile.vct, cnf: { jwk: wallet },
    });
    const disclosed = JSON.parse(Buffer.from(disclosure, 'base64url').toString()).slice(1);
    if (kind === 'qualification') {
      expect(payload.exp).toBe(qualificationExpiry);
      expect(disclosed[0]).toBe('hasCredential');
      expect(disclosed[1]).toMatchObject({
        '@type': 'EducationalOccupationalCredential', credentialCategory: QualificationType.Certificate,
        publisher: { '@id': sourceIssuer.organizationReference },
      });
      expect(JSON.stringify(disclosed)).not.toContain(proofReference);
      expect(payload).not.toHaveProperty('hasCredential');
    } else {
      expect(disclosed).toEqual(['givenName', givenName]);
    }
    if (presentationVerifier) {
      expectedAudience = e.httpsBaseUrl + path + '/_present';
      const present = (proof: string, reference?: string) => request(app).post(path + '/_present').send({
        ...input, vp_token: proof, ...(reference && { reference }),
      });
      const bind = (nonce: string) => {
        const sdJwt = issued.credentials[0].credential;
        const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
        const binding = encode({ alg: holderAlgorithm, typ: 'kb+jwt' }) + '.' + encode({
          nonce, aud: verifierClient, iat: now, sd_hash: createHash('sha256').update(sdJwt, 'ascii').digest('base64url'),
        });
        presentationResult = sdJwt + binding + '.' + sign(null, Buffer.from(binding, 'ascii'), walletKeys.privateKey).toString('base64url');
      };
      const { body: wrongChallenge } = await present('wrong-challenge-start').expect(201);
      bind(randomUUID());
      await present('wrong-challenge-result', wrongChallenge.reference).expect(200, { outcome: 'denied' });

      const { body: current } = await present('current-qualification-start').expect(201);
      await present('pending-qualification', current.reference).expect(200, { outcome: 'pending' });
      bind(verifierNonce);
      await present('current-qualification-result', current.reference).expect(200, { outcome: 'verified' });
      await present('replayed-qualification-result', current.reference).expect(403);

      const { body: withdrawal } = await present('review-withdrawal-start').expect(201);
      bind(verifierNonce);
      currentQualification = { ...qualification, lifecycleStatus: QualificationLifecycleStatus.Revoked };
      await present('withdrawn-review-result', withdrawal.reference).expect(403);
    }
  } finally { signRequest?.mockRestore(); kms.destroy(); vault.clear(); }
});


it.each([
  ['identity', 'health-care', 'EU', HealthcareActorRoles.GeneralistMedicalPractitioner],
  ['identity', 'health-tech', 'CA-BC', HealthcareActorRoles.Paramedic],
  ['qualification', 'animal-care', 'CA-BC', HealthcareActorRoles.Veterinarian],
] as const)('redeems a reviewed %s authorization-code offer for %s', async (kind, sector, jurisdiction, role) => {
  const profile = { tenantId: e.tenantId, jurisdiction, sector,
    configurationId: 'occupation', vct: `${e.httpsBaseUrl}/types/occupation` };
  const reviewedIdentity = { configurationId: 'reviewed-employer-identity', vct: `${e.httpsBaseUrl}/types/reviewed-employer-identity` };
  const reviewedQualification = { configurationId: 'reviewed-employer-qualification',
    vct: `${e.httpsBaseUrl}/types/reviewed-employer-qualification` };
  const requested = kind === 'identity' ? reviewedIdentity : reviewedQualification;
  const other = kind === 'identity' ? reviewedQualification : reviewedIdentity;
  const path = `/${profile.tenantId}/cds-${profile.jurisdiction}/v1/${profile.sector}/identity/openid/wallet`;
  const issuer = e.httpsBaseUrl + '/authorization/realm';
  const jwksUri = e.httpsBaseUrl + '/authorization/jwks';
  const audience = e.httpsBaseUrl + path;
  const endpoint = audience + '/credential';
  const scope = 'reviewed-employee';
  const tokenKey = await generateKeyPair('ES256');
  const holder = await generateKeyPair('ES256');
  const holderJwk = await exportJWK(holder.publicKey);
  const issuerJwk = { ...await exportJWK(tokenKey.publicKey), alg: 'ES256', kid: e.resourceUuid };
  const proofIds = new Set<string>();
  const verification = {
    policy: { authorizationServerIssuer: issuer, jwksUri, resourceAudience: audience, credentialScope: scope },
    accessTokenSigningAlgorithm: 'ES256' as const,
    fetch: async (target: URL | RequestInfo) => {
      expect(String(target)).toBe(jwksUri);
      return Response.json({ keys: [issuerJwk] });
    },
    reserveProof: async (reference: string) => {
      if (proofIds.has(reference)) return false;
      proofIds.add(reference);
      return true;
    },
  };
  let approvedCommand: walletSdk.WalletIssuanceCommand | undefined;
  const clientId = randomUUID();
  const resolveCommand = jest.fn(async (access: { issuer: string; subject: string; clientId: string }, tenant: { configurationId: string }) =>
    access.issuer === issuer && access.subject === e.resourceUuid && access.clientId === clientId
      && tenant.configurationId === requested.configurationId ? approvedCommand : undefined);
  const tenantVaultId = getTenantVaultId(profile.sector, profile.tenantId);
  const vault = new VaultMemRepository();
  const cache = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), cache, {
    es256CredentialTenantVaultId: tenantVaultId,
  });
  const employeeDid = e.didWeb + ':employee';
  const review = { revision: e.resourceUuid, walletKeyThumbprint: toJwkThumbprintSha256Urn(holderJwk) };
  const sourceIssuer = { organizationReference: e.httpsBaseUrl + '/issuer', legalIdentifier: e.resourceUuid, jurisdiction };
  const proofReference = e.httpsBaseUrl + '/protected-qualification-proof';
  const verifierOrigin = 'https://verifier.example';
  const verifierClient = 'x509_hash:workforce-verifier';
  const verifierRequest = verifierOrigin + '/wallet/request.jwt/workforce';
  let verifierNonce = '';
  let externalPresentation: string | undefined;
  const presentationVerifier = new walletSdk.EudiVerifierClient({
    baseUrl: verifierOrigin,
    fetch: async (url, init) => {
      if (String(url) === verifierOrigin + '/ui/presentations' && init?.method === 'POST') {
        verifierNonce = (JSON.parse(String(init.body)) as { nonce: string }).nonce;
        return Response.json({ transaction_id: 'verifier-side-reference', client_id: verifierClient,
          request_uri: verifierRequest, request_uri_method: 'get' });
      }
      expect(String(url)).toBe(verifierOrigin + '/ui/presentations/verifier-side-reference');
      return externalPresentation
        ? Response.json({ vp_token: { [requested.configurationId]: [externalPresentation] } })
        : Response.json({ error: 'PresentationNotSubmitted' }, { status: 400 });
    },
  });
  const qualification: ProfessionalQualification = {
    id: e.resourceUuid, subjectReference: employeeDid, type: QualificationType.Certificate,
    identifier: { value: e.resourceUuid }, code: { system: e.httpsBaseUrl + '/example-codes', code: 'example-certificate' },
    issuer: sourceIssuer, lifecycleStatus: QualificationLifecycleStatus.Active,
    proofs: [{ ...sourceIssuer, id: e.resourceUuid, authorityKind: QualificationAuthorityKind.QualificationIssuer,
      verificationStatus: QualificationVerificationStatus.Verified, verifiedAt: new Date(Math.floor(Date.now() / 1000) * 1000).toISOString(), proofReference }],
  };
  const manager = new ProfessionalWalletIssuanceManager({
    repository: vault, kms, replay: new ReplayProtectionStoreMem(), presentationVerifier,
    verify: async input => ({ actorDid: employeeDid, employeeId: e.resourceUuid,
      role, clientId: input.clientId,
      expiresAt: Math.floor(Date.now() / 1000) + 60, presentationId: input.presentation }),
    reviewedIdentity: { configurationId: reviewedIdentity.configurationId,
      readApproval: async employee => employee.actorDid === employeeDid
        ? { ...review, claims: { [SchemaOrgPersonClaim.GivenName]: 'Review' } } : undefined },
    reviewedQualification: { configurationId: reviewedQualification.configurationId,
      readApproval: async employee => employee.actorDid === employeeDid ? { ...review, qualification } : undefined },
  });
  const issue = jest.fn(manager.issue.bind(manager));
  const issuerState = randomUUID();
  const prepareLaunch = jest.fn(async (_tenant: unknown, command: walletSdk.WalletIssuanceCommand) => {
    approvedCommand = command;
    return issuerState;
  });
  const options = { profile, reviewedIdentity, reviewedQualification, apiBase: e.httpsBaseUrl, secret: randomBytes(32),
    store: createMemoryWalletOfferStore(), manager: { begin: manager.begin.bind(manager), reserve: manager.reserve.bind(manager), issue },
    presentation: { start: manager.startPresentation.bind(manager), check: manager.checkPresentation.bind(manager) },
    tenants: { isTenantOperational: async () => true, getTenantDid: async () => e.didWeb },
    authorizationCode: {
      verification, configurationIds: [reviewedIdentity.configurationId, reviewedQualification.configurationId], resolveCommand, prepareLaunch,
      discovery: {
        authorizationServer: { issuer, jwks_uri: jwksUri, authorization_endpoint: issuer + '/authorize',
          token_endpoint: issuer + '/token', pushed_authorization_request_endpoint: issuer + '/par',
          response_types_supported: ['code'], grant_types_supported: ['authorization_code'],
          code_challenge_methods_supported: ['S256'], dpop_signing_alg_values_supported: ['ES256'] },
        protectedResource: { resource: audience, authorization_servers: [issuer], scopes_supported: [scope],
          dpop_bound_access_tokens_required: true, dpop_signing_alg_values_supported: ['ES256'] },
      },
    },
  };
  if (!Object.hasOwn(walletSdk, 'createCredentialAuthorizationCodeVerifier')) {
    expect(() => createProfessionalWalletRouter(options)).toThrow(/requires an antifraud sdk with authorization-code support/i);
    return;
  }
  try {
    await kms.init();
    await kms.provisionKeys(tenantVaultId);
    const tenantKey = await kms.getPublicVerificationKey(tenantVaultId, 'ES256', 'vc_sign');
    if (!tenantKey) throw new Error('Missing tenant wallet signing key');
    const [issuerCertificates, unrelatedCertificates] = issueTestWalletCertificates(
      new URL(audience).hostname, tenantKey, holderJwk,
    );
    expect(() => createProfessionalWalletRouter({
      ...options, issuerCertificates: {
        ...issuerCertificates, certificateChain: [...issuerCertificates.certificateChain, issuerCertificates.trustAnchor],
      },
    })).toThrow(/trust anchor must remain outside/i);
    const certifiedOptions = { ...options, issuerCertificates };
    const app = express().use(express.json()).use(createProfessionalWalletRouter(certifiedOptions));
    const launchRequest = {client_id: clientId, vp_token: e.resourceUuid, credential_configuration_id: requested.configurationId,
      grant_type: 'authorization_code'};
    const wrongIssuerOptions = { ...options, issuerCertificates: unrelatedCertificates };
    const wrongIssuerApp = express().use(express.json()).use(createProfessionalWalletRouter(wrongIssuerOptions));
    await request(wrongIssuerApp).post(path + '/_authorize').send(launchRequest).expect(403);
    await request(app).post(path + '/_authorize').send({...launchRequest, issuer_state: 'caller-state'}).expect(400);
    await request(app).post(path + '/_authorize').send({...launchRequest, credential_configuration_id: profile.configurationId}).expect(403);
    expect(prepareLaunch).not.toHaveBeenCalled();
    const launch = await request(app).post(path + '/_authorize').send(launchRequest).expect(201);
    expect(launch.headers['cache-control']).toBe('no-store');
    expect(launch.body).toEqual({ credentialOffer: {
      credential_issuer: audience, credential_configuration_ids: [requested.configurationId],
      grants: {authorization_code: {authorization_server: issuer, issuer_state: issuerState}},
    } });
    expect(prepareLaunch).toHaveBeenCalledWith(
      expect.objectContaining({tenantDid: e.didWeb, configurationId: requested.configurationId}),
      approvedCommand,
    );
    await request(app).post(path + '/_authorize').send(launchRequest).expect(403);
    const metadata = await request(app).get('/.well-known/openid-credential-issuer' + path).expect(200);
    expect(metadata.body.authorization_servers).toEqual([audience, issuer]);
    expect(metadata.body.credential_configurations_supported[requested.configurationId].scope).toBe(scope);
    const { body: nonce } = await request(app).post(path + '/nonce').expect(200);
    const token = await new SignJWT({ scope, client_id: clientId, cnf: { jkt: await calculateJwkThumbprint(holderJwk) } })
      .setIssuer(issuer).setSubject(e.resourceUuid).setAudience(audience).setJti(randomUUID()).setIssuedAt().setExpirationTime('5m')
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid: issuerJwk.kid }).sign(tokenKey.privateKey);
    const proof = await new SignJWT({ nonce: nonce.c_nonce }).setAudience(audience).setIssuedAt()
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: holderJwk }).sign(holder.privateKey);
    const redeem = async (target = endpoint, configurationId = requested.configurationId) => {
      const dpop = await new SignJWT({ htu: target, htm: 'POST', ath: createHash('sha256').update(token).digest('base64url') })
        .setIssuedAt().setJti(randomUUID()).setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: holderJwk }).sign(holder.privateKey);
      return request(app).post(path + '/credential').set('Authorization', `DPoP ${token}`).set('DPoP', dpop)
        .send({ credential_configuration_id: configurationId, proofs: { jwt: [proof] } });
    };
    expect((await redeem(endpoint + '-wrong')).status).toBe(401);
    expect((await redeem(endpoint, profile.configurationId)).status).toBe(400);
    expect(resolveCommand).not.toHaveBeenCalled();
    expect((await redeem(endpoint, other.configurationId)).status).toBe(400);
    expect(issue).not.toHaveBeenCalled();
    const accepted = await redeem();
    expect(accepted.status).toBe(200);
    const [credential, disclosure] = accepted.body.credentials[0].credential.split('~');
    const leaf = new X509Certificate(Buffer.from(issuerCertificates.certificateChain[0], 'base64'));
    const { payload, protectedHeader } = await jwtVerify(credential, leaf.publicKey, {
      issuer: audience, algorithms: ['ES256'], typ: 'dc+sd-jwt',
    });
    expect(protectedHeader.x5c).toEqual(issuerCertificates.certificateChain);
    expect(payload).toMatchObject({ vct: requested.vct, cnf: { jwk: holderJwk },
      _sd: [createHash('sha256').update(disclosure).digest('base64url')] });
    const disclosed = JSON.parse(Buffer.from(disclosure, 'base64url').toString()).slice(1);
    if (kind === 'identity') {
      expect(disclosed).toEqual(['givenName', 'Review']);
    } else {
      expect(disclosed[0]).toBe('hasCredential');
      expect(disclosed[1]).toMatchObject({ '@type': 'EducationalOccupationalCredential',
        credentialCategory: QualificationType.Certificate, publisher: { '@id': sourceIssuer.organizationReference } });
      expect(JSON.stringify(disclosed)).not.toContain(proofReference);
    }
    expect(resolveCommand).toHaveBeenCalledWith(expect.objectContaining({ issuer, subject: e.resourceUuid, clientId }),
      expect.objectContaining({ tenantDid: e.didWeb, configurationId: requested.configurationId }));
    expect(issue).toHaveBeenCalledWith(expect.objectContaining({ tenantDid: e.didWeb }), approvedCommand, holderJwk);
    expect((await redeem()).status).toBe(400);
    expect(issue).toHaveBeenCalledTimes(1);

    const present = (proof: string, reference?: string, client = clientId) => request(app).post(path + '/_present').send({
      client_id: client, vp_token: proof, credential_configuration_id: requested.configurationId, ...(reference && { reference }),
    });
    const started = await present('start-reviewed-presentation').expect(201);
    expect(started.body).toEqual({ reference: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/u),
      clientId: verifierClient, requestUri: verifierRequest, requestUriMethod: 'get' });
    expect(started.headers['cache-control']).toBe('no-store');
    await present('another-client', started.body.reference, randomUUID()).expect(403);
    await present('pending-presentation', started.body.reference).expect(200, { outcome: 'pending' });
    const sdJwt = credential + '~';
    const keyBinding = await new SignJWT({
      nonce: verifierNonce, sd_hash: createHash('sha256').update(sdJwt).digest('base64url'),
    }).setIssuedAt().setAudience(verifierClient).setProtectedHeader({ typ: 'kb+jwt', alg: 'ES256' }).sign(holder.privateKey);
    externalPresentation = sdJwt + keyBinding;
    await present('verified-presentation', started.body.reference).expect(200, { outcome: 'verified' });
    await present('replayed-presentation', started.body.reference).expect(403);
  } finally { kms.destroy(); vault.clear(); }
});
