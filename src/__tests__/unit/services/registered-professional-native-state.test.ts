// Flow contract: verify the signed professional projection against protected employment, licence and device records. Issue a holder-bound credential through the tenant signing key, then reject a pending offer when the exact underlying employment changes.
import { createHash, randomUUID } from 'node:crypto';
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { buildProfessionalEmployeeCredential } from 'sos-data-utils-ts/professional-smart';
import { verifyRegisteredProfessionalIdentity } from '../../../bootstrap/verify-registered-presentation-identity';
import { CredentialLedgerAdapterMem } from '../../../adapters/CredentialLedgerAdapterMem';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { ProfessionalWalletIssuanceManager, WalletAuthorizationError } from '../../../managers/ProfessionalWalletIssuanceManager';
import { LedgerPresentationVerifier } from '../../../services/LedgerPresentationVerifier';
import { KmsService } from '../../../services/KmsService';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';
import { getEnvSectionId } from '../../../utils/section-env';

it('binds a signed wallet offer to exact current professional state and signs immutable claims', async () => {
  const vault = new VaultMemRepository(); let kms: KmsService;
  const tenants = new TenantsCacheManager(vault, () => kms, e.tenantId);
  const cryptography = new CryptographyService(new AdapterCryptoSdkNode());
  kms = new KmsService(cryptography, tenants);
  const vaultId = e.tenantId; const employeeCollection = `${e.tenantId}-employees`;
  try {
    await kms.init(); await kms.provisionKeys(vaultId);
    const now = Math.floor(Date.now() / 1000);
    const actorDid = `${e.didWeb}:employee`;
    const keys = await generateKeyPair('ES384');
    const publicKey = { ...await exportJWK(keys.publicKey), kid: `${actorDid}#device` };
    const profile = { clientId: e.resourceUuid, subjectId: `${e.resourceUuid}-employee`,
      activationCode: `${e.resourceUuid}-activation`, jwks: { keys: [publicKey] } };
    const licence = { id: `${e.resourceUuid}-licence`, status: 'active', subjectId: profile.subjectId, activationCode: profile.activationCode,
      issuedToRole: HealthcareActorRoles.GeneralistMedicalPractitioner, exp: now + 600, deviceBindings: [{ clientId: profile.clientId, status: 'active' }] };
    const employee = { status: 'active', didDocument: { id: actorDid }, claims: { [SchemaOrgPersonClaim.Email]: e.firstContactEmail, [SchemaOrgPersonClaim.HasOccupation]: licence.issuedToRole } };
    const store = async (id: string, section: string, content: Record<string, unknown>) => {
      const document = await kms.protectConfidentialData({ id, status: content.status || 'active', sequence: 0, content } as any, vaultId);
      expect(document.jwe || document.blob).toBeTruthy(); expect(document.content).toBeUndefined();
      await vault.put(section === 'employees' ? employeeCollection : vaultId, [document], getEnvSectionId(section));
    };
    await store(profile.clientId, 'device-profiles', profile); await store(licence.id, 'device-licenses', licence); await store(profile.subjectId, 'employees', employee);
    const credential = buildProfessionalEmployeeCredential({ actorDid, role: licence.issuedToRole, email: e.firstContactEmail });
    const verify = () => verifyRegisteredProfessionalIdentity({ credential, holder: profile.clientId, vaultId, employeeCollection, kmsService: kms, vaultRepository: vault, now });
    await expect(verify()).resolves.toMatchObject({ actorDid, role: licence.issuedToRole });
    const authorizationAudience = `${e.httpsBaseUrl}/identity/wallet-authorization`;
    const signPresentation = () => new SignJWT({ iss: profile.clientId, aud: authorizationAudience, iat: now, exp: now + 120,
      jti: randomUUID(), vp: { holder: profile.clientId, verifiableCredential: [credential] } })
      .setProtectedHeader({ alg: 'ES384', kid: publicKey.kid }).sign(keys.privateKey);
    const presentation = await signPresentation();
    const verifier = new LedgerPresentationVerifier({
      network: 'test', ledgerKind: 'memory', ledger: new CredentialLedgerAdapterMem(), now: () => now,
      resolveHolderKeys: async holder => {
        const document = await vault.get<any>(vaultId, holder, getEnvSectionId('device-profiles'));
        return (await kms.unprotectConfidentialData<typeof profile>(document!, vaultId)).jwks;
      },
      assertActiveKey: async holder => {
        const device = await vault.get<any>(vaultId, holder, getEnvSectionId('device-profiles'));
        if (device?.status !== 'active') throw new Error('Device is inactive.');
      },
      resolveIssuerKeys: async () => { throw new Error('Stored professional authority should be used.'); },
      verifyRegisteredIdentity: (projection, holder) => verifyRegisteredProfessionalIdentity({ credential: projection,
        holder, vaultId, employeeCollection, kmsService: kms, vaultRepository: vault, now }),
      authorize: async () => { throw new Error('Wallet authorization must not request data access.'); },
    });
    const verifyWallet = () => verifier.verifyProfessionalWalletEligibility({ tenantDid: e.didWeb,
      tenantVaultId: vaultId, clientId: profile.clientId, authorizationAudience, presentation });
    await expect(verifyWallet()).resolves.toMatchObject({ actorDid, role: licence.issuedToRole, employeeId: profile.subjectId });

    const manager = new ProfessionalWalletIssuanceManager({
      repository: vault, kms, replay: new ReplayProtectionStoreMem(),
      verify: input => verifier.verifyProfessionalWalletEligibility(input),
      now: () => now,
    });
    const walletTenant = {
      tenantVaultId: vaultId, tenantDid: e.didWeb, authorizationAudience,
      configurationId: 'employment', vct: `${e.httpsBaseUrl}/types/employment`,
      credentialSigningAlgorithm: 'ML-DSA-65' as const,
    };
    const holder = await exportJWK((await generateKeyPair('ES256')).publicKey);
    const authorize = async (proof: string) => {
      const reference = await manager.begin(walletTenant, { clientId: profile.clientId, presentation: proof });
      return (await manager.reserve(walletTenant, reference)).command;
    };
    const command = await authorize(presentation);
    const signed = await manager.issue(walletTenant, command, holder);
    const [compact, disclosure] = signed.credential.split('~');
    const assertionKey = await kms.getPublicVerificationKey(vaultId, undefined, 'vc_sign');
    expect(await cryptography.verifyJws(compact, assertionKey!)).toBe(true);
    expect(decodeJwt(compact)).toMatchObject({
      iss: walletTenant.tenantDid,
      vct: walletTenant.vct,
      cnf: { jwk: holder },
      _sd: [createHash('sha256').update(disclosure).digest('base64url')],
    });
    expect(JSON.parse(Buffer.from(disclosure, 'base64url').toString('utf8')).slice(1)).toEqual([
      SchemaOrgPersonClaim.HasOccupation.split('.').at(-1), licence.issuedToRole,
    ]);

    // The tenant can re-enrol the same legal actor and role under another employee record.
    // Old wallet offers must stay bound to the exact employment which authorized them.
    const stale = await authorize(await signPresentation());
    const replacementId = randomUUID();
    await store(replacementId, 'employees', employee);
    await store(profile.clientId, 'device-profiles', { ...profile, subjectId: replacementId });
    await store(licence.id, 'device-licenses', { ...licence, subjectId: replacementId });
    await expect(verifyWallet()).resolves.toMatchObject({ actorDid, role: licence.issuedToRole, employeeId: replacementId });
    const redeem = async () => { await manager.issue(walletTenant, stale, holder); };
    await expect(redeem()).rejects.toBeInstanceOf(WalletAuthorizationError);
    await store(profile.clientId, 'device-profiles', profile);
    await store(licence.id, 'device-licenses', licence);

    const licenceDocument = await vault.get<any>(vaultId, licence.id, getEnvSectionId('device-licenses'));
    await vault.put(vaultId, [{ ...licenceDocument, status: 'revoked' }], getEnvSectionId('device-licenses'));
    await expect(verify()).rejects.toThrow(/licence|inactive|revok/i);
    await expect(verifyWallet()).rejects.toThrow(/licence|inactive|revok/i);
    await store(licence.id, 'device-licenses', licence);
    await store(licence.id, 'device-licenses', { ...licence, exp: now - 1 }); await expect(verify()).rejects.toThrow(/expired|inactive/i);
    await store(licence.id, 'device-licenses', licence);
    await store(profile.subjectId, 'employees', { ...employee, claims: { ...employee.claims, [SchemaOrgPersonClaim.HasOccupation]: HealthcareActorRoles.NursingProfessional } });
    await expect(verify()).rejects.toThrow(/role|employment/i);
    await store(profile.subjectId, 'employees', employee);
    await store(profile.clientId, 'device-profiles', { ...profile, status: 'revoked' }); await expect(verify()).rejects.toThrow(/device|inactive/i);
  } finally { kms.destroy(); vault.clear(); }
});
