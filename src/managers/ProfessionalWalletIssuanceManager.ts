import { createHash, createPublicKey, randomBytes, randomUUID } from 'node:crypto';
import type { BoundSdJwtExpectation, EudiVerifierClient } from 'antifraud-sdk-node-ts';
import { canonicalRequestDigest } from 'antifraud-data-utils-ts/clearing-house';
import { isJwkThumbprintSha256Urn, toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import { IdentityAttestationCapability } from 'antifraud-data-utils-ts';
import { defineProfessionalQualification, projectProfessionalQualificationToSchemaOrg, QualificationAuthorityKind,
  QualificationLifecycleStatus, QualificationVerificationStatus, type ProfessionalQualification } from 'antifraud-data-utils-ts/identity-assurance';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IReplayProtectionStore } from '../adapters/replay-protection-store';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { OpenBaoWalletSigner } from '../services/openbao-wallet-signer';
import type { LedgerPresentationVerifier } from '../services/LedgerPresentationVerifier';
import { getEnvSectionId } from '../utils/section-env';
import type { ProfessionalWalletIssuerCertificate } from '../utils/professional-wallet-certificate';

export type ProfessionalCredentialSigningAlgorithm = 'ES256' | 'ES384' | 'ML-DSA-65';

export type ProfessionalWalletTenant = Readonly<{
  tenantVaultId: string;
  tenantDid: string;
  authorizationAudience: string;
  configurationId: string;
  vct: string;
  credentialSigningAlgorithm?: ProfessionalCredentialSigningAlgorithm;
  issuerCertificate?: ProfessionalWalletIssuerCertificate;
}>;

type RegisteredEmployee = Readonly<{
  tenantVaultId: string;
  tenantDid: string;
  employeeId: string;
  actorDid: string;
  clientId: string;
}>;

export type EmployerIdentityWalletApproval = Readonly<{
  configurationId: string;
  /** Reads the current reviewed identity and enrolled wallet key for this exact employment. */
  readApproval(employee: RegisteredEmployee): Promise<Readonly<{
    revision: string;
    walletKeyThumbprint: string;
    claims: Readonly<Record<string, string>>;
  }> | undefined>;
}>;

export type EmployerQualificationWalletApproval = Readonly<{
  configurationId: string;
  /** Reads the mapped employee's evidence, verified source-issuer proof and enrolled key using current authority. */
  readApproval(employee: RegisteredEmployee): Promise<Readonly<{
    revision: string;
    walletKeyThumbprint: string;
    qualification: ProfessionalQualification;
  }> | undefined>;
}>;

type ReviewedApproval = Readonly<{
  claims: readonly (readonly [string, unknown])[];
  digest: string;
  walletKeyThumbprint: string;
  expiresAt?: number;
}>;

type WalletAuthorization = Readonly<{
  tenantDid: string;
  clientId: string;
  employeeId: string;
  actorDid: string;
  role: string;
  presentation: string;
  expiresAt: number;
  offered: boolean;
  reviewedApprovalDigest?: string;
  configurationId: string;
  vct: string;
  credentialSigningAlgorithm?: ProfessionalCredentialSigningAlgorithm;
  credentialIssuer?: string;
  authorizationAudience: string;
}>;

type WalletCommand = Readonly<{
  capability: typeof IdentityAttestationCapability.AttestRelationship;
  actorReference: string;
  subjectReference: string;
  verificationTransactionId: string;
}>;

type ProfileProof = Readonly<{ clientId: string; presentation: string }>;
type WalletPresentation = Readonly<{
  binding: string;
  verifierTransactionId: string;
  expected: BoundSdJwtExpectation;
  expiresAt: number;
}>;

const opaqueReference = /^[A-Za-z0-9_-]{43}$/u;
const section = () => getEnvSectionId('professional-wallet-authorizations');
const presentationSection = () => getEnvSectionId('professional-wallet-presentations');
const presentationLifetimeSeconds = 300;
const hash = (value: string) => createHash('sha256').update(value);
const reviewedNameClaims = new Map<string, string>([SchemaOrgPersonClaim.GivenName, SchemaOrgPersonClaim.FamilyName,
  SchemaOrgPersonClaim.Name].map(claim => [claim, claim.split('.').at(-1)!]));
const roleClaim = SchemaOrgPersonClaim.HasOccupation.split('.').at(-1)!;

function commandFor(reference: string): WalletCommand {
  return {
    capability: IdentityAttestationCapability.AttestRelationship,
    actorReference: `urn:sha256:${hash(`actor:${reference}`).digest('hex')}`,
    subjectReference: `urn:sha256:${hash(`subject:${reference}`).digest('hex')}`,
    verificationTransactionId: reference,
  };
}

function validateHolderKey(input: unknown) {
  const key = input as (JsonWebKey & { pub?: string }) | null;
  const invalid = () => new TypeError('Wallet credential requires a supported public holder JWK.');
  if (!key || typeof key !== 'object' || Array.isArray(key)) throw invalid();
  if (key.kty === 'EC' && (key.crv === 'P-256' || key.crv === 'P-384') && Object.keys(key).length === 4
    && typeof key.x === 'string' && typeof key.y === 'string') {
    const jwk = { kty: key.kty, crv: key.crv, x: key.x, y: key.y };
    const actual = createPublicKey({ key: jwk, format: 'jwk' }).export({ format: 'jwk' });
    if (actual.x !== jwk.x || actual.y !== jwk.y) throw invalid();
    return jwk;
  }
  if (key.kty === 'OKP' && key.crv === 'Ed25519' && Object.keys(key).length === 3 && typeof key.x === 'string') {
    const jwk = { kty: key.kty, crv: key.crv, x: key.x };
    const actual = createPublicKey({ key: jwk, format: 'jwk' }).export({ format: 'jwk' });
    if (actual.x !== jwk.x) throw invalid();
    return jwk;
  }
  if (key.kty === 'AKP' && (key.alg === 'ML-DSA-44' || key.alg === 'ML-DSA-65') && Object.keys(key).length === 3
    && typeof key.pub === 'string') {
    const jwk = { kty: key.kty, alg: key.alg, pub: key.pub };
    const actual = createPublicKey({ key: jwk, format: 'jwk' }).export({ format: 'jwk' }) as typeof jwk;
    if (actual.pub !== jwk.pub) throw invalid();
    return jwk;
  }
  throw invalid();
}

export class WalletAuthorizationError extends Error {}

export class ProfessionalWalletIssuanceManager {
  constructor(private readonly dependencies: {
    repository: Pick<IVaultRepository, 'get' | 'put' | 'delete'>;
    kms: Pick<IKmsService, 'protectConfidentialData' | 'unprotectConfidentialData' | 'getPublicVerificationKey'
      | 'createCompactJws' | 'createCompactJwsFromEncodedPayload'>;
    replay: IReplayProtectionStore;
    issuerSigner?: OpenBaoWalletSigner;
    verify: LedgerPresentationVerifier['verifyProfessionalWalletEligibility'];
    reviewedIdentity?: EmployerIdentityWalletApproval;
    reviewedQualification?: EmployerQualificationWalletApproval;
    presentationVerifier?: Pick<EudiVerifierClient, 'initialize' | 'getBoundSdJwtResult'>;
    now?: () => number;
  }) {}

  /** Create a verifier transaction for the current reviewed credential and enrolled wallet. */
  async startPresentation(tenant: ProfessionalWalletTenant, proof: ProfileProof) {
    const verifier = this.dependencies.presentationVerifier;
    if (!verifier) throw new WalletAuthorizationError('Professional wallet presentation is unavailable.');
    const { eligibility, review, binding, issuer } = await this.presentationBinding(tenant, proof);
    await this.reserveOnce(tenant, 'openid4vp-proof', `${eligibility.clientId}:${eligibility.presentationId}`, eligibility.expiresAt);
    const expiresAt = Math.min(this.now() + presentationLifetimeSeconds, review.expiresAt ?? Infinity,
      tenant.issuerCertificate?.validUntil ?? Infinity);
    const nonce = randomBytes(32).toString('base64url');
    const { configurationId: queryId, vct } = tenant;
    const transaction = await verifier.initialize({
      nonce, dcqlQuery: { credentials: [{
        id: queryId, format: 'dc+sd-jwt', meta: { vct_values: [vct] }, require_cryptographic_holder_binding: true,
      }] },
    });
    if (expiresAt <= this.now()) throw new WalletAuthorizationError('Professional wallet presentation is unavailable.');
    const reference = randomBytes(32).toString('base64url');
    const state: WalletPresentation = {
      binding, expiresAt, verifierTransactionId: transaction.transaction_id,
      expected: { queryId, issuer, vct, holderThumbprint: review.walletKeyThumbprint, clientId: transaction.client_id, nonce },
    };
    const record = await this.dependencies.kms.protectConfidentialData({
      id: reference, status: 'active', sequence: 0, content: state,
    } as ConfidentialStorageDoc, tenant.tenantVaultId);
    if (record.content || !await this.dependencies.repository.put(tenant.tenantVaultId, [record], presentationSection())) {
      throw new Error('Professional wallet presentation could not be stored securely.');
    }
    return { reference, clientId: transaction.client_id, requestUri: transaction.request_uri, requestUriMethod: transaction.request_uri_method };
  }

  /** Report a verifier outcome once, with a fresh proof from the same enrolled profile. */
  async checkPresentation(tenant: ProfessionalWalletTenant, input: ProfileProof & { reference: string }) {
    const unavailable = () => new WalletAuthorizationError('Professional wallet presentation is unavailable.');
    const verifier = this.dependencies.presentationVerifier;
    if (!verifier || !opaqueReference.test(input.reference)) throw unavailable();
    const { eligibility, binding } = await this.presentationBinding(tenant, input);
    const record = await this.dependencies.repository.get<ConfidentialStorageDoc>(
      tenant.tenantVaultId, input.reference, presentationSection(),
    );
    if (record?.status !== 'active') throw unavailable();
    const state = await this.dependencies.kms.unprotectConfidentialData<WalletPresentation>(record, tenant.tenantVaultId);
    if (!state || state.binding !== binding || state.expiresAt <= this.now()) throw unavailable();
    await this.reserveOnce(tenant, 'openid4vp-proof', `${eligibility.clientId}:${eligibility.presentationId}`, eligibility.expiresAt);
    const { outcome } = await verifier.getBoundSdJwtResult(state.verifierTransactionId, state.expected);
    if (outcome === 'pending') {
      if (state.expiresAt <= this.now()) throw unavailable();
      return { outcome };
    }
    if (outcome === 'verified' && (await this.presentationBinding(tenant, input)).binding !== state.binding) throw unavailable();
    await this.reserveOnce(tenant, 'openid4vp-result', input.reference, state.expiresAt);
    if (!await this.dependencies.repository.delete(tenant.tenantVaultId, input.reference, presentationSection())) {
      throw unavailable();
    }
    return { outcome };
  }

  private async presentationBinding(tenant: ProfessionalWalletTenant, proof: ProfileProof) {
    const eligibility = await this.dependencies.verify({
      tenantVaultId: tenant.tenantVaultId, tenantDid: tenant.tenantDid, authorizationAudience: tenant.authorizationAudience,
      clientId: proof.clientId, presentation: proof.presentation,
    });
    const { actorDid, employeeId, clientId, role } = eligibility;
    const review = await this.readReviewedApproval(tenant, { actorDid, employeeId, clientId });
    if (!review) throw new WalletAuthorizationError('Reviewed wallet credential is unavailable.');
    const issuer = tenant.issuerCertificate?.issuer ?? tenant.tenantDid;
    const binding = canonicalRequestDigest({
      tenant: tenant.tenantDid, clientId, employeeId, actorDid, role, configurationId: tenant.configurationId,
      vct: tenant.vct, issuer, reviewDigest: review.digest,
    });
    return { eligibility, review, binding, issuer };
  }

  async begin(tenant: ProfessionalWalletTenant, input: { clientId: string; presentation: string }): Promise<string> {
    const { clientId, presentation } = input;
    const { presentationId, expiresAt, employeeId, actorDid, role } = await this.dependencies.verify({ ...tenant, clientId, presentation });
    const reviewed = await this.readReviewedApproval(tenant, { clientId, employeeId, actorDid });
    await this.getSigningKeyId(tenant);
    await this.reserveOnce(tenant, 'presentation', `${clientId}:${presentationId}`, expiresAt);
    const reference = randomBytes(32).toString('base64url');
    const { tenantDid, configurationId, vct, authorizationAudience, credentialSigningAlgorithm = 'ES256', issuerCertificate } = tenant;
    await this.write(tenant, reference, { tenantDid, clientId, employeeId, actorDid, role, presentation, expiresAt,
      configurationId, vct, authorizationAudience, credentialSigningAlgorithm, offered: false,
      ...(issuerCertificate && { credentialIssuer: issuerCertificate.issuer }),
      ...(reviewed && { reviewedApprovalDigest: reviewed.digest }),
    }, 0);
    return reference;
  }

  async reserve(tenant: ProfessionalWalletTenant, reference: string) {
    const current = await this.read(tenant, reference);
    if (current.authorization.offered) throw new WalletAuthorizationError('Wallet authorization was already used.');
    await this.reserveOnce(tenant, 'offer', reference, current.authorization.expiresAt);
    await this.write(tenant, reference, { ...current.authorization, offered: true }, current.sequence + 1);
    return { command: commandFor(reference), configurationId: tenant.configurationId };
  }

  async issue(tenant: ProfessionalWalletTenant, command: unknown, walletKey: unknown) {
    const reference = (command as WalletCommand | undefined)?.verificationTransactionId;
    const expected = commandFor(reference || '');
    if (!reference || !opaqueReference.test(reference) || Object.keys(command as WalletCommand).length !== 4
      || Object.entries(expected).some(([key, value]) => (command as Record<string, unknown>)[key] !== value)) {
      throw new WalletAuthorizationError('Wallet authorization command is invalid.');
    }
    const holderKey = validateHolderKey(walletKey);
    const { authorization } = await this.read(tenant, reference);
    if (!authorization.offered) throw new WalletAuthorizationError('Wallet authorization has no reserved offer.');
    await this.assertCurrentEmployment(tenant, authorization);
    const reviewed = await this.currentReviewedApproval(tenant, authorization, holderKey);
    const signingKeyId = await this.getSigningKeyId(tenant);
    await this.reserveOnce(tenant, 'sign', reference, authorization.expiresAt);
    if (!await this.dependencies.repository.delete(tenant.tenantVaultId, reference, section())) {
      throw new Error('Wallet authorization could not be consumed.');
    }
    const issuanceId = `urn:uuid:${randomUUID()}`;
    const issuedAt = this.now();
    const claims = reviewed?.claims ?? [[roleClaim, authorization.role]];
    const disclosures = claims.map(([name, value]) =>
      Buffer.from(JSON.stringify([randomBytes(16).toString('base64url'), name, value])).toString('base64url'));
    const certificate = tenant.issuerCertificate;
    const payload = {
      iss: certificate?.issuer ?? tenant.tenantDid,
      vct: tenant.vct,
      iat: issuedAt,
      exp: Math.min(issuedAt + 300, reviewed?.expiresAt ?? Infinity, certificate?.validUntil ?? Infinity),
      jti: issuanceId,
      cnf: { jwk: holderKey },
      _sd_alg: 'sha-256',
      _sd: disclosures.map(disclosure => hash(disclosure).digest('base64url')),
    };
    const issuerSigner = this.getIssuerSigner(tenant);
    const credential = issuerSigner
      ? await issuerSigner.sign(tenant, Buffer.from(JSON.stringify(payload)).toString('base64url'),
        certificate ? { typ: 'dc+sd-jwt', x5c: certificate.x5c } : { typ: 'dc+sd-jwt' })
      : await this.signLocally(tenant, payload, signingKeyId);
    await this.assertCurrentEmployment(tenant, authorization);
    await this.currentReviewedApproval(tenant, authorization, holderKey);
    return { issuanceId, credential: `${credential}~${disclosures.join('~')}~` };
  }

  private signLocally(tenant: ProfessionalWalletTenant, payload: object, signingKeyId: string) {
    const certificate = tenant.issuerCertificate;
    return certificate
      ? this.dependencies.kms.createCompactJwsFromEncodedPayload!(
        Buffer.from(JSON.stringify(payload)).toString('base64url'), signingKeyId, tenant.tenantVaultId, 'vc_sign',
        { typ: 'dc+sd-jwt', x5c: certificate.x5c },
      )
      : this.dependencies.kms.createCompactJws(payload, signingKeyId, tenant.tenantVaultId, 'vc_sign', { typ: 'dc+sd-jwt' });
  }

  private async currentReviewedApproval(tenant: ProfessionalWalletTenant, authorization: WalletAuthorization,
    holderKey: ReturnType<typeof validateHolderKey>) {
    const reviewed = await this.readReviewedApproval(tenant, authorization);
    if (reviewed?.digest !== authorization.reviewedApprovalDigest) {
      throw new WalletAuthorizationError('Approved employer evidence has changed.');
    }
    if (reviewed && reviewed.walletKeyThumbprint !== toJwkThumbprintSha256Urn(holderKey)) {
      throw new WalletAuthorizationError('Proof must use the registered wallet key.');
    }
    return reviewed;
  }

  private async readReviewedApproval(tenant: ProfessionalWalletTenant, { clientId, actorDid, employeeId }:
    Pick<RegisteredEmployee, 'clientId' | 'actorDid' | 'employeeId'>): Promise<ReviewedApproval | undefined> {
    const { tenantVaultId, tenantDid, configurationId } = tenant;
    const employee = { tenantVaultId, tenantDid, clientId, actorDid, employeeId };
    const { reviewedIdentity, reviewedQualification } = this.dependencies;
    if (reviewedIdentity?.configurationId === configurationId) return this.readIdentityApproval(reviewedIdentity, employee);
    if (reviewedQualification?.configurationId === configurationId) return this.readQualificationApproval(reviewedQualification, employee);
    return undefined;
  }

  private async readIdentityApproval(policy: EmployerIdentityWalletApproval, employee: RegisteredEmployee): Promise<ReviewedApproval> {
    const approval = await policy.readApproval(employee);
    const claims = Object.entries(approval?.claims ?? {});
    if (!approval?.revision || !isJwkThumbprintSha256Urn(approval.walletKeyThumbprint)
      || !claims.length || claims.some(([key, value]) => !reviewedNameClaims.has(key)
        || typeof value !== 'string' || value.length === 0 || value.trim() !== value)) {
      throw new WalletAuthorizationError('Approved employer identity or registered wallet is unavailable.');
    }
    return {
      claims: claims.map(([key, value]) => [reviewedNameClaims.get(key)!, value] as const),
      digest: canonicalRequestDigest({ revision: approval.revision, walletKeyThumbprint: approval.walletKeyThumbprint,
        claims: Object.fromEntries(claims) }),
      walletKeyThumbprint: approval.walletKeyThumbprint,
    };
  }

  private async readQualificationApproval(policy: EmployerQualificationWalletApproval, employee: RegisteredEmployee): Promise<ReviewedApproval> {
    const approval = await policy.readApproval(employee);
    const unavailable = () => new WalletAuthorizationError('Approved employer qualification or registered wallet is unavailable.');
    if (!approval?.revision || !isJwkThumbprintSha256Urn(approval.walletKeyThumbprint)
      || approval.qualification?.subjectReference !== employee.actorDid) throw unavailable();

    let qualification: ProfessionalQualification;
    try {
      qualification = defineProfessionalQualification(approval.qualification);
    } catch {
      throw unavailable();
    }
    const now = this.now() * 1000;
    const validFrom = qualification.period?.start;
    const validUntil = qualification.period?.end;
    const expiresAt = validUntil && Math.floor(Date.parse(validUntil) / 1000);
    const verifiedIssuerProofs = qualification.proofs.filter(proof => proof.authorityKind === QualificationAuthorityKind.QualificationIssuer
      && proof.verificationStatus === QualificationVerificationStatus.Verified && Date.parse(proof.verifiedAt) <= now);
    if (qualification.lifecycleStatus !== QualificationLifecycleStatus.Active || !verifiedIssuerProofs.length
      || (validFrom !== undefined && !(Date.parse(validFrom) <= now))
      || (validUntil !== undefined && !(typeof expiresAt === 'number' && expiresAt * 1000 > now))) throw unavailable();

    const { hasCredential } = projectProfessionalQualificationToSchemaOrg({ ...qualification, proofs: verifiedIssuerProofs });
    const { revision, walletKeyThumbprint } = approval;
    return {
      claims: Object.entries({ hasCredential }),
      digest: canonicalRequestDigest({ revision, walletKeyThumbprint, qualification }),
      walletKeyThumbprint,
      expiresAt: typeof expiresAt === 'number' ? expiresAt : undefined,
    };
  }

  private async assertCurrentEmployment(tenant: ProfessionalWalletTenant, authorization: WalletAuthorization) {
    const { clientId, presentation, employeeId, actorDid, role } = authorization;
    const current = await this.dependencies.verify({ ...tenant, clientId, presentation }).catch(() => undefined);
    if (!current || authorization.expiresAt <= this.now() || current.clientId !== clientId
      || current.employeeId !== employeeId || current.actorDid !== actorDid || current.role !== role) {
      throw new WalletAuthorizationError('Professional wallet employment is no longer authorized.');
    }
  }

  private getIssuerSigner(tenant: ProfessionalWalletTenant) {
    return tenant.credentialSigningAlgorithm === 'ML-DSA-65' ? this.dependencies.issuerSigner : undefined;
  }

  private async getSigningKeyId(tenant: ProfessionalWalletTenant): Promise<string> {
    const algorithm = tenant.credentialSigningAlgorithm ?? 'ES256';
    // The default credential slot excludes communication keys even on a historical tenant.
    const issuerSigner = this.getIssuerSigner(tenant);
    const key = issuerSigner?.keyFor(tenant) ?? await this.dependencies.kms.getPublicVerificationKey(
      tenant.tenantVaultId, algorithm === 'ML-DSA-65' ? undefined : algorithm, 'vc_sign',
    );
    if (!key?.kid || !('alg' in key) || key.alg !== algorithm) throw new Error('Tenant wallet credential signing key is unavailable.');
    const certificate = tenant.issuerCertificate;
    if (certificate) {
      const now = this.now();
      if (algorithm !== certificate.algorithm || (!issuerSigner && !this.dependencies.kms.createCompactJwsFromEncodedPayload)
        || now < certificate.validFrom || now >= certificate.validUntil
        || !certificate.publicKey.equals(createPublicKey({ key, format: 'jwk' }))) {
        throw new WalletAuthorizationError('The issuer certificate does not match the current tenant wallet key or validity period.');
      }
    }
    return key.kid;
  }

  private async read(tenant: ProfessionalWalletTenant, reference: string) {
    const document = opaqueReference.test(reference)
      ? await this.dependencies.repository.get<ConfidentialStorageDoc>(tenant.tenantVaultId, reference, section())
      : undefined;
    if (!document || document.status !== 'active') throw new WalletAuthorizationError('Wallet authorization is unavailable.');
    const authorization = await this.dependencies.kms.unprotectConfidentialData<WalletAuthorization>(document, tenant.tenantVaultId);
    if (!authorization?.employeeId || !authorization.actorDid || !authorization.role || authorization.expiresAt <= this.now()
      || authorization.tenantDid !== tenant.tenantDid || authorization.configurationId !== tenant.configurationId
      || authorization.credentialIssuer !== tenant.issuerCertificate?.issuer
      || (authorization.credentialSigningAlgorithm ?? 'ES256') !== (tenant.credentialSigningAlgorithm ?? 'ES256')
      || authorization.vct !== tenant.vct || authorization.authorizationAudience !== tenant.authorizationAudience) {
      throw new WalletAuthorizationError('Wallet authorization is unavailable.');
    }
    return { authorization, sequence: document.sequence ?? 0 };
  }

  private async write(tenant: ProfessionalWalletTenant, reference: string, authorization: WalletAuthorization, sequence: number) {
    const document = await this.dependencies.kms.protectConfidentialData({
      id: reference, status: 'active', content: authorization, sequence,
    } as ConfidentialStorageDoc, tenant.tenantVaultId);
    if (document.content || !await this.dependencies.repository.put(tenant.tenantVaultId, [document], section())) {
      throw new Error('Wallet authorization could not be stored securely.');
    }
  }

  private async reserveOnce(tenant: ProfessionalWalletTenant, step: string, id: string, expiresAt: number) {
    const remaining = expiresAt - this.now();
    const replayKey = `wallet-issuance:${tenant.tenantVaultId}:${step}:${hash(id).digest('hex')}`;
    if (remaining <= 0 || !await this.dependencies.replay.reserveIfNotExists(replayKey, remaining)) {
      throw new WalletAuthorizationError('Wallet authorization is expired or was already used.');
    }
  }

  private now() {
    return this.dependencies.now?.() ?? Math.floor(Date.now() / 1000);
  }
}
