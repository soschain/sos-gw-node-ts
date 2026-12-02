import { createHash, createPublicKey, randomBytes, randomUUID } from 'node:crypto';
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
import type { LedgerPresentationVerifier } from '../services/LedgerPresentationVerifier';
import { getEnvSectionId } from '../utils/section-env';
import type { ProfessionalWalletIssuerCertificate } from '../utils/professional-wallet-certificate';

export type ProfessionalCredentialSigningAlgorithm = 'ES256' | 'ML-DSA-65';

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

const opaqueReference = /^[A-Za-z0-9_-]{43}$/u;
const section = () => getEnvSectionId('professional-wallet-authorizations');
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
  const key = input as Record<string, unknown> | null;
  if (!key || key.kty !== 'EC' || key.crv !== 'P-256' || Object.keys(key).length !== 4
    || typeof key.x !== 'string' || !opaqueReference.test(key.x)
    || typeof key.y !== 'string' || !opaqueReference.test(key.y)) {
    throw new TypeError('Wallet credential requires a public P-256 holder key.');
  }
  const jwk = { kty: 'EC', crv: 'P-256', x: key.x, y: key.y };
  createPublicKey({ key: jwk, format: 'jwk' });
  return jwk;
}

export class WalletAuthorizationError extends Error {}

export class ProfessionalWalletIssuanceManager {
  constructor(private readonly dependencies: {
    repository: Pick<IVaultRepository, 'get' | 'put' | 'delete'>;
    kms: Pick<IKmsService, 'protectConfidentialData' | 'unprotectConfidentialData' | 'getPublicVerificationKey'
      | 'createCompactJws' | 'createCompactJwsFromEncodedPayload'>;
    replay: IReplayProtectionStore;
    verify: LedgerPresentationVerifier['verifyProfessionalWalletEligibility'];
    reviewedIdentity?: EmployerIdentityWalletApproval;
    reviewedQualification?: EmployerQualificationWalletApproval;
    now?: () => number;
  }) {}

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
    const credential = certificate
      ? await this.dependencies.kms.createCompactJwsFromEncodedPayload!(
        Buffer.from(JSON.stringify(payload)).toString('base64url'), signingKeyId, tenant.tenantVaultId, 'vc_sign',
        { typ: 'dc+sd-jwt', x5c: certificate.x5c },
      )
      : await this.dependencies.kms.createCompactJws(payload, signingKeyId, tenant.tenantVaultId, 'vc_sign', { typ: 'dc+sd-jwt' });
    await this.assertCurrentEmployment(tenant, authorization);
    await this.currentReviewedApproval(tenant, authorization, holderKey);
    return { issuanceId, credential: `${credential}~${disclosures.join('~')}~` };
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

  private async getSigningKeyId(tenant: ProfessionalWalletTenant): Promise<string> {
    const algorithm = tenant.credentialSigningAlgorithm ?? 'ES256';
    // The default credential slot excludes communication keys even on a historical tenant.
    const key = await this.dependencies.kms.getPublicVerificationKey(
      tenant.tenantVaultId, algorithm === 'ES256' ? algorithm : undefined, 'vc_sign',
    );
    if (!key?.kid || !('alg' in key) || key.alg !== algorithm) throw new Error('Tenant wallet credential signing key is unavailable.');
    const certificate = tenant.issuerCertificate;
    if (certificate) {
      const now = this.now();
      if (algorithm !== 'ES256' || !this.dependencies.kms.createCompactJwsFromEncodedPayload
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
