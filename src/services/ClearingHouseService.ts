import { HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import { verifyPinnedJwt, canonicalRequestDigest, assertSignedReceiptBinding } from 'antifraud-data-utils-ts/clearing-house';
export { verifyPinnedJwt, verifyPinnedDetachedJws } from 'antifraud-data-utils-ts/clearing-house';
import type { ITenantsManager } from '../managers/ITenantsManager';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { createHash, randomUUID } from 'node:crypto';
import { isLocalDemoSecurityMode } from '../security/runtime-security-policy';
import type { TrustRegistryVerificationResult } from '../adapters/trust-registry.adapter';
import { assertTenantClearingHouseTrust, resolveConfiguredClearingHouseTrust, resolveConfiguredWorkforceTrust,
  configuredEquipmentTrust, type TenantClearingHouseTrust } from './tenant-clearing-house-trust';
import { professionalAssurance } from './LedgerPresentationVerifier';
import type { EquipmentAssignmentDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';

export type ClearingHouseVerificationRequest = {
  tenantDid?: string;
  /** Trusted in-process routing context; never serialized into backend requests. */
  tenantVaultId?: string;
  /** Supplied only after registered client authentication or verified index-token validation. */
  authenticatedClientId?: string;
  /** Internal owner of the existing DCR; never accepted from backend request bodies. */
  holderVaultId?: string;
  vpToken: string;
  presentationSubmission?: unknown;
  acrValues: string[];
  tokenIssuer?: string;
  tokenSubject?: string;
  tokenScope?: string;
  tokenPurpose?: string;
  consentIdentifiers?: string[];
  emergencyGrant?: Readonly<{ incidentId: string; consentId: string }>;
  workforceClinic?: string;
};
export type ClearingHouseVerificationResult = {
  /** Native, in-process activation authority. Remote receipts never populate this field. */
  activationEvidenceSource?: 'ica';
  acr: string; amr?: string[]; vpHash?: string; ledgerVerified: boolean; trustChecks?: TrustRegistryVerificationResult };
export interface IClearingHouseService {
  verifyVpToken(request: ClearingHouseVerificationRequest): Promise<ClearingHouseVerificationResult>;
}

export type RegisteredWorkforceVerification = Readonly<{ tenantDid: string; tenantVaultId?: string; clinicDid: string;
  actorDid: string; clientId: string; clientAssertion: string; presentation: string }>;

/** Signs internal HTTP assertions with the currently registered tenant communication key. */
export async function signTenantBackendAssertion(
  tenants: Pick<ITenantsManager, 'getDidDocument' | 'isTenantOperational'>,
  kms: Pick<IKmsService, 'getPublicVerificationKey' | 'createCompactJws'>,
  vaultId: string,
  tenantDid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  if ((await tenants.getDidDocument(vaultId))?.id !== tenantDid || !await tenants.isTenantOperational(vaultId)) {
    throw new Error('Backend requester does not match an active registered tenant.');
  }
  const key = await kms.getPublicVerificationKey(vaultId, undefined, 'comm_sig');
  if (!key?.kid) throw new Error('Backend requester signing key is unavailable.');
  return kms.createCompactJws(payload, key.kid, vaultId, 'comm_sig', { typ: 'JWT' });
}

export class ClearingHouseService implements IClearingHouseService {
  constructor(private readonly options: {
    resolveTrust?: (tenantDid: string, tokenIssuer?: string) => TenantClearingHouseTrust | Promise<TenantClearingHouseTrust>;
    resolveWorkforceTrust?: (tenantDid: string, clinicDid: string) => TenantClearingHouseTrust | Promise<TenantClearingHouseTrust>;
    resolveEquipmentTrust?: (tenantDid: string, ownerDid: string) => TenantClearingHouseTrust | undefined | Promise<TenantClearingHouseTrust | undefined>;
    now?: () => number;
    cryptography?: ICryptography;
    allowLocalTestEndpoint?: boolean;
    localVerifier?: IClearingHouseService;
    signClientAssertion?: (input: { tenantDid: string; tenantVaultId?: string; audience: string; requestHash: string }) => Promise<string>;
  } = {}) {}

  async verifyVpToken(request: ClearingHouseVerificationRequest): Promise<ClearingHouseVerificationResult> {
    const mode = (process.env.CLEARING_HOUSE_MODE || (isLocalDemoSecurityMode() ? 'stub' : this.options.localVerifier ? 'local' : 'remote')).toLowerCase();
    if (mode === 'local') {
      if (!this.options.localVerifier) throw new Error('Local Clearing House verifier is not configured.');
      return this.options.localVerifier.verifyVpToken(request);
    }
    const hash = createHash('sha256').update(request.vpToken).digest('hex');
    if (mode === 'stub' && isLocalDemoSecurityMode()) {
      if (request.emergencyGrant || request.workforceClinic !== undefined) throw new Error('Emergency verification requires a current consent check.');
      return { acr: request.acrValues[0], amr: ['openid4vp', 'vc'], vpHash: hash, ledgerVerified: true };
    }
    if (mode !== 'remote') throw new Error('Unsupported Clearing House mode: simulation is restricted to explicit local demo.');
    const tenantDid = String(request.tenantDid || '').trim();
    const trust = await (this.options.resolveTrust || resolveConfiguredClearingHouseTrust)(tenantDid, request.tokenIssuer);
    const nonce = randomUUID();
    const emergency = request.emergencyGrant ? { break_glass_incident_id: request.emergencyGrant.incidentId,
      emergency_consent_id: request.emergencyGrant.consentId } : {};
    const workforce = request.workforceClinic === undefined ? {} : { workforce_clinic: request.workforceClinic };
    const body = JSON.stringify({ nonce, tenant_did: tenantDid, vp_token: request.vpToken, presentation_submission: request.presentationSubmission,
      acr_values: request.acrValues, token_issuer: request.tokenIssuer, token_subject: request.tokenSubject,
      token_scope: request.tokenScope, client_id: request.authenticatedClientId, token_purpose: request.tokenPurpose,
      consent_identifiers: request.consentIdentifiers, ...emergency, ...workforce });
    const payload = await this.postSignedVerification(body, trust, tenantDid, request.tenantVaultId);
    const requiredClaims: Record<string, unknown> = { ledger_verified: true, vp_hash: hash, ...emergency, ...workforce };
    for (const [name, value] of Object.entries({ token_issuer: request.tokenIssuer, token_subject: request.tokenSubject,
      token_scope: request.tokenScope, client_id: request.authenticatedClientId, token_purpose: request.tokenPurpose,
      consent_identifiers: request.consentIdentifiers })) {
      if (value !== undefined) requiredClaims[name] = value;
    }
    assertSignedReceiptBinding(payload, { nonce, acceptedAssurance: request.acrValues, requiredClaims });
    return { acr: payload.acr as string, amr: payload.amr as string[], vpHash: hash, ledgerVerified: true, trustChecks: payload.trust_checks as TrustRegistryVerificationResult | undefined };
  }

  /** Read current workforce evidence from the configured clinic without sending a patient scope. */
  verifyRegisteredWorkforce(request: RegisteredWorkforceVerification) {
    return this.readWorkforceReceipt(request, request.clientAssertion);
  }

  recheckRegisteredWorkforce(request: Omit<RegisteredWorkforceVerification, 'clientAssertion'>) {
    return this.readWorkforceReceipt(request);
  }

  private async readWorkforceReceipt(request: Omit<RegisteredWorkforceVerification, 'clientAssertion'>, clientAssertion?: string) {
    const { tenantDid, tenantVaultId, clinicDid, actorDid, clientId, presentation } = request;
    const trust = await (this.options.resolveWorkforceTrust || resolveConfiguredWorkforceTrust)(tenantDid, clinicDid);
    if (clinicDid === tenantDid || trust.issuer !== clinicDid) throw new Error('Workforce receipt issuer must be the configured clinic.');
    const nonce = randomUUID();
    const proof = clientAssertion === undefined ? { workforce_recheck: true } : { client_assertion: clientAssertion };
    const body = JSON.stringify({ nonce, tenant_did: tenantDid, vp_token: presentation, acr_values: [professionalAssurance],
      token_issuer: tenantDid, token_subject: actorDid, client_id: clientId, ...proof });
    const receipt = await this.postSignedVerification(body, trust, tenantDid, tenantVaultId);
    assertSignedReceiptBinding(receipt, { nonce, requiredClaims: { ledger_verified: true, acr: professionalAssurance,
      vp_hash: createHash('sha256').update(presentation).digest('hex'),
      ...(clientAssertion === undefined ? { workforce_recheck: true }
        : { client_assertion_hash: createHash('sha256').update(clientAssertion).digest('hex') }),
      token_issuer: tenantDid, token_subject: actorDid, client_id: clientId } });
    const { workforce_role: role, iat, exp } = receipt;
    if (typeof role !== 'string' || !role.trim() || typeof iat !== 'number' || typeof exp !== 'number' || exp <= iat || exp - iat > 60) {
      throw new Error('Workforce receipt requires a current role and a bounded validity period.');
    }
    return { role, expiresAt: exp };
  }

  equipmentReservations(
    { tenantDid, tenantVaultId, ownerDid }: Readonly<{ tenantDid: string; tenantVaultId: string; ownerDid: string }>,
  ): Pick<EquipmentAssignmentDirectory, 'isReserved' | 'reserve' | 'release'> {
    const send = async (operation: 'status' | 'reserve' | 'release', deviceReference: string, associationId?: string) => {
      const trust = await (this.options.resolveEquipmentTrust || configuredEquipmentTrust)(tenantDid, ownerDid);
      if (!trust || trust.issuer !== ownerDid || ownerDid === tenantDid) {
        throw new ManagerError('The equipment reservation authority is unavailable.', IssueType.NoStore);
      }
      const nonce = randomUUID();
      const request = { nonce, tenant_did: tenantDid, operation, deviceReference, ...(associationId !== undefined && { associationId }) };
      try {
        const receipt = await this.postSignedVerification(JSON.stringify(request), trust, tenantDid, tenantVaultId, status => {
          if (status === 409) throw new ManagerError('The equipment is already reserved or the assignment was closed.', IssueType.Conflict);
          if (status === 403) throw new ManagerError('The patient index is not authorized for this equipment.', IssueType.Forbidden);
          if (status === 404) throw new ManagerError('The equipment reservation does not exist.', IssueType.NotFound);
          throw new ManagerError('The equipment reservation authority is unavailable.', IssueType.NoStore);
        });
        assertSignedReceiptBinding(receipt, { nonce, requestDigest: canonicalRequestDigest(request), requiredClaims: {
          operation, deviceReference, ...(associationId !== undefined && { associationId }),
        } });
        return receipt;
      } catch (error) {
        if (error instanceof ManagerError) throw error;
        throw new ManagerError('The equipment reservation authority did not return a valid receipt.', IssueType.NoStore);
      }
    };
    const mutate = async (operation: 'reserve' | 'release', reference: string, assignment: Parameters<EquipmentAssignmentDirectory['reserve']>[1]) => {
      if (assignment.indexDid !== tenantDid) throw new ManagerError('The reservation does not belong to this patient index.', IssueType.Forbidden);
      await send(operation, reference, assignment.associationId);
    };
    return {
      async isReserved(reference) {
        const { reserved } = await send('status', reference);
        if (typeof reserved !== 'boolean') throw new ManagerError('The equipment reservation receipt has no status.', IssueType.NoStore);
        return reserved;
      },
      reserve: (reference, assignment) => mutate('reserve', reference, assignment),
      release: (reference, assignment) => mutate('release', reference, assignment),
    };
  }

  private async postSignedVerification(body: string, trust: TenantClearingHouseTrust, tenantDid: string, tenantVaultId?: string,
    rejectStatus?: (status: number) => never) {
    const endpoint = assertTenantClearingHouseTrust(trust, tenantDid, this.options.allowLocalTestEndpoint);
    if (!this.options.signClientAssertion) throw new Error('Signed Clearing House request authentication is not configured.');
    const assertion = await this.options.signClientAssertion({ tenantDid, tenantVaultId, audience: endpoint.href,
      requestHash: canonicalRequestDigest(JSON.parse(body)) });
    const response = await fetch(endpoint, {
      method: HttpRequestMethods.Post, redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: { 'content-type': 'application/json', accept: 'application/jwt', authorization: `Bearer ${assertion}` }, body,
    });
    if (!response.ok) {
      if (rejectStatus) rejectStatus(response.status);
      throw new Error(`Clearing House verification failed (${response.status}).`);
    }
    const compact = (await response.text()).trim();
    if (compact.length > 1_048_576 || compact.split('.').length !== 3) throw new Error('Clearing House requires a signed JWT response.');
    return verifyPinnedJwt(compact, trust.jwks, trust.issuer, this.options.now?.() ?? Math.floor(Date.now() / 1000), {
      audience: trust.audience, cryptography: this.options.cryptography,
    });
  }
}
