import canonicalize from 'canonicalize';
import { createHash, randomUUID } from 'node:crypto';
import { decodeJwt, type JSONWebKeySet } from 'jose';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import type { ITenantsManager } from './ITenantsManager';
import type { IReplayProtectionStore } from '../adapters/replay-protection-store';
import { verifyPinnedJwt, type IClearingHouseService } from '../services/ClearingHouseService';
import { getTenantVaultId } from '../utils/tenant';
import { professionalAssurance } from '../services/LedgerPresentationVerifier';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { parseDelegatedDeviceReadScope } from '../services/clinical-device-assignment-scope';

export type ClearingHouseRequesterTrust = Readonly<{ jwks: JSONWebKeySet; capabilities: readonly string[]; smartTokenAudience?: string }>;

type WorkforceVerificationInput = Readonly<{ tenantDid: string; tenantVaultId: string; audience: string;
  presentationAudience: string; actorDid: string; clientId: string; clientAssertion?: string; presentation: string }>;
export type TenantBackendRequest = Readonly<{ tenantId: string; jurisdiction: string; sector: string;
  requestUrl: string; assertion: string; body: Record<string, unknown> }>;

/** Backend-to-backend verification. Caller identity, request integrity and current state are independent gates. */
export class TenantPresentationVerificationManager {
  constructor(private readonly options: {
    tenants: ITenantsManager;
    verifier: IClearingHouseService;
    replay: IReplayProtectionStore;
    cryptography?: ICryptography;
    now?: () => number;
    resolveRequester: (recipient: string, requester: string) => ClearingHouseRequesterTrust | Promise<ClearingHouseRequesterTrust>;
    signResult: (vaultId: string, payload: Record<string, unknown>) => Promise<string>;
    verifyWorkforce?: (input: WorkforceVerificationInput) => Promise<Readonly<{ actorDid: string; clientId: string; role: string; expiresAt: number }>>;
  }) {}

  async authenticateBackendRequest(input: TenantBackendRequest) {
    const now = this.options.now?.() ?? Math.floor(Date.now() / 1000);
    const vaultId = getTenantVaultId(input.sector, input.tenantId);
    if (!await this.options.tenants.tenantExists(vaultId) || !await this.options.tenants.isTenantOperational(vaultId)) throw new Error('Verifier tenant is not active.');
    const jurisdiction = await this.options.tenants.getTenantJurisdiction(vaultId);
    if (jurisdiction?.toUpperCase() !== input.jurisdiction.toUpperCase()) throw new Error('Verifier jurisdiction does not match the verification route.');
    const recipient = (await this.options.tenants.getDidDocument(vaultId))?.id;
    if (!recipient) throw new Error('Verifier tenant identity is unavailable.');
    const requester = decodeJwt(input.assertion).iss;
    if (!requester || input.body.tenant_did !== requester) throw new Error('Requesting tenant identity mismatch.');
    const trust = await this.options.resolveRequester(recipient, requester);
    if (!trust.capabilities.includes('verifier')) throw new Error('Requester has no verifier capability.');
    const assertion = await verifyPinnedJwt(input.assertion, trust.jwks, requester, now, {
      audience: input.requestUrl, cryptography: this.options.cryptography,
    });
    if (assertion.sub !== requester || assertion.exp! - assertion.iat! > 120 || assertion.exp! <= assertion.iat!) throw new Error('Invalid backend request validity or subject.');
    const requestHash = createHash('sha256').update(canonicalize(input.body)!).digest('hex');
    if (assertion.request_hash !== requestHash) throw new Error('Backend request hash mismatch.');
    if (!await this.options.replay.reserveIfNotExists(`${vaultId}:presentation-verifier:${requester}:${assertion.jti}`, assertion.exp! - now)) throw new Error('Backend assertion replay detected.');
    const nonce = input.body.nonce;
    if (typeof nonce !== 'string' || !nonce || nonce.length > 256) throw new Error('Verification request requires a bounded nonce.');
    return { now, vaultId, recipient, requester, trust, nonce, requestHash };
  }

  async verify(input: TenantBackendRequest): Promise<string> {
    const { now, vaultId, recipient, requester, trust } = await this.authenticateBackendRequest(input);
    const body = input.body;
    if (typeof body.vp_token !== 'string' || !Array.isArray(body.acr_values) || !body.acr_values.length || !body.acr_values.every(value => typeof value === 'string')) throw new Error('Invalid presentation request.');
    for (const name of ['token_issuer', 'token_subject', 'token_scope', 'token_purpose', 'client_id']) if (body[name] !== undefined && typeof body[name] !== 'string') throw new Error('Invalid authorization context.');
    if (body.client_assertion !== undefined || body.workforce_recheck !== undefined) {
      return this.verifyWorkforce(body, trust, recipient, requester, vaultId, now);
    }
    if (body.consent_identifiers !== undefined && (!Array.isArray(body.consent_identifiers) || !body.consent_identifiers.every(value => typeof value === 'string'))) throw new Error('Invalid consent identifiers.');
    const { break_glass_incident_id: incidentId, emergency_consent_id: consentId, workforce_clinic: workforceClinic } = body;
    const emergency = incidentId !== undefined || consentId !== undefined;
    if (emergency && (typeof incidentId !== 'string' || !incidentId.trim() || typeof consentId !== 'string' || !consentId.trim())) {
      throw new Error('Emergency verification requires both incident and consent identifiers.');
    }
    if (workforceClinic !== undefined && (typeof workforceClinic !== 'string' || !workforceClinic.startsWith('did:web:')
      || (!emergency && (body.token_purpose !== HealthcareConsentPurposes.Treatment || !parseDelegatedDeviceReadScope(body.token_scope))))) {
      throw new Error('A remote workforce clinic requires emergency or patient device read verification.');
    }
    const result = await this.options.verifier.verifyVpToken({ tenantDid: recipient, tenantVaultId: vaultId, vpToken: body.vp_token,
      authenticatedClientId: body.client_id as string | undefined,
      acrValues: body.acr_values, presentationSubmission: body.presentation_submission,
      tokenIssuer: body.token_issuer as string | undefined, tokenSubject: body.token_subject as string | undefined,
      tokenScope: body.token_scope as string | undefined, tokenPurpose: body.token_purpose as string | undefined,
      consentIdentifiers: body.consent_identifiers as string[] | undefined,
      ...(typeof incidentId === 'string' && typeof consentId === 'string' && { emergencyGrant: { incidentId, consentId } }),
      ...(workforceClinic !== undefined && { workforceClinic }),
    });
    const vpHash = createHash('sha256').update(body.vp_token).digest('hex');
    if (result.ledgerVerified !== true || result.vpHash !== vpHash || !body.acr_values.includes(result.acr) || !result.amr?.length) throw new Error('Presentation has no positive current-state result.');
    return this.options.signResult(vaultId, { iss: recipient, aud: requester, iat: now, exp: now + 60, jti: randomUUID(),
      nonce: body.nonce, acr: result.acr, amr: result.amr, vp_hash: vpHash, ledger_verified: true, trust_checks: result.trustChecks,
      token_issuer: body.token_issuer, token_subject: body.token_subject, token_scope: body.token_scope, client_id: body.client_id,
      token_purpose: body.token_purpose, consent_identifiers: body.consent_identifiers,
      ...(emergency && { break_glass_incident_id: incidentId, emergency_consent_id: consentId }),
      ...(workforceClinic !== undefined && { workforce_clinic: workforceClinic }),
    });
  }

  /** The clinic verifies its workforce. The requester applies patient policy at its own index. */
  private async verifyWorkforce(body: Record<string, unknown>, trust: ClearingHouseRequesterTrust,
    recipient: string, requester: string, vaultId: string, now: number): Promise<string> {
    const { client_assertion: clientAssertion, client_id: clientId, token_subject: actorDid, vp_token: presentation } = body;
    const hasAssertion = typeof clientAssertion === 'string' && Boolean(clientAssertion.trim()) && clientAssertion.length <= 32_768;
    const recheck = body.workforce_recheck === true && clientAssertion === undefined;
    if (!this.options.verifyWorkforce || !trust.smartTokenAudience || body.token_issuer !== requester || requester === recipient
      || !(recheck || (hasAssertion && body.workforce_recheck === undefined))
      || typeof clientId !== 'string' || !clientId.trim() || typeof actorDid !== 'string' || !actorDid.startsWith('did:web:')
      || typeof presentation !== 'string' || !Array.isArray(body.acr_values) || body.acr_values.length !== 1 || body.acr_values[0] !== professionalAssurance
      || ['token_scope', 'token_purpose', 'consent_identifiers', 'break_glass_incident_id', 'emergency_consent_id', 'workforce_clinic'].some(name => Object.hasOwn(body, name))) {
      throw new Error('Invalid workforce verification request.');
    }
    const proof = await this.options.verifyWorkforce({ tenantDid: recipient, tenantVaultId: vaultId, audience: trust.smartTokenAudience,
      presentationAudience: requester, actorDid, clientId, clientAssertion: typeof clientAssertion === 'string' ? clientAssertion : undefined, presentation });
    if (proof.actorDid !== actorDid || proof.clientId !== clientId || !proof.role.trim()
      || !Number.isSafeInteger(proof.expiresAt) || proof.expiresAt <= (this.options.now?.() ?? Math.floor(Date.now() / 1000))) {
      throw new Error('Workforce verification has no current identity binding.');
    }
    return this.options.signResult(vaultId, { iss: recipient, aud: requester, iat: now, exp: Math.min(now + 60, proof.expiresAt), jti: randomUUID(),
      nonce: body.nonce, acr: professionalAssurance, ledger_verified: true,
      vp_hash: createHash('sha256').update(presentation).digest('hex'),
      ...(typeof clientAssertion === 'string' ? { client_assertion_hash: createHash('sha256').update(clientAssertion).digest('hex') }
        : { workforce_recheck: true }),
      token_issuer: requester, token_subject: proof.actorDid, client_id: proof.clientId, workforce_role: proof.role });
  }
}
