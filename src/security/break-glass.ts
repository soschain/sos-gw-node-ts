import { parseAnimalCardDidWeb } from 'sos-data-utils-ts/animal-card-interoperability';
import {
  createBreakGlassAuthorizer, emergencyConsentStorageId, isCurrentBreakGlassConsent,
  type BreakGlassAuthorizationInput, type BreakGlassAuthorizer, type BreakGlassConsentQuery,
  type BreakGlassControllerNotifier, type EmergencyConsentRecord,
} from 'sos-sdk-node-ts/emergency-access';
import type { BreakGlassSubjectKind } from 'sos-data-utils-ts/emergency-clinical-access';
import type { IBlockchainAdapter } from '../adapters/IBlockchainAdapter';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { getIndividualSectionId } from '../utils/individual-sections';
import { getTenantVaultId } from '../utils/tenant';
import { canonicalize } from '../utils/json-canon';
import { resolveDataChannel } from '../utils/ledger';

export type { BreakGlassAuthorization, BreakGlassAuthorizationInput, BreakGlassAuthorizer,
  BreakGlassControllerNotifier } from 'sos-sdk-node-ts/emergency-access';
export { evaluateBreakGlassPolicy } from 'sos-data-utils-ts/emergency-clinical-access';
export type { BreakGlassPolicyDecision, BreakGlassPolicyInput, BreakGlassReasonCode, BreakGlassRequest,
  BreakGlassSubjectKind } from 'sos-data-utils-ts/emergency-clinical-access';

function subjectDidMatchesKind(subjectDid: string, subjectKind: BreakGlassSubjectKind): boolean {
  const normalized = String(subjectDid || '').trim().toLowerCase();
  return subjectKind === 'human'
    ? normalized.includes(':individual:')
    : Boolean(parseAnimalCardDidWeb(subjectDid));
}

type BreakGlassServiceOptions = Readonly<{
  consentLifetimeSeconds?: number;
  resolveHostedPatient?(input: Readonly<{ vaultId: string; subjectDid: string }>): Promise<BreakGlassSubjectKind | undefined>;
}>;

export async function hasCurrentBreakGlassConsent(
  repository: Pick<IVaultRepository, 'get'>,
  input: BreakGlassConsentQuery & Readonly<{ vaultId: string; tenantId: string; sector: string }>,
  now = Date.now(),
): Promise<boolean> {
  const { vaultId, tenantId, sector, actorDid, subjectDid, incidentId } = input;
  const consent = await repository.get<EmergencyConsentRecord>(vaultId,
    emergencyConsentStorageId(tenantId, sector, actorDid, subjectDid, incidentId), getIndividualSectionId(subjectDid, 'emergency_consents'));
  return isCurrentBreakGlassConsent(consent, input, now);
}

export class BreakGlassService implements BreakGlassAuthorizer {
  private readonly authorizer: BreakGlassAuthorizer;

  constructor(
    blockchainAdapter: IBlockchainAdapter,
    vaultRepository: IVaultRepository,
    notifier: BreakGlassControllerNotifier,
    clock: () => Date = () => new Date(),
    options: BreakGlassServiceOptions = {},
  ) {
    this.authorizer = createBreakGlassAuthorizer({
      notifier,
      clock,
      canonicalize,
      consentLifetimeSeconds: options.consentLifetimeSeconds ?? process.env.BREAK_GLASS_CONSENT_TTL_SECONDS,
      async matchesPatientKind(input) {
        if (!input.subjectDid.includes(':individual:multibase:')) return subjectDidMatchesKind(input.subjectDid, input.request.subjectKind);
        return input.subjectDid.startsWith(`${input.tokenAudience}:individual:multibase:`)
          && await options.resolveHostedPatient?.({
            vaultId: getTenantVaultId(input.routeSector, input.tenantId), subjectDid: input.subjectDid,
          }) === input.request.subjectKind;
      },
      async open(input) {
        const registerArtifactBundle = blockchainAdapter.registerArtifactBundle?.bind(blockchainAdapter);
        if (!registerArtifactBundle) throw new Error('break_glass_ledger_not_configured');
        const channel = resolveDataChannel();
        const vaultId = getTenantVaultId(input.routeSector, input.tenantId);
        const section = getIndividualSectionId(input.subjectDid, 'emergency_consents');
        return {
          readConsent: id => vaultRepository.get<EmergencyConsentRecord>(vaultId, id, section),
          async writeConsent(consent) {
            if (!await vaultRepository.put(vaultId, [consent], section)) throw new Error('emergency_consent_write_failed');
          },
          async recordArtifact(assetId, payload) {
            const { artifactId, hash, hashAlg, type, ...attributes } = payload;
            if (artifactId !== assetId || typeof type !== 'string') throw new Error('emergency_audit_artifact_invalid');
            const { accepted } = await registerArtifactBundle({ assetId, channel, payload: {
              artifactId, hash, hashAlg, artifactType: type, meta: { attributes },
            } });
            if (accepted !== 1) throw new Error('emergency_audit_write_failed');
          },
        };
      },
    });
  }

  authorize(input: BreakGlassAuthorizationInput) {
    return this.authorizer.authorize(input);
  }
}

class BreakGlassControllerNotifierHttp implements BreakGlassControllerNotifier {
  constructor(private readonly endpoint: string, private readonly bearerToken: string) {}

  async notify(input: Parameters<BreakGlassControllerNotifier['notify']>[0]): Promise<{ notificationId: string }> {
    const response = await fetch(this.endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${this.bearerToken}` },
      body: JSON.stringify(input),
    });
    if (!response.ok) throw new Error(`break_glass_notification_http_${response.status}`);
    const value = await response.json() as Record<string, unknown>;
    const notificationId = String(value.notificationId || '').trim();
    if (!notificationId) throw new Error('break_glass_notification_invalid');
    return { notificationId };
  }
}

export function buildBreakGlassAuthorizer(blockchainAdapter: IBlockchainAdapter, vaultRepository: IVaultRepository,
  resolveHostedPatient: BreakGlassServiceOptions['resolveHostedPatient'],
): BreakGlassAuthorizer | undefined {
  if (String(process.env.BREAK_GLASS_ENABLED || '').trim().toLowerCase() !== 'true') return undefined;
  const endpoint = String(process.env.BREAK_GLASS_NOTIFICATION_URL || '').trim();
  const bearerToken = String(process.env.BREAK_GLASS_NOTIFICATION_TOKEN || '').trim();
  if (!endpoint || !bearerToken) throw new Error('break_glass_notification_not_configured');
  return new BreakGlassService(blockchainAdapter, vaultRepository, new BreakGlassControllerNotifierHttp(endpoint, bearerToken),
    undefined, { resolveHostedPatient });
}
