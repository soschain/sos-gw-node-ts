import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import type { IncidentDeviceHttpRuntime } from '../routes/incident-device';
import { individualMemberAssurance, registeredIndividualControllerMethods } from './registered-individual-member-authority';
import type { ClearingHouseVerificationRequest } from './ClearingHouseService';

type Authenticate = IncidentDeviceHttpRuntime['authenticate'];
type AuthenticationRequest = Parameters<Authenticate>[0];
type TenantRoute = Pick<AuthenticationRequest, 'tenantId' | 'jurisdiction' | 'sector'>;

type Options = Readonly<{
  resolveTenant(scope: TenantRoute): Promise<Readonly<{ vaultId: string; issuer: string }> | undefined>;
  /** Verifies the signed token with the exact tenant's current signing key and time bounds. */
  verify(bearer: string, vaultId: string): Promise<Readonly<Record<string, unknown>>>;
  requireLedgerVerification: boolean;
  verifyCurrentReadConsent?(request: ClearingHouseVerificationRequest): Promise<boolean>;
}>;

const vitalsSection = HealthcareCoreSections.VitalSigns;
const vitalsSectionTokens = new Set([
  vitalsSection.attributeValue.toLowerCase(),
  `loinc|${vitalsSection.code.toLowerCase()}`,
  `loinc:${vitalsSection.code.toLowerCase()}`,
]);

function hasIncidentScope(scope: unknown, subjectDid: string, operation: AuthenticationRequest['operation']): boolean {
  if (typeof scope !== 'string') return false;
  return scope.split(/\s+/u).some(token => {
    const [head, query] = token.split('?', 2);
    const permissions = /^organization\/Composition\.([cruds]+)$/iu.exec(head)?.[1].toLowerCase();
    if (!permissions || !query
      || (operation === 'latest' ? !permissions.includes('r') : !/[cu]/u.test(permissions))) return false;
    const filters = new URLSearchParams(query);
    const subjects = filters.getAll('subject');
    const sections = filters.getAll('section').flatMap(value => value.split(',')).map(value => value.trim().toLowerCase());
    return subjects.length === 1 && subjects[0] === subjectDid
      && !sections.includes('*') && sections.some(section => vitalsSectionTokens.has(section));
  });
}

/** A verified SMART token establishes the actor and permitted operation. The incident grant is checked separately. */
export function createIncidentDeviceSmartAuthentication(options: Options): Authenticate {
  return async input => {
    const { tenantId, jurisdiction, sector, bearer, operation, subjectDid, incidentId } = input;
    const tenant = await options.resolveTenant({ tenantId, jurisdiction, sector });
    if (!tenant) return undefined;
    const payload = await options.verify(bearer, tenant.vaultId);
    const { iss, aud, sub, client_id: clientId, emergency, break_glass_incident_id: emergencyIncident, acr, amr } = payload;
    const registeredController = acr === individualMemberAssurance
      && Array.isArray(amr) && registeredIndividualControllerMethods.every(method => amr.includes(method));
    const registeredControllerWrite = operation !== 'latest' && registeredController;
    if (iss !== tenant.issuer || aud !== tenant.issuer
      || ((operation === 'link' || operation === 'share') && !registeredController)
      || (options.requireLedgerVerification && payload.ledger_verified !== true && !registeredControllerWrite)
      || typeof sub !== 'string' || !sub.startsWith('did:web:')
      || typeof clientId !== 'string' || !clientId.trim()
      || !hasIncidentScope(payload.scope, subjectDid, operation)) return undefined;
    if ((emergency === true || emergencyIncident !== undefined)
      && (operation !== 'latest' || !incidentId || incidentId !== emergencyIncident)) return undefined;
    if (operation === 'latest' && emergency !== true && options.verifyCurrentReadConsent) {
      const { consent_ids: consentIdentifiers, scope, purpose } = payload;
      if (typeof scope !== 'string' || !Array.isArray(consentIdentifiers) || !consentIdentifiers.length
        || !consentIdentifiers.every(id => typeof id === 'string' && id.trim())) return undefined;
      if (!await options.verifyCurrentReadConsent({
        vpToken: '', acrValues: typeof acr === 'string' ? [acr] : [], tokenIssuer: tenant.issuer,
        tokenSubject: sub, tokenScope: scope, tokenPurpose: typeof purpose === 'string' ? purpose : undefined,
        consentIdentifiers,
      })) return undefined;
    }
    return { actorDid: sub, clientId };
  };
}
