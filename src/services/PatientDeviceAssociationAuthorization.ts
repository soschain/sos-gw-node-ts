import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { professionalAssurance } from './LedgerPresentationVerifier';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';
import type { PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { individualMemberAssurance, registeredIndividualControllerMethods } from './registered-individual-member-authority';

type TenantRoute = Readonly<{ tenantId: string; sector: string; jurisdiction: string }>;
type AssociationOperation = 'list' | 'associate' | 'disassociate';
type Request = TenantRoute & Readonly<{ operation: AssociationOperation; subjectDid: string; bearer: string }>;
type ActorEvidence = TenantRoute & Readonly<{
  vaultId: string;
  actorDid: string;
  clientId: string;
  subjectDid: string;
  operation: AssociationOperation;
}>;
type ProfessionalEvidence = ActorEvidence & Readonly<{
  issuer: string;
  presentation: string;
  scope: string;
  purpose?: string;
  consentIdentifiers: readonly string[];
}>;
type Target = PatientDeviceAssociation['target'];
type Options = Readonly<{
  resolveTenant(route: TenantRoute): Promise<Readonly<{ vaultId: string; issuer: string }> | undefined>;
  verify(bearer: string, vaultId: string): Promise<Readonly<Record<string, unknown>>>;
  verifyController(evidence: ActorEvidence): Promise<Target | undefined>;
  verifyProfessional(evidence: ProfessionalEvidence): Promise<Target | undefined>;
}>;

const permissions = { list: 'r', associate: 'c', disassociate: 'u' } as const;
const deviceSection = normalizeCodeSystemAndValue(HealthcareCoreSections.MedicalDevices.attributeValue);

function exactDeviceScope(scope: unknown, subjectDid: string, operation: AssociationOperation): string | undefined {
  if (typeof scope !== 'string') return undefined;
  return scope.split(/\s+/u).find(token => {
    const [head, query, extra] = token.split('?');
    const permission = /^organization\/Composition\.([cruds]+)$/iu.exec(head)?.[1].toLowerCase();
    if (!query || extra !== undefined || !permission?.includes(permissions[operation])) return false;
    const filters = new URLSearchParams(query);
    const subjects = filters.getAll('subject');
    const sections = filters.getAll('section');
    const sectionCodes = sections[0]?.split(',').map(value => value.trim()) ?? [];
    return Array.from(filters.keys()).length === 2
      && subjects.length === 1 && subjects[0] === subjectDid
      && sections.length === 1 && sectionCodes.every(code => code && !code.includes('*'))
      && sectionCodes.some(code => normalizeCodeSystemAndValue(code) === deviceSection);
  });
}

/** Authenticated transport and current patient authority must agree before a device operation. */
export function createPatientDeviceAssociationAuthorization(options: Options) {
  return async ({ tenantId, sector, jurisdiction, bearer, subjectDid, operation }: Request) => {
    const route = { tenantId, sector, jurisdiction };
    const tenant = await options.resolveTenant(route);
    if (!tenant) return undefined;
    const claims = await options.verify(bearer, tenant.vaultId);
    const { iss, aud, sub: actorDid, client_id: clientId, acr, amr, consent_ids: consentIdentifiers } = claims;
    if (iss !== tenant.issuer || aud !== tenant.issuer || claims.emergency === true
      || claims.break_glass_incident_id !== undefined || typeof actorDid !== 'string' || !actorDid.startsWith('did:web:')
      || typeof clientId !== 'string' || !clientId.trim()) return undefined;
    const scope = exactDeviceScope(claims.scope, subjectDid, operation);
    if (!scope) return undefined;

    const evidence = { ...route, vaultId: tenant.vaultId, actorDid, clientId, subjectDid, operation };
    if (acr === individualMemberAssurance) {
      if (!Array.isArray(amr) || !registeredIndividualControllerMethods.every(method => amr.includes(method))) return undefined;
      const target = await options.verifyController(evidence);
      return target?.reference === subjectDid ? { ...evidence, issuer: tenant.issuer, target } : undefined;
    }
    const presentation = claims.vp_token;
    if (acr !== professionalAssurance || claims.ledger_verified !== true || typeof presentation !== 'string'
      || !presentation || !Array.isArray(consentIdentifiers) || !consentIdentifiers.length
      || !consentIdentifiers.every(id => typeof id === 'string' && id.trim())) return undefined;
    const purpose = typeof claims.purpose === 'string' ? claims.purpose : undefined;
    const target = await options.verifyProfessional({
      ...evidence, issuer: tenant.issuer, presentation, scope, purpose, consentIdentifiers,
    });
    return target?.reference === subjectDid ? { ...evidence, issuer: tenant.issuer, target } : undefined;
  };
}
