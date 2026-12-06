import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { professionalAssurance } from './LedgerPresentationVerifier';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';
import { parseProfessionalDidIdentity } from '../utils/professional-did-identity';
import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { individualMemberAssurance, registeredIndividualControllerMethods } from './registered-individual-member-authority';
import { clinicalDeviceRoleAllowed, parseClinicalDeviceAssignmentScope, requestsClinicalDeviceAssignment } from './clinical-device-assignment-scope';

type TenantRoute = Readonly<{ tenantId: string; sector: string; jurisdiction: string }>;
type AssociationOperation = 'list' | 'associate' | 'disassociate';
type Action = Readonly<{ operation: AssociationOperation }>
  | Readonly<{ operation: 'read-observations' | 'withdraw-observations'; deviceReference: string }>;
type Request = TenantRoute & Readonly<{ subjectDid: string; bearer: string }> & Action;
type ActorEvidence = TenantRoute & Readonly<{
  vaultId: string;
  actorDid: string;
  clientId: string;
  subjectDid: string;
  operation: Action['operation'];
}>;
type ProfessionalEvidence = ActorEvidence & Readonly<{
  issuer: string;
  presentation: string;
  scope: string;
  purpose?: string;
  consentIdentifiers: readonly string[];
}>;
type Target = PatientDeviceAssociation['target'];
type Presenter = ActorEvidence & Readonly<{
  issuer: string; target: Target; professionalOrganizationDid?: string | null; organizationEquipmentOnly?: true;
}>;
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

function exactObservationScope(scope: unknown, subjectDid: string, deviceReference: string, action: 'r' | 'u'): string | undefined {
  if (typeof scope !== 'string' || !isPatientDeviceReference(deviceReference)) return undefined;
  const root = exactDeviceScope(scope, subjectDid, 'list');
  if (!root) return undefined;
  const device = `Device/${deviceReference.slice('urn:uuid:'.length)}`;
  const observation = scope.split(/\s+/u).find(token => {
    const [head, query, extra] = token.split('?');
    const permission = /^organization\/Observation\.([rus]+)$/u.exec(head)?.[1];
    if (!query || extra !== undefined || !permission?.includes(action)) return false;
    const filters = new URLSearchParams(query);
    return Array.from(filters.keys()).length === 2 && filters.get('subject') === subjectDid && filters.get('device') === device;
  });
  return observation ? `${root} ${observation}` : undefined;
}

/** Authenticated transport and current patient authority must agree before a device operation. */
export function createPatientDeviceAssociationAuthorization(options: Options) {
  return async (request: Request): Promise<Presenter | undefined> => {
    const { tenantId, sector, jurisdiction, bearer, subjectDid, operation } = request;
    const route = { tenantId, sector, jurisdiction };
    const tenant = await options.resolveTenant(route);
    if (!tenant) return undefined;
    const claims = await options.verify(bearer, tenant.vaultId);
    const { iss, aud, sub: actorDid, client_id: clientId, acr, amr, consent_ids: consentIdentifiers } = claims;
    if (iss !== tenant.issuer || aud !== tenant.issuer || claims.emergency === true
      || claims.break_glass_incident_id !== undefined || typeof actorDid !== 'string' || !actorDid.startsWith('did:web:')
      || typeof clientId !== 'string' || !clientId.trim()) return undefined;
    const clinical = parseClinicalDeviceAssignmentScope(claims.scope);
    const evidence = { ...route, vaultId: tenant.vaultId, actorDid, clientId, subjectDid, operation };
    const presentation = claims.vp_token;
    const purpose = typeof claims.purpose === 'string' ? claims.purpose : undefined;
    if (clinical) {
      const professional = parseProfessionalDidIdentity(actorDid);
      if ('deviceReference' in request || permissions[request.operation] !== clinical.permission || subjectDid !== clinical.subject
        || !professional || acr !== professionalAssurance || claims.ledger_verified !== true
        || typeof presentation !== 'string' || !presentation || consentIdentifiers !== undefined) return undefined;
      const target = await options.verifyProfessional({ ...evidence, issuer: tenant.issuer, presentation,
        scope: claims.scope as string, purpose, consentIdentifiers: [] });
      return target?.reference === subjectDid && clinicalDeviceRoleAllowed(professional.role, target.kind) ? { ...evidence, issuer: tenant.issuer, target,
        professionalOrganizationDid: professional.organizationDid, organizationEquipmentOnly: true } : undefined;
    }
    if (typeof claims.scope === 'string' && requestsClinicalDeviceAssignment(claims.scope)) return undefined;
    const scope = 'deviceReference' in request
      ? exactObservationScope(claims.scope, subjectDid, request.deviceReference, request.operation === 'read-observations' ? 'r' : 'u')
      : exactDeviceScope(claims.scope, subjectDid, request.operation);
    if (!scope) return undefined;

    if (acr === individualMemberAssurance) {
      if (!Array.isArray(amr) || !registeredIndividualControllerMethods.every(method => amr.includes(method))) return undefined;
      const target = await options.verifyController(evidence);
      return target?.reference === subjectDid ? { ...evidence, issuer: tenant.issuer, target } : undefined;
    }
    if (acr !== professionalAssurance || claims.ledger_verified !== true || typeof presentation !== 'string'
      || !presentation || !Array.isArray(consentIdentifiers) || !consentIdentifiers.length
      || !consentIdentifiers.every(id => typeof id === 'string' && id.trim())) return undefined;
    const target = await options.verifyProfessional({
      ...evidence, issuer: tenant.issuer, presentation, scope, purpose, consentIdentifiers,
    });
    if (target?.reference !== subjectDid) return undefined;
    const organization = parseProfessionalDidIdentity(actorDid)?.organizationDid;
    return { ...evidence, issuer: tenant.issuer, target, professionalOrganizationDid: organization ?? null };
  };
}
