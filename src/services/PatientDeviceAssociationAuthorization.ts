import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { professionalAssurance } from './LedgerPresentationVerifier';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';
import { parseProfessionalDidIdentity } from '../utils/professional-did-identity';
import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { individualMemberAssurance, registeredIndividualControllerMethods } from './registered-individual-member-authority';
import { clinicalDeviceRoleAllowed, parseClinicalDeviceAssignmentScope, parseDelegatedDeviceReadScope, requestsClinicalDeviceAssignment } from './clinical-device-assignment-scope';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { normalizeConsentActorRole } from '../utils/consent';

type TenantRoute = Readonly<{ tenantId: string; sector: string; jurisdiction: string }>;
type AssociationOperation = 'list' | 'associate' | 'disassociate';
type Action = Readonly<{ operation: AssociationOperation }>
  | Readonly<{ operation: 'list-observation-sources' }>
  | Readonly<{ operation: 'list-monitoring-notices' }>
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
  workforceClinic?: string;
}>;
export type DeviceEmergencyEvidence = ActorEvidence & Readonly<{ incidentId: string; consentId: string; scope: string }>;
type Target = PatientDeviceAssociation['target'];
type Presenter = ActorEvidence & Readonly<{
  issuer: string; target: Target; professionalOrganizationDid?: string | null; organizationEquipmentOnly?: true;
  remoteWorkforce?: true;
  emergencyRead?: true;
}>;
type Options = Readonly<{
  resolveTenant(route: TenantRoute): Promise<Readonly<{ vaultId: string; issuer: string }> | undefined>;
  verify(bearer: string, vaultId: string): Promise<Readonly<Record<string, unknown>>>;
  verifyController(evidence: ActorEvidence): Promise<Target | undefined>;
  verifyProfessional(evidence: ProfessionalEvidence): Promise<Target | undefined>;
  verifyRemoteProfessional?(evidence: ProfessionalEvidence & { clinicDid: string }): Promise<Readonly<{ target: Target; role: string }> | undefined>;
  verifyEmergency?(evidence: DeviceEmergencyEvidence): Promise<Target | undefined>;
}>;

const permissions = { list: 'r', associate: 'c', disassociate: 'u' } as const;
const deviceSection = normalizeCodeSystemAndValue(HealthcareCoreSections.MedicalDevices.attributeValue);
const vitalSignsSection = normalizeCodeSystemAndValue(HealthcareCoreSections.VitalSigns.attributeValue);

function exactDeviceScope(scope: unknown, subjectDid: string, operation: AssociationOperation, emergency = false): string | undefined {
  if (typeof scope !== 'string') return undefined;
  return scope.split(/\s+/u).find(token => {
    const [head, query, extra] = token.split('?');
    const permission = /^organization\/Composition\.([cruds]+)$/iu.exec(head)?.[1].toLowerCase();
    if (!query || extra !== undefined || !permission?.includes(permissions[operation])) return false;
    const filters = new URLSearchParams(query);
    const subjects = filters.getAll('subject');
    const sections = filters.getAll('section');
    const sectionCodes = sections[0]?.split(',').map(value => value.trim()) ?? [];
    if (emergency && sectionCodes.length === 1 && sectionCodes[0] === '*'
      && Array.from(filters.keys()).length === 2 && subjects.length === 1 && subjects[0] === subjectDid
      && sections.length === 1) return true;
    return Array.from(filters.keys()).length === 2
      && subjects.length === 1 && subjects[0] === subjectDid
      && sections.length === 1 && sectionCodes.every(code => code && !code.includes('*'))
      && sectionCodes.some(code => {
        const section = normalizeCodeSystemAndValue(code);
        return section === deviceSection || (emergency && section === vitalSignsSection);
      });
  });
}

function exactObservationScope(scope: unknown, subjectDid: string, deviceReference: string, action: 'r' | 'u', emergency = false): string | undefined {
  if (typeof scope !== 'string' || !isPatientDeviceReference(deviceReference)) return undefined;
  const root = exactDeviceScope(scope, subjectDid, 'list', emergency);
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

function emergencyDeviceScope(scope: unknown, request: Request): scope is string {
  if (typeof scope !== 'string' || !exactDeviceScope(scope, request.subjectDid, 'list', true)) return false;
  if (request.operation === 'list') return true;
  const limitsObservationDevices = scope.split(/\s+/u).some(token => /^organization\/Observation\./iu.test(token));
  if (request.operation === 'list-observation-sources') return !limitsObservationDevices;
  if (request.operation !== 'read-observations' || !isPatientDeviceReference(request.deviceReference)) return false;
  return !limitsObservationDevices || Boolean(exactObservationScope(scope, request.subjectDid, request.deviceReference, 'r', true));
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
    if (iss !== tenant.issuer || aud !== tenant.issuer || typeof actorDid !== 'string' || !actorDid.startsWith('did:web:')
      || typeof clientId !== 'string' || !clientId.trim()) return undefined;
    const evidence = { ...route, vaultId: tenant.vaultId, actorDid, clientId, subjectDid, operation };
    const { emergency, scope: tokenScope, break_glass_incident_id: incidentId,
      emergency_consent_id: consentId, break_glass_authorization_id: authorizationId, workforce_clinic: clinicDid } = claims;
    const presentation = claims.vp_token;
    const purpose = typeof claims.purpose === 'string' ? claims.purpose : undefined;
    const clinical = parseClinicalDeviceAssignmentScope(tokenScope);
    const monitoringNotices = operation === 'list-monitoring-notices';
    if (monitoringNotices && (acr !== individualMemberAssurance || clinical || clinicDid !== undefined)) return undefined;
    if (emergency === true || incidentId !== undefined || consentId !== undefined || authorizationId !== undefined) {
      if (emergency !== true || acr !== professionalAssurance || claims.ledger_verified !== true
        || typeof incidentId !== 'string' || !incidentId.trim() || typeof consentId !== 'string' || !consentId.trim()
        || typeof authorizationId !== 'string' || !authorizationId.trim()
        || !emergencyDeviceScope(tokenScope, request)) return undefined;
      const target = await options.verifyEmergency?.({ ...evidence, scope: tokenScope, incidentId, consentId });
      if (target?.reference !== subjectDid) return undefined;
      if (clinicDid !== undefined) {
        const professional = parseProfessionalDidIdentity(actorDid);
        const expiresAt = claims.exp;
        if (!professional || clinicDid !== professional.organizationDid || clinicDid === tenant.issuer
          || purpose !== HealthcareConsentPurposes.EmergencyTreatment || typeof presentation !== 'string' || !presentation
          || typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= Date.now() / 1000) return undefined;
        const current = await options.verifyRemoteProfessional?.({
          ...evidence, issuer: tenant.issuer, presentation, scope: tokenScope, purpose, consentIdentifiers: [], clinicDid,
        });
        if (current?.target.reference !== subjectDid || expiresAt <= Date.now() / 1000
          || normalizeConsentActorRole(current.role, 'professional') !== normalizeConsentActorRole(professional.role, 'professional')) return undefined;
      }
      return { ...evidence, issuer: tenant.issuer, target, emergencyRead: true };
    }
    if (clinical) {
      const professional = parseProfessionalDidIdentity(actorDid);
      const permitted = 'deviceReference' in request
        ? request.operation === 'read-observations' && clinical.permission === permissions.list
          && purpose === HealthcareConsentPurposes.Treatment && isPatientDeviceReference(request.deviceReference)
        : request.operation === 'list-observation-sources'
          ? clinical.permission === permissions.list && purpose === HealthcareConsentPurposes.Treatment
          : request.operation !== 'list-monitoring-notices' && permissions[request.operation] === clinical.permission;
      if (!permitted || subjectDid !== clinical.subject
        || !professional || acr !== professionalAssurance || claims.ledger_verified !== true
        || typeof presentation !== 'string' || !presentation || consentIdentifiers !== undefined) return undefined;
      const verification = { ...evidence, issuer: tenant.issuer, presentation, scope: tokenScope as string, purpose, consentIdentifiers: [] };
      let target: Target | undefined;
      if (clinicDid !== undefined) {
        const expiresAt = claims.exp;
        if (clinicDid !== professional.organizationDid || clinicDid === tenant.issuer || purpose !== HealthcareConsentPurposes.Treatment
          || typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= Date.now() / 1000) return undefined;
        const current = await options.verifyRemoteProfessional?.({ ...verification, clinicDid });
        if (!current || expiresAt <= Date.now() / 1000
          || normalizeConsentActorRole(current.role, 'professional') !== normalizeConsentActorRole(professional.role, 'professional')) return undefined;
        target = current.target;
      } else {
        target = await options.verifyProfessional(verification);
      }
      return target?.reference === subjectDid && clinicalDeviceRoleAllowed(professional.role, target.kind) ? { ...evidence, issuer: tenant.issuer, target,
        professionalOrganizationDid: professional.organizationDid, organizationEquipmentOnly: true,
        ...(clinicDid !== undefined && { remoteWorkforce: true as const }) } : undefined;
    }
    if (typeof tokenScope === 'string' && requestsClinicalDeviceAssignment(tokenScope)) return undefined;
    const sources = operation === 'list-observation-sources';
    const scope = 'deviceReference' in request
      ? exactObservationScope(claims.scope, subjectDid, request.deviceReference, request.operation === 'read-observations' ? 'r' : 'u')
      : exactDeviceScope(claims.scope, subjectDid, sources || monitoringNotices ? 'list' : request.operation);
    if (!scope) return undefined;

    if (clinicDid !== undefined) {
      const delegated = parseDelegatedDeviceReadScope(tokenScope);
      const professional = parseProfessionalDidIdentity(actorDid);
      const expiresAt = claims.exp;
      if (operation !== 'read-observations' || !delegated || delegated.subject !== subjectDid
        || delegated.deviceReference !== request.deviceReference || !professional || clinicDid !== professional.organizationDid
        || clinicDid === tenant.issuer || purpose !== HealthcareConsentPurposes.Treatment || acr !== professionalAssurance
        || claims.ledger_verified !== true || typeof presentation !== 'string' || !presentation
        || typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= Date.now() / 1000
        || !Array.isArray(consentIdentifiers) || !consentIdentifiers.length
        || !consentIdentifiers.every(id => typeof id === 'string' && id.trim())) return undefined;
      const target = await options.verifyProfessional({ ...evidence, issuer: tenant.issuer, presentation,
        scope: delegated.scope, purpose, consentIdentifiers, workforceClinic: professional.organizationDid }).catch(() => undefined);
      return target?.reference === subjectDid && expiresAt > Date.now() / 1000
        ? { ...evidence, issuer: tenant.issuer, target, professionalOrganizationDid: professional.organizationDid } : undefined;
    }

    if (acr === individualMemberAssurance) {
      if (!Array.isArray(amr) || !registeredIndividualControllerMethods.every(method => amr.includes(method))) return undefined;
      const target = await options.verifyController(evidence);
      return target?.reference === subjectDid ? { ...evidence, issuer: tenant.issuer, target } : undefined;
    }
    if (sources || acr !== professionalAssurance || claims.ledger_verified !== true || typeof presentation !== 'string'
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
