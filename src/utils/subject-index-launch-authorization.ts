import { createHash } from 'node:crypto';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import type { RegisteredSubjectIndex, SubjectIndexResolutionRequest } from '../managers/SubjectIndexAccessManager';
import { isValidIsco08RoleCode, normalizeConsentActorRole } from './consent';
import type { RegisteredDidcommTransportEvidence } from './individual-registration-admission';

type OrganizationQuery = Readonly<{ domain: string; sector: string; jurisdiction: string }>;
type VerifiedOrganization = OrganizationQuery & Readonly<{
  organizationDid: string;
  network: string;
  verifiedUntil: string;
}>;
type ClinicalPurpose = typeof HealthcareConsentPurposes.Treatment | typeof HealthcareConsentPurposes.EmergencyTreatment;
type SubjectIndexProfile = Readonly<{
  clientPurposes: Readonly<Record<string, ClinicalPurpose>>;
  registeredClients?: Readonly<Record<string, Readonly<{ actorDid: string; clientId: string; index?: RegisteredSubjectIndex }>>>;
  sector: string;
  sections: readonly string[];
  roles: Readonly<Record<string, string>>;
  identifierSystems: Readonly<Record<string, Readonly<{ codingSystem: string; jurisdiction: string; identifierSystem?: string }>>>;
}>;

export type SubjectIndexLaunchAuthorization = Readonly<{
  network: 'test-network' | 'network';
  profiles: Readonly<Record<string, SubjectIndexProfile>>;
  verifyOrganization: (query: OrganizationQuery) => Promise<VerifiedOrganization | undefined>;
  now?: () => number;
}>;

export function readSubjectIndexRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function isClinicalPurpose(value: unknown): value is ClinicalPurpose {
  return value === HealthcareConsentPurposes.Treatment || value === HealthcareConsentPurposes.EmergencyTreatment;
}

export function identifierCandidates(input: unknown, profile: SubjectIndexProfile) {
  if (!Array.isArray(input) || !input.length || input.length > 16) return undefined;
  const candidates: SubjectIndexResolutionRequest['identifiers'][number][] = [];
  for (const item of input) {
    const entry = readSubjectIndexRecord(item);
    const { system, value } = entry ?? {};
    if (typeof system !== 'string' || !Object.hasOwn(profile.identifierSystems, system)
      || typeof value !== 'string' || !value || value.length > 256 || value.trim() !== value || /[|\u0000-\u001f\u007f]/u.test(value)) return undefined;
    const { codingSystem, jurisdiction, identifierSystem } = profile.identifierSystems[system];
    if (entry?.codingSystem !== codingSystem || entry.jurisdiction !== jurisdiction
      || (identifierSystem !== undefined && identifierSystem !== system)
      || (entry.identifierSystem !== undefined && entry.identifierSystem !== identifierSystem)) return undefined;
    candidates.push({ codingSystem, jurisdiction, codeValue: value, ...(identifierSystem === undefined ? {} : { identifierSystem }) });
  }
  return candidates;
}

function professionalRole(assignment: Record<string, unknown> | undefined, profile: SubjectIndexProfile) {
  if (!assignment || !Array.isArray(assignment.codes) || assignment.codes.length > 32) return undefined;
  const { evidenceKind, practitionerReference, roleReference, organizationReference, organizationTenantId } = assignment;
  if (typeof practitionerReference !== 'string' || !/^Practitioner\/[A-Za-z0-9.-]{1,64}$/.test(practitionerReference)) return undefined;
  if (evidenceKind === 'practitioner-role') {
    if (typeof roleReference !== 'string' || !/^PractitionerRole\/[A-Za-z0-9.-]{1,64}$/.test(roleReference)
      || typeof organizationReference !== 'string' || !/^Organization\/[A-Za-z0-9.-]{1,64}$/.test(organizationReference)) return undefined;
  } else if (evidenceKind !== 'configured-ehr-tenant'
    || typeof organizationTenantId !== 'string' || !/^[A-Za-z0-9.-]{1,100}$/.test(organizationTenantId)) return undefined;
  const matched = new Set<string>();
  for (const item of assignment.codes) {
    const { system, code } = readSubjectIndexRecord(item) ?? {};
    if (typeof system !== 'string' || typeof code !== 'string' || system.includes('|') || code.includes('|')) return undefined;
    const key = `${system}|${code}`;
    if (Object.hasOwn(profile.roles, key)) matched.add(normalizeConsentActorRole(profile.roles[key], 'professional'));
  }
  if (matched.size !== 1) return undefined;
  const [role] = matched;
  return isValidIsco08RoleCode(role) ? role : undefined;
}

function readOrganization(value: unknown): VerifiedOrganization | undefined {
  const { domain, jurisdiction, sector, organizationDid, network, verifiedUntil } = readSubjectIndexRecord(value) ?? {};
  if (typeof domain !== 'string' || !/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,}$/u.test(domain)
    || typeof jurisdiction !== 'string' || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(jurisdiction)
    || typeof sector !== 'string' || typeof network !== 'string'
    || typeof organizationDid !== 'string' || !/^did:web:[A-Za-z0-9.:%_-]{1,240}$/u.test(organizationDid)
    || typeof verifiedUntil !== 'string') return undefined;
  return { domain, jurisdiction, sector, organizationDid, network, verifiedUntil };
}

const digest = (value: string) => createHash('sha256').update(value).digest();

export function resolveSubjectIndexIdentifier(value: { system: string; value: string }, profile: SubjectIndexProfile) {
  if (!Object.hasOwn(profile.identifierSystems, value.system)) return undefined;
  const { codingSystem, jurisdiction } = profile.identifierSystems[value.system];
  return identifierCandidates([{ ...value, codingSystem, jurisdiction }], profile)?.[0];
}

export async function authorizeSubjectIndexLaunch(
  body: Record<string, unknown> | undefined,
  options: SubjectIndexLaunchAuthorization,
  transport?: RegisteredDidcommTransportEvidence,
) {
  const now = options.now ?? Date.now;
  const { issuer, subject, verifiedEmail } = readSubjectIndexRecord(body?.identity) ?? {};
  if (typeof issuer !== 'string' || !Object.hasOwn(options.profiles, issuer)
    || typeof subject !== 'string' || !subject.trim() || subject.length > 255) return undefined;
  const profile = options.profiles[issuer];
  const { clientId, purpose } = readSubjectIndexRecord(body?.launch) ?? {};
  if (typeof clientId !== 'string' || !isClinicalPurpose(purpose)
    || !Object.hasOwn(profile.clientPurposes, clientId) || profile.clientPurposes[clientId] !== purpose) return undefined;
  const registered = profile.registeredClients && Object.hasOwn(profile.registeredClients, clientId)
    ? profile.registeredClients[clientId] : undefined;
  if (transport) {
    if (!registered || transport.kind !== 'registered-didcomm'
      || registered.actorDid !== transport.actorDid || registered.clientId !== transport.signedClientId) return undefined;
  } else if (registered?.index) {
    return undefined;
  }
  const organization = readOrganization(body?.organization);
  const role = professionalRole(readSubjectIndexRecord(body?.assignment), profile);
  if (!organization || !role || organization.sector !== profile.sector || organization.network !== options.network
    || !(Date.parse(organization.verifiedUntil) > now())) return undefined;

  const { domain, sector, jurisdiction } = organization;
  const verified = await options.verifyOrganization({ domain, sector, jurisdiction });
  if (!verified || verified.organizationDid !== organization.organizationDid || verified.domain !== domain
    || verified.network !== organization.network || verified.sector !== sector || verified.jurisdiction !== jurisdiction
    || !(Date.parse(verified.verifiedUntil) > now())) return undefined;
  const email = typeof verifiedEmail === 'string' && verifiedEmail.length <= 254
    && /^[^@\s]+@[^@\s]+\.[^@\s]+$/u.test(verifiedEmail) ? verifiedEmail.toLowerCase() : undefined;
  return {
    profile, purpose, index: registered?.index,
    actor: {
      id: `urn:sha256:${digest(JSON.stringify([issuer, subject])).toString('hex')}`,
      organizationDid: verified.organizationDid, sector, jurisdiction, role, verifiedEmail: email,
      verifiedUntil: new Date(Math.min(Date.parse(verified.verifiedUntil), Date.parse(organization.verifiedUntil))).toISOString(),
    },
  };
}

function validRegisteredIndex(value: unknown): boolean {
  const index = readSubjectIndexRecord(value);
  return typeof index?.providerDid === 'string' && /^did:web:[A-Za-z0-9.:%_-]{1,240}$/u.test(index.providerDid)
    && typeof index.sector === 'string' && /^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(index.sector);
}

export function configureSubjectIndexLaunchAuthorization(network: SubjectIndexLaunchAuthorization['network']):
  SubjectIndexLaunchAuthorization | undefined {
  const profilesJson = process.env.SUBJECT_INDEX_MATCH_PROFILES_JSON;
  const lookup = URL.parse(process.env.SUBJECT_INDEX_ICA_LOOKUP_URL ?? '');
  const lookupToken = process.env.SUBJECT_INDEX_ICA_LOOKUP_TOKEN;
  if (!profilesJson || !lookup || !lookupToken) return undefined;
  const loopback = process.env.NODE_ENV === 'test' && lookup.protocol === 'http:' && lookup.hostname === '127.0.0.1';
  if ((lookup.protocol !== 'https:' && !loopback) || lookup.username || lookup.password || lookup.search || lookup.hash
    || lookup.pathname !== '/organization-domains/resolve' || /\s/u.test(lookupToken)) throw new Error('subject_index_ica_configuration_invalid');
  const profiles = readSubjectIndexRecord(JSON.parse(profilesJson));
  if (!profiles || !Object.keys(profiles).length || !Object.values(profiles).every(value => {
    const profile = readSubjectIndexRecord(value);
    const clients = readSubjectIndexRecord(profile?.clientPurposes);
    const registered = readSubjectIndexRecord(profile?.registeredClients);
    return profile && typeof profile.sector === 'string' && clients && Object.keys(clients).length > 0
      && Object.entries(clients).every(([id, purpose]) => id.length <= 255 && id.trim() === id && !!id && isClinicalPurpose(purpose))
      && (profile.registeredClients === undefined || registered && Object.entries(registered).every(([id, binding]) => {
        const entry = readSubjectIndexRecord(binding);
        return Object.hasOwn(clients, id) && typeof entry?.actorDid === 'string' && /^did:[a-z0-9]+:[^\s]+$/u.test(entry.actorDid)
          && typeof entry.clientId === 'string' && /^[^\s]{1,255}$/u.test(entry.clientId)
          && (entry.index === undefined || validRegisteredIndex(entry.index));
      }))
      && Array.isArray(profile.sections)
      && profile.sections.length > 0 && profile.sections.length <= 32
      && profile.sections.every(section => typeof section === 'string' && /^[^,|*\s]+\|[^,|*\s]+$/.test(section))
      && readSubjectIndexRecord(profile.roles) && Object.values(profile.roles as object).every(role => typeof role === 'string' && isValidIsco08RoleCode(role))
      && readSubjectIndexRecord(profile.identifierSystems) && Object.entries(profile.identifierSystems as object).every(([sourceSystem, namespace]) => {
        const entry = readSubjectIndexRecord(namespace);
        return entry && typeof entry.codingSystem === 'string' && typeof entry.jurisdiction === 'string'
          && (entry.identifierSystem === undefined || (entry.identifierSystem === sourceSystem
            && sourceSystem.length <= 256 && /^(?:https?:\/\/|urn:)[^|\s\u0000-\u001f\u007f]+$/u.test(sourceSystem)
            && URL.canParse(sourceSystem)));
      });
  })) throw new Error('subject_index_profiles_invalid');
  return {
    network, profiles: profiles as SubjectIndexLaunchAuthorization['profiles'],
    async verifyOrganization(query) {
      const response = await fetch(lookup, {
        method: 'POST', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(2000),
        headers: { authorization: `Bearer ${lookupToken}`, 'content-type': 'application/json' },
        body: JSON.stringify(query),
      });
      if (response.status === 404) return undefined;
      if (!response.ok) throw new Error('subject_index_ica_unavailable');
      return readOrganization(await response.json());
    },
  };
}
