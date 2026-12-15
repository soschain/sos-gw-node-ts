import { createHash, timingSafeEqual } from 'node:crypto';
import { json, Router } from 'express';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import type { SubjectIndexAccessManager, SubjectIndexResolutionRequest } from '../managers/SubjectIndexAccessManager';
import { isValidIsco08RoleCode, normalizeConsentActorRole } from '../utils/consent';

type OrganizationQuery = Readonly<{ domain: string; sector: string; jurisdiction: string }>;
type VerifiedOrganization = OrganizationQuery & Readonly<{
  organizationDid: string;
  network: string;
  verifiedUntil: string;
}>;
type ClinicalPurpose = typeof HealthcareConsentPurposes.Treatment | typeof HealthcareConsentPurposes.EmergencyTreatment;
type SubjectIndexProfile = Readonly<{
  clientPurposes: Readonly<Record<string, ClinicalPurpose>>;
  sector: string;
  sections: readonly string[];
  roles: Readonly<Record<string, string>>;
  identifierSystems: Readonly<Record<string, Readonly<{ codingSystem: string; jurisdiction: string }>>>;
}>;

export type SubjectIndexMatchOptions = Readonly<{
  serviceToken: string;
  network: 'test-network' | 'network';
  profiles: Readonly<Record<string, SubjectIndexProfile>>;
  verifyOrganization: (query: OrganizationQuery) => Promise<VerifiedOrganization | undefined>;
  resolve: (input: SubjectIndexResolutionRequest) => ReturnType<SubjectIndexAccessManager['resolve']>;
  now?: () => number;
}>;

function record(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function isClinicalPurpose(value: unknown): value is ClinicalPurpose {
  return value === HealthcareConsentPurposes.Treatment || value === HealthcareConsentPurposes.EmergencyTreatment;
}

function identifierCandidates(input: unknown, profile: SubjectIndexProfile) {
  if (!Array.isArray(input) || !input.length || input.length > 16) return undefined;
  const candidates: SubjectIndexResolutionRequest['identifiers'][number][] = [];
  for (const item of input) {
    const entry = record(item);
    const { system, value } = entry ?? {};
    if (typeof system !== 'string' || !Object.hasOwn(profile.identifierSystems, system)
      || typeof value !== 'string' || !value || value.length > 256 || value.trim() !== value || /[|\u0000-\u001f\u007f]/u.test(value)) return undefined;
    const namespace = profile.identifierSystems[system];
    if (entry?.codingSystem !== namespace.codingSystem || entry.jurisdiction !== namespace.jurisdiction) return undefined;
    candidates.push({ codingSystem: namespace.codingSystem, jurisdiction: namespace.jurisdiction, codeValue: value });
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
    const { system, code } = record(item) ?? {};
    if (typeof system !== 'string' || typeof code !== 'string' || system.includes('|') || code.includes('|')) return undefined;
    const key = `${system}|${code}`;
    if (Object.hasOwn(profile.roles, key)) matched.add(normalizeConsentActorRole(profile.roles[key], 'professional'));
  }
  if (matched.size !== 1) return undefined;
  const [role] = matched;
  return isValidIsco08RoleCode(role) ? role : undefined;
}

function readOrganization(value: unknown): VerifiedOrganization | undefined {
  const { domain, jurisdiction, sector, organizationDid, network, verifiedUntil } = record(value) ?? {};
  if (typeof domain !== 'string' || !/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,}$/u.test(domain)
    || typeof jurisdiction !== 'string' || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(jurisdiction)
    || typeof sector !== 'string' || typeof network !== 'string'
    || typeof organizationDid !== 'string' || !/^did:web:[A-Za-z0-9.:%_-]{1,240}$/u.test(organizationDid)
    || typeof verifiedUntil !== 'string') return undefined;
  return { domain, jurisdiction, sector, organizationDid, network, verifiedUntil };
}

const digest = (value: string) => createHash('sha256').update(value).digest();

/**
 * @openapi
 * /ehr-patient-matches/resolve:
 *   post:
 *     summary: Resolve a selected chart through the authorized subject index
 *     description: Private service operation. Requires a configured and authenticated source application. Applies current controller consent and returns only an eligible match reference.
 *     security:
 *       - BearerAuth: []
 *     parameters:
 *       - in: query
 *         name: summaryFormat
 *         schema:
 *           type: string
 *           enum: [org.hl7.fhir.r4]
 *         description: Request a native FHIR R4 document in the authorized match response.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [launch, identity, organization, assignment, identifiers]
 *           examples:
 *             synthetic:
 *               $ref: '#/components/examples/SubjectIndexMatch'
 *     responses:
 *       '200':
 *         description: Authorized match with the consented clinical summary, no exact link, or ambiguous candidates.
 *       '400':
 *         description: Unsupported summary format.
 *       '401':
 *         description: Missing or invalid service credential.
 *       '403':
 *         description: Source evidence or controller permission did not authorize this operation.
 *       '503':
 *         description: Verification or indexing service unavailable.
 */
export function createSubjectIndexMatchRouter(options: SubjectIndexMatchOptions) {
  const router = Router();
  if (options.serviceToken.length < 32 || /\s/u.test(options.serviceToken)) throw new Error('subject_index_service_credential_invalid');
  const expectedTokenDigest = digest(options.serviceToken);
  const now = options.now ?? Date.now;
  router.post('/ehr-patient-matches/resolve', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    const token = /^Bearer (\S+)$/i.exec(req.get('authorization') ?? '')?.[1];
    if (!token || !timingSafeEqual(digest(token), expectedTokenDigest)) {
      res.status(401).json({ status: 'denied' });
      return;
    }
    next();
  }, json({ limit: '24kb' }), async (req, res) => {
    const deny = () => res.status(403).json({ status: 'denied' });
    try {
      const { summaryFormat } = req.query;
      if (summaryFormat !== undefined && summaryFormat !== Format.FHIR_R4) {
        return res.status(400).json({ status: 'invalid-format' });
      }
      const body = record(req.body);
      const { issuer, subject, verifiedEmail } = record(body?.identity) ?? {};
      if (typeof issuer !== 'string' || !Object.hasOwn(options.profiles, issuer)
        || typeof subject !== 'string' || !subject.trim() || subject.length > 255) return deny();
      const profile = options.profiles[issuer];
      const { clientId, purpose } = record(body?.launch) ?? {};
      if (typeof clientId !== 'string' || !isClinicalPurpose(purpose)
        || !Object.hasOwn(profile.clientPurposes, clientId) || profile.clientPurposes[clientId] !== purpose) return deny();
      const organization = readOrganization(body?.organization);
      const role = professionalRole(record(body?.assignment), profile);
      const identifiers = identifierCandidates(body?.identifiers, profile);
      if (!organization || !role || !identifiers || organization.sector !== profile.sector || organization.network !== options.network
        || !(Date.parse(organization.verifiedUntil) > now())) return deny();

      const { domain, sector, jurisdiction } = organization;
      const verified = await options.verifyOrganization({ domain, sector, jurisdiction });
      if (!verified || verified.organizationDid !== organization.organizationDid || verified.domain !== domain
        || verified.network !== organization.network || verified.sector !== sector || verified.jurisdiction !== jurisdiction
        || !(Date.parse(verified.verifiedUntil) > now())) return deny();
      const email = typeof verifiedEmail === 'string' && verifiedEmail.length <= 254
        && /^[^@\s]+@[^@\s]+\.[^@\s]+$/u.test(verifiedEmail) ? verifiedEmail.toLowerCase() : undefined;
      const result = await options.resolve({
        actor: {
          id: `urn:sha256:${digest(JSON.stringify([issuer, subject])).toString('hex')}`,
          organizationDid: verified.organizationDid, sector, jurisdiction, role, verifiedEmail: email,
          verifiedUntil: new Date(Math.min(Date.parse(verified.verifiedUntil), Date.parse(organization.verifiedUntil))).toISOString(),
        },
        identifiers, purpose, sections: profile.sections,
        ...(summaryFormat && { summaryFormat }),
      });
      if (result.status === 'denied') return deny();
      if (result.status !== 'matched') return res.json({ status: result.status });
      return res.json({
        status: result.status,
        subjectReference: result.subjectReference,
        indexProviderDid: result.indexProviderDid,
        summary: result.summary,
        ...('summaryFormat' in result && { summaryFormat: result.summaryFormat }),
      });
    } catch {
      return res.status(503).json({ status: 'unavailable' });
    }
  });
  return router;
}

export function configureSubjectIndexMatchRouter(
  resolve: SubjectIndexMatchOptions['resolve'] | undefined,
  network: SubjectIndexMatchOptions['network'],
) {
  const serviceToken = process.env.SUBJECT_INDEX_MATCH_SERVICE_TOKEN;
  const profilesJson = process.env.SUBJECT_INDEX_MATCH_PROFILES_JSON;
  const lookup = URL.parse(process.env.SUBJECT_INDEX_ICA_LOOKUP_URL ?? '');
  const lookupToken = process.env.SUBJECT_INDEX_ICA_LOOKUP_TOKEN;
  if (!serviceToken || !profilesJson || !lookup || !lookupToken || !resolve) return undefined;
  const loopback = process.env.NODE_ENV === 'test' && lookup.protocol === 'http:' && lookup.hostname === '127.0.0.1';
  if ((lookup.protocol !== 'https:' && !loopback) || lookup.username || lookup.password || lookup.search || lookup.hash
    || lookup.pathname !== '/organization-domains/resolve' || /\s/u.test(lookupToken)) throw new Error('subject_index_ica_configuration_invalid');
  const profiles = record(JSON.parse(profilesJson));
  if (!profiles || !Object.keys(profiles).length || !Object.values(profiles).every(value => {
    const profile = record(value);
    const clients = record(profile?.clientPurposes);
    return profile && typeof profile.sector === 'string' && clients && Object.keys(clients).length > 0
      && Object.entries(clients).every(([id, purpose]) => id.length <= 255 && id.trim() === id && !!id && isClinicalPurpose(purpose))
      && Array.isArray(profile.sections)
      && profile.sections.length > 0 && profile.sections.length <= 32
      && profile.sections.every(section => typeof section === 'string' && /^[^,|*\s]+\|[^,|*\s]+$/.test(section))
      && record(profile.roles) && Object.values(profile.roles as object).every(role => typeof role === 'string' && isValidIsco08RoleCode(role))
      && record(profile.identifierSystems) && Object.values(profile.identifierSystems as object).every(namespace => {
        const entry = record(namespace);
        return entry && typeof entry.codingSystem === 'string' && typeof entry.jurisdiction === 'string';
      });
  })) throw new Error('subject_index_profiles_invalid');
  return createSubjectIndexMatchRouter({
    resolve, serviceToken, network, profiles: profiles as SubjectIndexMatchOptions['profiles'],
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
  });
}
