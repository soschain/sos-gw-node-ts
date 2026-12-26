import { resolveSchemaOrgOrganizationRegistrationIdentifier } from 'antifraud-data-utils-ts/gaia-x-projection';
import { SchemaOrgOrganizationClaim as Organization, SchemaOrgServiceClaim as Service } from 'antifraud-data-utils-ts/schema-org-claims';
import { MultichannelPermissionRecipientSectors } from 'sos-data-utils-ts/multichannel-permission-forms';
import type { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { buildLedgerOrganizationId, resolveLedgerOrganizationId } from '../utils/ledger-organization-registration-helpers';
import { isTenantAuthorizationOperational } from '../utils/tenant-lifecycle';

type OrganizationCredential = {
  id: string;
  issuer: string;
  credentialSubject: { id: string; url?: string } & Record<string, unknown>;
};

type Registration = {
  claims?: ClaimsRecord;
  didDocument?: { id?: string };
  governanceVc?: OrganizationCredential;
  meta?: unknown;
};

export type OrganizationRecipientLedgerBinding = Readonly<{
  claims: ClaimsRecord;
  did: string;
  sector: string;
  credential: OrganizationCredential;
}>;

export type FindOrganizationRecipientRegistrations = (did: string, sector: string) => Promise<readonly Registration[]>;

type Dependencies = Readonly<{
  hostDid: string;
  findRegistrations: FindOrganizationRecipientRegistrations;
  verifyCredential(credential: OrganizationCredential): Promise<boolean>;
  verifyLedgerBinding(binding: OrganizationRecipientLedgerBinding): Promise<boolean>;
}>;

export type OrganizationRecipient = Readonly<{
  domain: string;
  sector: string;
  organizationDid: string;
  legalName: string;
}>;

function validDomain(domain: string): boolean {
  const labels = domain.split('.');
  return domain.length <= 253 && labels.length >= 2 && /^[a-z]/u.test(labels[labels.length - 1])
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label));
}

function matchesCertifiedWebsite(website: unknown, domain: string): boolean {
  if (typeof website !== 'string') return false;
  try {
    const url = new URL(website);
    return url.protocol === 'https:' && url.hostname === domain && !url.username && !url.password;
  } catch {
    return false;
  }
}

function matchesRegistration(registration: Registration, domain: string, sector: string, hostDid: string): boolean {
  const { claims, didDocument, governanceVc } = registration;
  const did = didDocument?.id;
  if (!claims || claims[Service.Category] !== sector || !isTenantAuthorizationOperational(registration)
    || !did?.startsWith('did:web:') || did === hostDid || governanceVc?.credentialSubject?.id !== did
    || !claims[Organization.IdentifierType] || !claims[Organization.IdentifierValue]) return false;
  if (governanceVc.issuer === hostDid) return did === `did:web:${domain}`;
  if (did !== `did:web:${domain}` && !matchesCertifiedWebsite(governanceVc.credentialSubject.url, domain)) return false;
  try {
    const identifier = resolveSchemaOrgOrganizationRegistrationIdentifier(governanceVc.credentialSubject);
    return buildLedgerOrganizationId(identifier.additionalType, identifier.value) === resolveLedgerOrganizationId(claims);
  } catch {
    return false;
  }
}

/** Exact discovery over authoritative registrations. The input is never a fetch destination. */
export async function resolveOrganizationRecipient(
  input: Readonly<{ domain: unknown; sector: unknown }>,
  deps: Dependencies,
): Promise<OrganizationRecipient | null> {
  const domain = typeof input.domain === 'string' ? input.domain.trim().toLowerCase() : '';
  const sector = Object.values(MultichannelPermissionRecipientSectors).find(value => value === input.sector);
  if (!validDomain(domain) || !sector) throw new TypeError('Organization recipient search requires a domain and supported sector.');
  const did = `did:web:${domain}`;
  if (did === deps.hostDid) return null;
  const candidates = (await deps.findRegistrations(did, sector))
    .filter(registration => matchesRegistration(registration, domain, sector, deps.hostDid));
  if (candidates.length !== 1) return null;
  const { claims, didDocument, governanceVc: credential } = candidates[0];
  const organizationDid = didDocument?.id;
  const legalName = claims?.[Organization.LegalName];
  if (!claims || typeof legalName !== 'string' || !legalName.trim()
    || !claims[Organization.IdentifierType] || !claims[Organization.IdentifierValue]
    || !credential?.id || !organizationDid) return null;
  if (!await deps.verifyCredential(credential) || !await deps.verifyLedgerBinding({ claims, did: organizationDid, sector, credential })) return null;
  return { domain, sector, organizationDid, legalName: legalName.trim() };
}
