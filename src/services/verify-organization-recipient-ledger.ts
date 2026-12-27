import { SchemaOrgOrganizationClaim as Organization, SchemaOrgServiceClaim as Service } from 'antifraud-data-utils-ts/schema-org-claims';
import { buildLegalSectorOrganizationAssetId, buildLegalSectorOrganizationUrn } from 'sos-data-utils-ts/legal-sector-organization-urn';
import { buildPublicAliasLedgerAssetId } from 'sos-data-utils-ts/public-alias-ledger';
import { ManageAssetArtifact } from '../blockchain/fabric/v3/manageAssetArtifact';
import { ManageAssetOrganization } from '../blockchain/fabric/v3/manageAssetOrganization';
import type { IServerConfig } from '../config';
import { isSameOrganizationCredentialIdentity } from '../utils/ledger-organization-registration';
import { resolveOrganizationIdentityChannel } from '../utils/ledger';
import { resolveLedgerOrganizationId } from '../utils/ledger-organization-registration-helpers';
import { resolveOrganizationRouteJurisdiction } from '../utils/tenant';
import { isLocalDemoSecurityModeForConfiguration } from '../security/runtime-security-policy';
import { isTenantAuthorizationOperational } from '../utils/tenant-lifecycle';
import type { FindOrganizationRecipientRegistrations, OrganizationRecipientLedgerBinding } from './organization-recipient-discovery';

/** The isolated memory profile binds recipient discovery to its current registered sector evidence. */
export function createOrganizationRecipientBindingVerifier(
  config: Pick<IServerConfig, 'ledger' | 'networkMode' | 'securityMode' | 'nodeEnv' | 'dbProvider' | 'apiBaseUrl'>,
  findRegistrations: FindOrganizationRecipientRegistrations,
): (binding: OrganizationRecipientLedgerBinding) => Promise<boolean> {
  const origin = URL.parse(config.apiBaseUrl);
  const memory = config.dbProvider === 'mem' && isLocalDemoSecurityModeForConfiguration(config)
    && origin && ['127.0.0.1', 'localhost', '[::1]'].includes(origin.hostname);
  if (!memory) return binding => verifyOrganizationRecipientLedger(binding, config);

  return async ({ claims, did, sector, credential }) => {
    const current = (await findRegistrations(did, sector)).filter(registration =>
      registration.didDocument?.id === did && registration.claims?.[Service.Category] === sector
      && isTenantAuthorizationOperational(registration));
    if (current.length !== 1) return false;
    const [registration] = current;
    const freshCredential = registration.governanceVc;
    return Boolean(freshCredential?.id === credential.id && freshCredential.credentialSubject.id === did
      && registration.claims && resolveLedgerOrganizationId(registration.claims) === resolveLedgerOrganizationId(claims)
      && isSameOrganizationCredentialIdentity(freshCredential, credential));
  };
}

export async function verifyOrganizationRecipientLedger(
  { claims, did, sector, credential }: OrganizationRecipientLedgerBinding,
  config: Pick<IServerConfig, 'ledger' | 'networkMode'>,
): Promise<boolean> {
  const mspId = config.ledger?.mspId || process.env.LEDGER_MSP_ID || process.env.HLF_MSP_ID_ORG1;
  if (config.networkMode === 'test' || config.ledger?.enabled === false || !mspId) {
    throw new Error('The organization recipient ledger is unavailable.');
  }
  const channelName = config.ledger?.channelName || resolveOrganizationIdentityChannel(resolveOrganizationRouteJurisdiction(claims));
  const organizationId = resolveLedgerOrganizationId(claims);
  const sectorUrn = buildLegalSectorOrganizationUrn({
    sector,
    country: String(claims[Organization.AddressCountry]),
    administrativeSublevel1: String(claims[Organization.AddressRegion] || '') || undefined,
    identifierType: String(claims[Organization.IdentifierType]),
    identifierValue: String(claims[Organization.IdentifierValue]),
  });
  const artifactId = buildLegalSectorOrganizationAssetId(sectorUrn);
  const organizations = new ManageAssetOrganization({ channelName, chaincodeName: config.ledger?.chaincodeName || process.env.LEDGER_ORG_CHAINCODE });
  const artifacts = new ManageAssetArtifact({ channelName, chaincodeName: process.env.LEDGER_ARTIFACT_CHAINCODE || 'artifact-sc' });
  const [organization, binding] = await Promise.all([
    organizations.read(mspId, organizationId),
    artifacts.read(mspId, artifactId),
  ]) as [ { orgId?: string; vc?: Record<string, unknown>; meta?: { audit?: { status?: string } } } | null, {
    artifactId?: string; artifactType?: string; declaredBy?: string; status?: string; hash?: string;
    meta?: { attributes?: { organizationId?: string; legalSectorOrganizationUrn?: string; sector?: string; tenantDid?: string } };
  } | null ];
  const attributes = binding?.meta?.attributes;
  return organization?.orgId === organizationId && organization.meta?.audit?.status === "active"
    && organization.vc !== undefined
    && isSameOrganizationCredentialIdentity(organization.vc, credential)
    && binding?.artifactId === artifactId && binding.artifactType === 'organization-sector-hosting-binding'
    && binding.status === 'validated' && binding.declaredBy === organizationId
    && binding.hash === buildPublicAliasLedgerAssetId(did)
    && attributes?.organizationId === organizationId && attributes.legalSectorOrganizationUrn === sectorUrn
    && attributes.sector === sector && attributes.tenantDid === did;
}
