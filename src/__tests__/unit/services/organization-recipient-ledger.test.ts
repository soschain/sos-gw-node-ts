// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A valid sector artifact cannot override a revoked legal organization record.
import { expect, it, jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim as Organization } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import { buildLegalSectorOrganizationAssetId, buildLegalSectorOrganizationUrn } from 'sos-data-utils-ts/legal-sector-organization-urn';
import { buildPublicAliasLedgerAssetId } from 'sos-data-utils-ts/public-alias-ledger';
import { ManageAssetOrganization } from '../../../blockchain/fabric/v3/manageAssetOrganization';
import { ManageAssetArtifact } from '../../../blockchain/fabric/v3/manageAssetArtifact';
import { buildLedgerOrganizationId } from '../../../utils/ledger-organization-registration-helpers';
import { verifyOrganizationRecipientLedger } from '../../../services/verify-organization-recipient-ledger';

it('requires the legal organization to be active as well as its exact sector binding', async () => {
  const sector = DataspaceSectors.HealthCare;
  const identifierType = 'TAX';
  const identifierValue = safe.organizationBusinessNumber;
  const country = safe.countryIso2;
  const did = safe.didWeb;
  const claims = {
    [Organization.IdentifierType]: identifierType,
    [Organization.IdentifierValue]: identifierValue,
    [Organization.AddressCountry]: country,
  };
  const organizationId = buildLedgerOrganizationId(identifierType, identifierValue);
  const legalSectorOrganizationUrn = buildLegalSectorOrganizationUrn({ sector, country, identifierType, identifierValue });
  const artifactId = buildLegalSectorOrganizationAssetId(legalSectorOrganizationUrn);
  const credential = { id: safe.resourceUuid, issuer: safe.didWeb, credentialSubject: { id: did } };
  const org = { orgId: organizationId, vc: credential };
  const organizationRead = jest.spyOn(ManageAssetOrganization.prototype, 'read')
    .mockResolvedValueOnce({ ...org, meta: { audit: { status: 'active' } } })
    .mockResolvedValueOnce({ ...org, meta: { audit: { status: 'revoked' } } });
  const artifactRead = jest.spyOn(ManageAssetArtifact.prototype, 'read').mockResolvedValue({
    artifactId, declaredBy: organizationId, hash: buildPublicAliasLedgerAssetId(did),
    artifactType: 'organization-sector-hosting-binding', status: 'validated',
    meta: { attributes: { organizationId, tenantDid: did, sector, legalSectorOrganizationUrn } },
  });
  try {
    const config = { networkMode: 'local-network', ledger: { mspId: 'Host1MSP', channelName: 'identity-local' } } as const;
    const binding = { claims, did, sector, credential };
    await expect(verifyOrganizationRecipientLedger(binding, config)).resolves.toBe(true);
    await expect(verifyOrganizationRecipientLedger(binding, config)).resolves.toBe(false);
    expect(organizationRead).toHaveBeenCalledWith('Host1MSP', organizationId);
    expect(artifactRead).toHaveBeenCalledWith('Host1MSP', artifactId);
  } finally {
    organizationRead.mockRestore();
    artifactRead.mockRestore();
  }
});
