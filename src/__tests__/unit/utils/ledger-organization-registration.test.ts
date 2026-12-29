// Flow contract: reuse a semantically identical signed organization credential on retry and route a hosting organization by its approved legal jurisdiction, independently of its service coverage.
import { describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim as Organization } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { ManageAssetOrganization } from '../../../blockchain/fabric/v3/manageAssetOrganization';
import { isSameOrganizationCredentialIdentity, registerOrganizationOnLedger } from '../../../utils/ledger-organization-registration';

describe('organization ledger credential retry identity', () => {
  // Detached JWS authenticates both payloads; envelope renewal is not a new
  // veterinary organization when the signed legal identity is unchanged.
  it('accepts envelope renewal but rejects a changed subject', () => {
    const stable = {
      type: ['VerifiableCredential', 'LegalPerson'],
      issuer: 'did:web:gw-vet.connecthealth.ca',
      credentialSubject: { id: 'did:web:clinic.example', legalName: 'Example Veterinary Clinic' },
    };
    expect(isSameOrganizationCredentialIdentity(
      { ...stable, id: 'urn:uuid:first', validFrom: '2026-01-01', proof: { jws: 'first' } },
      { ...stable, id: 'urn:uuid:retry', validFrom: '2026-01-02', proof: { jws: 'retry' } },
    )).toBe(true);
    expect(isSameOrganizationCredentialIdentity(stable, {
      ...stable,
      credentialSubject: { ...stable.credentialSubject, legalName: 'Different Clinic' },
    })).toBe(false);
  });
});

it('writes the approved host legal registration to its jurisdiction even with worldwide service coverage', async () => {
  const routes = jest.replaceProperty(process, 'env', {
    ...process.env,
    LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON: '{"CA":"na","JP":"apac"}',
  });
  const ensure = jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization')
    .mockResolvedValue({ created: true, asset: {} });
  const input = {
    ledgerConfig: { mspId: 'Host1MSP', channelName: 'identity-eu' },
    hostJurisdiction: '001',
    jurisdiction: '001',
    role: 'host',
    sector: 'system',
    namespace: 'test',
    hostExternalDomain: 'gateway.example.test',
    orgId: safe.organizationBusinessNumber,
    logger: { debug() {}, info() {}, warn() {}, error() {} },
    organization: { type: 'Organization', id: safe.resourceUuid, meta: { claims: { [Organization.AddressCountry]: 'JP' } } },
    config: { claims: {
      [Organization.AddressCountry]: 'CA',
      [Organization.AddressRegion]: 'CA-BC',
      [Organization.IdentifierType]: 'TAX',
      [Organization.IdentifierValue]: safe.organizationBusinessNumber,
    }, governanceVc: { id: safe.resourceUuid } },
  } as unknown as Parameters<typeof registerOrganizationOnLedger>[0];
  try {
    await registerOrganizationOnLedger(input);
    expect(ensure.mock.instances[0]).toHaveProperty('channel', 'identity-na');
    await expect(registerOrganizationOnLedger({
      ...input, config: { ...input.config, claims: {} },
    })).rejects.toThrow('Organization identity requires a verified jurisdiction.');
    expect(ensure).toHaveBeenCalledTimes(1);
  } finally {
    ensure.mockRestore();
    routes.restore();
  }
});
