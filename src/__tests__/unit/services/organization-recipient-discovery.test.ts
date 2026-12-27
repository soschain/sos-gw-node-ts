// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// An exact public DID and sector only resolve after current credential and sector-ledger checks.
import { describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim as Organization, SchemaOrgServiceClaim as Service } from 'antifraud-data-utils-ts/schema-org-claims';
import { MultichannelPermissionRecipientSectors as Sectors } from 'sos-data-utils-ts/multichannel-permission-forms';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { verifyHostOrganizationCredential } from '../../../services/verify-host-organization-credential';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { resolveOrganizationRecipient } from '../../../services/organization-recipient-discovery';

const domain = safe.domain;
const sector = Sectors.HealthCare;
const did = `did:web:${domain}`;
const claims = {
  [Organization.LegalName]: domain,
  [Organization.IdentifierType]: 'TAX',
  [Organization.IdentifierValue]: safe.organizationBusinessNumber,
  [Organization.AddressCountry]: safe.countryIso2,
  [Service.Category]: sector,
};
const credential: { id: string; issuer: string; credentialSubject: { id: string; url: string; identifier: { value: string } } } = {
  id: safe.resourceUuid,
  issuer: safe.didWeb,
  credentialSubject: { id: did, url: safe.httpsBaseUrl, identifier: { value: safe.organizationBusinessNumber } },
};
const registration: {didDocument:{id:string;alsoKnownAs?:string[]}; claims:Record<string,string>; governanceVc:typeof credential; meta?:{tenantAuthorization:{status:string}}} = { didDocument: { id: did }, claims, governanceVc: credential };

describe('organization recipient discovery', () => {
  function dependencies() {
    return {
      hostDid: String(safe.didWeb),
      findRegistrations: jest.fn(async (_did: string, _sector: string) => [registration]),
      verifyCredential: jest.fn(async (_value: unknown) => true),
      verifyLedgerBinding: jest.fn(async (_value: unknown) => true),
    };
  }

  it('returns only the legal name, DID and sector after both trust checks', async () => {
    const deps = dependencies();
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toEqual({
      domain, sector, organizationDid: did, legalName: domain,
    });
    expect(deps.findRegistrations).toHaveBeenCalledWith(did, sector);
    expect(deps.verifyCredential).toHaveBeenCalledWith(credential);
    expect(deps.verifyLedgerBinding).toHaveBeenCalledWith({ claims, did, sector, credential });
  });

  it('does not trust an alias, a different sector or inactive registration', async () => {
    const deps = dependencies();
    deps.findRegistrations.mockResolvedValueOnce([
      { ...registration, didDocument: { id: safe.didWeb, alsoKnownAs: [did] } },
      { ...registration, claims: { ...claims, [Service.Category]: Sectors.AnimalCare } },
      { ...registration, meta: { tenantAuthorization: { status: 'revoked' } } },
    ]);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toBeNull();
    expect(deps.verifyCredential).not.toHaveBeenCalled();
    expect(deps.verifyLedgerBinding).not.toHaveBeenCalled();
  });

  it('accepts a hosted DID only when the exact website is asserted in an independently issued credential', async () => {
    const deps = dependencies();
    const hostedDid = safe.didWeb;
    const hostedCredential = { ...credential, issuer: `${safe.didWeb}:authority`, credentialSubject: { ...credential.credentialSubject, id: hostedDid } };
    const hosted = { ...registration, didDocument: { id: hostedDid }, governanceVc: hostedCredential };
    deps.hostDid = `${safe.didWeb}:host`;
    deps.findRegistrations.mockResolvedValueOnce([hosted]);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toMatchObject({ organizationDid: hostedDid });
    deps.findRegistrations.mockResolvedValueOnce([{ ...hosted, governanceVc: {
      ...hostedCredential, issuer: deps.hostDid,
    } }]);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toBeNull();
  });

  it('fails closed for ambiguity, invalid credential or inactive ledger binding', async () => {
    const deps = dependencies();
    deps.findRegistrations.mockResolvedValueOnce([registration, registration]);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toBeNull();
    deps.verifyCredential.mockResolvedValueOnce(false);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toBeNull();
    expect(deps.verifyLedgerBinding).not.toHaveBeenCalled();
    deps.verifyLedgerBinding.mockResolvedValueOnce(false);
    await expect(resolveOrganizationRecipient({ domain, sector }, deps)).resolves.toBeNull();
  });

  it('does not query the registry for an empty domain or an unknown sector', async () => {
    const deps = dependencies();
    await expect(resolveOrganizationRecipient({ domain: '', sector }, deps)).rejects.toThrow(TypeError);
    await expect(resolveOrganizationRecipient({ domain, sector: 'unregistered' }, deps)).rejects.toThrow(TypeError);
    expect(deps.findRegistrations).not.toHaveBeenCalled();
  });
});

it('validates real ML-DSA-65 host proof bytes and rejects changes to the credential', async () => {
  const cryptography = new CryptographyService(new AdapterCryptoSdkNode());
  const key = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65');
  const unsigned = { ...credential, validFrom: new Date(Date.now() - 60_000).toISOString() };
  const signed = await cryptography.signDataJws(unsigned, { alg: key.publicJWKey.alg, kid: key.publicJWKey.kid }, key.secretKeyBytes);
  const signedCredential = { ...unsigned, proof: [{
    proofPurpose: 'assertionMethod',
    verificationMethod: `${unsigned.issuer}#${key.publicJWKey.kid}`,
    jws: `${signed.protected}..${signed.signature}`,
  }] };
  const jwks = { keys: [{ ...key.publicJWKey, use: 'sig' }] };
  await expect(verifyHostOrganizationCredential(signedCredential, unsigned.issuer, jwks, cryptography)).resolves.toBe(true);
  const modified = { ...signedCredential, id: safe.didWeb };
  await expect(verifyHostOrganizationCredential(modified, unsigned.issuer, jwks, cryptography)).rejects.toThrow();
});

it('uses the exact current signed sector registration as the binding in isolated loopback memory', async () => {
  const { createOrganizationRecipientBindingVerifier } = await import('../../../services/verify-organization-recipient-ledger');
  const findRegistrations = jest.fn(async (_did: string, _sector: string) => [registration]);
  const config = { networkMode: 'test', securityMode: 'demo', nodeEnv: 'test', dbProvider: 'mem', apiBaseUrl: 'http://127.0.0.1:3299' } as const;
  const verifyBinding = createOrganizationRecipientBindingVerifier(config, findRegistrations);
  const binding = { claims, did, sector, credential };
  await expect(verifyBinding(binding)).resolves.toBe(true);
  expect(findRegistrations).toHaveBeenCalledWith(did, sector);
  findRegistrations.mockResolvedValueOnce([{ ...registration, meta: { tenantAuthorization: { status: 'revoked' } } }]);
  await expect(verifyBinding(binding)).resolves.toBe(false);
  findRegistrations.mockResolvedValueOnce([{ ...registration, governanceVc: { ...credential, id: safe.organizationBusinessNumber } }]);
  await expect(verifyBinding(binding)).resolves.toBe(false);
  findRegistrations.mockResolvedValueOnce([registration, registration]);
  await expect(verifyBinding(binding)).resolves.toBe(false);
  const remote = createOrganizationRecipientBindingVerifier({ ...config, apiBaseUrl: safe.httpsBaseUrl }, findRegistrations);
  await expect(remote(binding)).rejects.toThrow('ledger is unavailable');
  expect(findRegistrations).toHaveBeenCalledTimes(4);
});
