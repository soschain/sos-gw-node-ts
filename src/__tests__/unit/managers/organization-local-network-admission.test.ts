// Flow contract: the authenticated Local Network controller's application proof
// must be verified by ICA and approved by the host before any Offer is stored.
import { createHash } from 'node:crypto';
import { describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOfferClaim, SchemaOrgOrganizationClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as SAFE } from 'sos-data-utils-ts/repository-privacy';
import type { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { processOrganizationVerificationTransaction } from '../../../managers/hosting/process-organization-verification';

const keyThumbprint = `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${createHash('sha256').update('reviewed controller fixture').digest('base64url')}`;
const actorDid = `${SAFE.didWeb}:controller`;
const hostDid = `did:web:${SAFE.domain}`;
const applicationProof = { applicationId: 'admission-example', pdfSha256: 'a'.repeat(64) };
const claims = {
  [SchemaOrgOrganizationClaim.IdentifierValue]: SAFE.organizationBusinessNumber,
  [SchemaOrgOrganizationClaim.IdentifierType]: SAFE.organizationIdentifierType,
  [SchemaOrgOrganizationClaim.AddressCountry]: SAFE.countryIso2,
  [SchemaOrgOrganizationClaim.AddressRegion]: 'CA-BC',
  [SchemaOrgServiceClaim.Category]: 'health-care',
};
const offerId = 'urn:example:offer';

function fixture() {
  const job = {
    tenantId: 'host', action: 'Organization/_transaction', sector: 'local-network',
    organizationAdmissionTransport: { actorDid, controllerKeyThumbprint: keyThumbprint },
    content: {
      iss: actorDid, aud: hostDid, jti: 'admission-message', thid: 'admission-transaction', type: 'application/api+json',
      body: { data: [{ resource: {
        controller: { did: actorDid }, meta: { claims }, verification: { resourceType: 'contract', applicationProof },
      } }] },
    },
  } satisfies Partial<JobRequest> & { organizationAdmissionTransport: { actorDid: string; controllerKeyThumbprint: string } };
  const evidence = { network: 'local-network', admissionBinding: { hostDid, applicationId: applicationProof.applicationId, controllerKeyThumbprint: keyThumbprint } };
  const verifyIcaAdmission = jest.fn<(_input: unknown) => Promise<unknown>>(async () => evidence);
  const authorizeNewOffer = jest.fn<(_input: unknown) => Promise<unknown>>(async () => undefined);
  const createPendingTenantRegistrationFromClaims = jest.fn(async (_input: unknown) => ({ ...claims, [SchemaOrgOfferClaim.Identifier]: offerId }));
  const forwardOrganizationVerificationTransactionToIca = jest.fn(async () => ({}));
  const deps = {
    job: job as unknown as JobRequest, issuerDid: hostDid,
    config: { sectorsAllowed: [], namespace: 'example', networkMode: 'local-network', securityMode: 'strict' },
    normalizeClaims: (value: ClaimsRecord) => value,
    createPendingTenantRegistrationFromClaims,
    createOrganizationIssueClaimsFromClaims: jest.fn(async () => claims),
    forwardOrganizationVerificationTransactionToIca,
    extractCredentialResourcesFromIcaPayload: jest.fn(() => []),
    verifyIcaAdmission, authorizeNewOffer,
  } as Parameters<typeof processOrganizationVerificationTransaction>[0];
  return { deps, job, evidence, verifyIcaAdmission, authorizeNewOffer, createPendingTenantRegistrationFromClaims, forwardOrganizationVerificationTransactionToIca };
}

describe('Local Network organization admission', () => {
  it('passes only the host-authorized donation grant to new offer creation', async () => {
    const { deps, authorizeNewOffer, createPendingTenantRegistrationFromClaims } = fixture();
    const grant = { donationPilotEligibility: 'donor-association', reference: 'urn:example:admission-decision' };
    authorizeNewOffer.mockResolvedValueOnce(grant);
    await processOrganizationVerificationTransaction(deps);
    expect(createPendingTenantRegistrationFromClaims).toHaveBeenCalledWith(expect.objectContaining({ donationPilotApproval: grant }));
  });

  it('binds ICA and the host decision to the verified controller before storing the Offer', async () => {
    const { deps, evidence, verifyIcaAdmission, authorizeNewOffer, createPendingTenantRegistrationFromClaims, forwardOrganizationVerificationTransactionToIca } = fixture();
    authorizeNewOffer.mockImplementation(async () => {
      expect(verifyIcaAdmission).toHaveBeenCalledTimes(1);
      expect(createPendingTenantRegistrationFromClaims).not.toHaveBeenCalled();
    });
    const response = await processOrganizationVerificationTransaction(deps);
    expect(verifyIcaAdmission).toHaveBeenCalledWith(expect.objectContaining({
      hostDid, network: 'local-network', controllerDid: actorDid, controllerKeyThumbprint: keyThumbprint, applicationProof,
    }));
    expect(authorizeNewOffer).toHaveBeenCalledWith(expect.objectContaining({
      network: 'local-network', controllerDid: actorDid, controllerKeyThumbprint: keyThumbprint,
      applicationProof, evidence, evidenceSource: 'ica',
    }));
    expect(forwardOrganizationVerificationTransactionToIca).not.toHaveBeenCalled();
    expect(response.body.data[0]?.resource).toMatchObject({ verificationResponse: { mode: 'ica-local-network' }, next: { acceptedOffer: { identifier: offerId } } });
    expect(response.body.data[0]?.resource).not.toHaveProperty('icaResponse');
  });

  it('rejects an application without server-authored transport provenance', async () => {
    const { deps, job, verifyIcaAdmission, authorizeNewOffer, createPendingTenantRegistrationFromClaims, forwardOrganizationVerificationTransactionToIca } = fixture();
    const { organizationAdmissionTransport: _transport, ...untrusted } = job;
    await expect(processOrganizationVerificationTransaction({ ...deps, job: untrusted as unknown as JobRequest })).rejects.toThrow('verified controller');
    expect(verifyIcaAdmission).not.toHaveBeenCalled();
    expect(authorizeNewOffer).not.toHaveBeenCalled();
    expect(createPendingTenantRegistrationFromClaims).not.toHaveBeenCalled();
    expect(forwardOrganizationVerificationTransactionToIca).not.toHaveBeenCalled();
  });

  it('creates no Offer when the provider withholds evidence or the host withholds approval', async () => {
    const { deps, verifyIcaAdmission, authorizeNewOffer, createPendingTenantRegistrationFromClaims, forwardOrganizationVerificationTransactionToIca } = fixture();
    verifyIcaAdmission.mockResolvedValueOnce(undefined);
    await expect(processOrganizationVerificationTransaction(deps)).rejects.toThrow('admission evidence');
    expect(authorizeNewOffer).not.toHaveBeenCalled();
    authorizeNewOffer.mockRejectedValueOnce(new Error('Host approval withheld'));
    await expect(processOrganizationVerificationTransaction(deps)).rejects.toThrow('Host approval withheld');
    expect(createPendingTenantRegistrationFromClaims).not.toHaveBeenCalled();
    expect(forwardOrganizationVerificationTransactionToIca).not.toHaveBeenCalled();
  });
});
