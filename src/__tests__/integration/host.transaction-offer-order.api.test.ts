// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Verified donor associations and donation centres receive three complimentary
// professional seats only with an explicit host pilot grant. Their legal
// representative and controller occupy distinct seats with one shared contact.
import { afterAll, afterEach, beforeAll, describe, expect, it, jest } from '@jest/globals';
import type { StoryHarness } from './helpers/story-flow';
import { installIcaVerifyFetchMock, pollJsonBody, startStoryServer, stopStoryServer } from './helpers/story-flow';
import { invokeExpress } from './helpers/invokeExpress';
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import type { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { getEnvSectionId } from '../../utils/section-env';
import { getTenantVaultId, resolveOrganizationRouteJurisdiction } from '../../utils/tenant';
import {
  HOST_ORDER_REQUIRED_INPUT_DISPLAY_CLAIMS,
  HOST_TRANSACTION_REQUIRED_INPUT_CLAIMS,
} from '../../managers/hosting/hosting-claim-contracts';
import {
  ORGANIZATION_ORDER_REQUEST,
  ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST,
} from '../data/example-payloads';

describe('approved blood donation pilot Offer and Order', () => {
  it.each([
    { scenario: 'verified donation centre with a shared email', eligibility: 'donation-centre', contactKind: 'email' },
    { scenario: 'verified donor association with a shared phone', eligibility: 'donor-association', contactKind: 'phone' },
    { scenario: 'verified organization without a pilot grant', eligibility: undefined, contactKind: 'phone' },
    { scenario: 'donation centre interrupted during seat persistence', eligibility: 'donation-centre', contactKind: 'email', failure: 'device-licenses' },
    { scenario: 'donor association interrupted before final confirmation', eligibility: 'donor-association', contactKind: 'phone', failure: 'communications' },
  ] as const)('honors exact pilot seat eligibility for a $scenario', async (scenario) => {
    const { eligibility, contactKind, failure } = scenario;
    const transaction = structuredClone(ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST) as any;
    transaction.thid = 'donation-pilot-transaction';
    transaction.jti = 'donation-pilot-application';
    const entry = transaction.body.data[0];
    const applicant = contactKind === 'phone' ? REPOSITORY_SAFE_EXAMPLES.phoneE164 : REPOSITORY_SAFE_EXAMPLES.individualEmail;
    const applicantClaim = contactKind === 'phone' ? SchemaOrgPersonClaim.Telephone : SchemaOrgPersonClaim.Email;
    const claims = {
      ...entry.resource.meta.claims,
      [SchemaOrgOrganizationClaim.NumberOfEmployees]: 51,
      [applicantClaim]: applicant,
      [SchemaOrgPersonClaim.OccupationIdentifierValue]: 'RESPRSN',
    };
    if (contactKind === 'phone') delete claims[SchemaOrgPersonClaim.Email];
    const contact = contactKind === 'phone' ? { telephone: applicant } : { email: applicant };
    entry.resource.controller = { ...entry.resource.controller, ...contact };
    entry.resource.legalRepresentativePayload = contact;
    entry.resource.meta.claims = claims;
    delete entry.meta;

    const configured = jest.replaceProperty(process, 'env', {
      ...process.env,
      HOST_ADMISSION_DECISION_URL: 'https://decision.example.test/check',
      HOST_ADMISSION_DECISION_TOKEN: 'test-authorizer-bearer',
    });
    const originalFetch = global.fetch;
    global.fetch = jest.fn<typeof fetch>(async (url, init) => {
      if (String(url) === 'https://decision.example.test/check') {
        const { binding, evidence } = JSON.parse(String(init?.body));
        expect(evidence.applicationId).toBe(transaction.jti);
        return Response.json({
          binding, decision: 'approved', reference: 'urn:example:donation-admission',
          ...(eligibility ? { donationPilotEligibility: eligibility } : {}),
        });
      }
      if (new URL(String(url)).origin === 'https://ica.example.com') {
        return Response.json({
          network: 'test', jurisdiction: resolveOrganizationRouteJurisdiction(claims),
          sector: claims[SchemaOrgServiceClaim.Category],
          admissionBinding: { hostDid: 'did:web:host.example.com', applicationId: transaction.jti },
          checks: ['legal-identifier-match', 'official-registry-active'],
          proof: { reference: 'urn:example:donation-ica-evidence' },
        });
      }
      throw new Error('Unexpected external request during donation admission');
    });

    let pilot: StoryHarness | undefined;
    try {
      pilot = await startStoryServer();
      const { app, queueAdapter, vaultRepository } = pilot;
      const base = '/host/cds-es/v1/test/registry/org.schema';
      const submit = async (path: string, body: any) => {
        const posted = await invokeExpress(app, {
          method: 'POST', url: base + path, headers: { 'content-type': 'application/json' }, body,
        });
        expect(posted.status).toBe(202);
        await queueAdapter.waitForEmptyQueue();
        const result = await pollJsonBody(app, posted.headers.location, body.thid);
        expect(result.status).toBe(200);
        return result.body.data[0];
      };
      const offer = await submit('/Organization/_transaction', transaction);
      expect(offer.response).toMatchObject({ status: '200' });
      if (!eligibility) {
        expect(offer.resource.meta.claims[SchemaOrgOfferClaim.EligibleQuantityValue]).toBe(51);
        expect(Number(offer.resource.meta.claims[SchemaOrgOfferClaim.Price])).toBeGreaterThan(0);
        return;
      }
      expect(offer.resource.meta.claims).toMatchObject({
        [SchemaOrgOrganizationClaim.NumberOfEmployees]: 51,
        [SchemaOrgOfferClaim.EligibleQuantityValue]: 3,
        [SchemaOrgOfferClaim.Price]: '0.00',
      });
      const offerId = offer.resource.meta.claims[SchemaOrgOfferClaim.Identifier];
      const order = structuredClone(ORGANIZATION_ORDER_REQUEST) as any;
      order.thid = 'donation-pilot-order';
      order.jti = 'donation-pilot-order';
      order.body.data[0].resource = { meta: { claims: {
        '@context': 'org.schema', [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId,
      } } };
      const tenantVaultId = getTenantVaultId(
        offer.resource.meta.claims[SchemaOrgServiceClaim.Category],
        offer.resource.meta.claims[SchemaOrgOrganizationClaim.AlternateName],
      );
      const readSeats = async () => (await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(
        tenantVaultId, getEnvSectionId('device-licenses'),
      )).map(document => document.content as DeviceLicense);
      let previouslyAllocated: DeviceLicense[] = [];
      if (failure) {
        const section = getEnvSectionId(failure);
        const put = vaultRepository.put.bind(vaultRepository);
        const transact = vaultRepository.transactVaultDocuments.bind(vaultRepository);
        const fail = new Error('Synthetic repository outage before durable write');
        const putOutage = jest.spyOn(vaultRepository, 'put').mockImplementation(async (vault, records, targetSection) => {
          if (targetSection === section) throw fail;
          return put(vault, records, targetSection);
        });
        const transactionOutage = jest.spyOn(vaultRepository, 'transactVaultDocuments').mockImplementation(
          async (vault, addresses, apply) => {
            if (addresses.some(address => address.sectionId === section)) throw fail;
            return transact(vault, addresses, apply);
          },
        );
        try {
          const interrupted = await submit('/Order/_batch', { ...order, thid: 'donation-pilot-interrupted', jti: 'donation-pilot-interrupted' });
          expect(interrupted.response.status).toBe('500');
          const pending = await vaultRepository.get<ConfidentialStorageDoc>('host', tenantVaultId, getEnvSectionId('tenants'));
          expect(pending?.status).toBe('pending');
          previouslyAllocated = await readSeats();
          expect(previouslyAllocated).toHaveLength(failure === 'device-licenses' ? 0 : 3);
        } finally {
          putOutage.mockRestore();
          transactionOutage.mockRestore();
        }
      }
      expect((await submit('/Order/_batch', order)).response.status).toBe('201');
      const seats = await readSeats();
      if (previouslyAllocated.length) expect(seats).toEqual(previouslyAllocated);
      expect(seats).toHaveLength(3);
      expect(seats.every(seat => seat.orderId === offerId && seat.userClass === 'employee')).toBe(true);
      expect(seats.filter(seat => seat.status === 'available')).toHaveLength(1);
      const issued = seats.filter(seat => seat.status === 'issued');
      expect(issued).toHaveLength(2);
      const contactField = contactKind === 'phone' ? 'issuedToPhone' : 'issuedToEmail';
      const otherContactField = contactKind === 'phone' ? 'issuedToEmail' : 'issuedToPhone';
      const representative = issued.find(seat => seat[contactField] === applicant);
      expect(representative?.activationCode).toBeTruthy();
      expect(representative?.[otherContactField]).toBeUndefined();
      const reserved = issued.find(seat => seat.issuedToRole === 'RESPRSN' && !seat.issuedToEmail && !seat.issuedToPhone);
      expect(reserved?.id).toBeTruthy();
      expect(reserved?.id).not.toBe(representative?.id);
      expect(new Set(seats.map(seat => seat.id)).size).toBe(3);

      const replay = { ...order, thid: 'donation-pilot-order-replay', jti: 'donation-pilot-order-replay' };
      expect((await submit('/Order/_batch', replay)).response.status).toBe('200');
      expect(await readSeats()).toEqual(seats);
    } finally {
      await stopStoryServer(pilot);
      global.fetch = originalFetch;
      configured.restore();
    }
  });
});

describe('Host transaction Offer/Order route story', () => {
  let harness: StoryHarness;
  let originalFetch: typeof global.fetch;

  beforeAll(async () => {
    originalFetch = installIcaVerifyFetchMock();
    harness = await startStoryServer();
  });

  afterEach(() => {
    (global.fetch as any).mockClear?.();
  });

  afterAll(async () => {
    global.fetch = originalFetch;
    await stopStoryServer(harness);
  });

  /**
   * Canonical host onboarding contract guard.
   *
   * This test proves the producer side of `_transaction-response` through the
   * canonical claim path first: `resource.meta.claims['org.schema.Offer.identifier']`.
   * The `resource.next` helper may exist, but it is not the source of truth.
   */
  it('submit _transaction, poll Offer, submit Order, and poll commercial confirmation', async () => {
    const transactionPayload = structuredClone(ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST) as any;
    transactionPayload.thid = 'host-transaction-story-thid';
    transactionPayload.jti = 'host-transaction-story-jti';
    transactionPayload.body.data[0].resource = transactionPayload.body.data[0].resource || {};
    transactionPayload.body.data[0].resource.meta = {
      claims: {
        ...(transactionPayload.body.data[0].resource?.meta?.claims || {}),
        [SchemaOrgPersonClaim.Email]: 'admin1@acme.org',
        'org.schema.Person.hasOccupation.identifier.value': 'RESPRSN',
      },
    };
    delete transactionPayload.body.data[0].meta;

    const transactionSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Organization/_transaction',
      headers: { 'content-type': 'application/json' },
      body: transactionPayload,
    });

    expect(transactionSubmit.status).toBe(202);
    expect(transactionSubmit.headers.location).toContain('/_transaction-response');

    await harness.queueAdapter.waitForEmptyQueue();

    const transactionPoll = await pollJsonBody(harness.app, transactionSubmit.headers.location, transactionPayload.thid);
    expect(transactionPoll.status).toBe(200);

    const transactionEntry = transactionPoll.body.data[0];
    const offerId = String(transactionEntry.resource?.meta?.claims?.[SchemaOrgOfferClaim.Identifier] || '');

    expect(transactionEntry.response.status).toBe('200');
    expect(transactionEntry.resource?.next?.action).toBe('Order/_batch');
    expect(transactionEntry.resource?.next?.acceptedOffer?.identifier).toBe(offerId);
    expect(offerId).toContain(':Offer:');

    const orderPayload = structuredClone(ORGANIZATION_ORDER_REQUEST) as any;
    orderPayload.thid = 'host-transaction-order-thid';
    orderPayload.jti = 'host-transaction-order-jti';
    orderPayload.body.data[0].resource = {
      meta: {
        claims: {
          '@context': 'org.schema',
          [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId,
          [SchemaOrgOrderClaim.PaymentMethod]: 'Stripe',
          [SchemaOrgOrderClaim.PartOfInvoice]: 'host-transaction-story-invoice',
        },
      },
    };

    const orderSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Order/_batch',
      headers: { 'content-type': 'application/json' },
      body: orderPayload,
    });

    expect(orderSubmit.status).toBe(202);
    expect(orderSubmit.headers.location).toContain('/_batch-response');

    await harness.queueAdapter.waitForEmptyQueue();

    const orderPoll = await pollJsonBody(harness.app, orderSubmit.headers.location, orderPayload.thid);
    expect(orderPoll.status).toBe(200);

    const orderEntry = orderPoll.body.data[0];
    expect(orderEntry.response.status).toBe('201');
    expect(orderEntry.resource?.meta?.claims?.[SchemaOrgOrderClaim.AcceptedOfferIdentifier]).toBe(offerId);
    expect(JSON.stringify(orderEntry.resource)).toContain(
      transactionPayload.body.data[0].resource.organization.did,
    );
  });

  /**
   * Consumer-side negative contract guard for the canonical host flow.
   *
   * If this ever stops failing with `400`, a missing Offer id from the producer
   * could be masked in staging/production instead of being surfaced clearly.
   */
  it('returns a required-field error when Order.acceptedOffer.identifier is missing', async () => {
    // Step 1: create a valid host Offer so the follow-up error can only come
    // from the missing Order claim, not from an unrelated onboarding failure.
    const transactionPayload = structuredClone(ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST) as any;
    transactionPayload.thid = 'host-transaction-missing-offer-thid';
    transactionPayload.jti = 'host-transaction-missing-offer-jti';
    transactionPayload.body.data[0].resource = transactionPayload.body.data[0].resource || {};
    transactionPayload.body.data[0].resource.meta = {
      claims: {
        ...(transactionPayload.body.data[0].resource?.meta?.claims || {}),
        [SchemaOrgPersonClaim.Email]: 'admin1@acme.org',
        'org.schema.Person.hasOccupation.identifier.value': 'RESPRSN',
      },
    };
    delete transactionPayload.body.data[0].meta;

    const transactionSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Organization/_transaction',
      headers: { 'content-type': 'application/json' },
      body: transactionPayload,
    });

    expect(transactionSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();
    await pollJsonBody(harness.app, transactionSubmit.headers.location, transactionPayload.thid);

    const orderPayload = structuredClone(ORGANIZATION_ORDER_REQUEST) as any;
    orderPayload.thid = 'host-transaction-missing-order-offer-thid';
    orderPayload.jti = 'host-transaction-missing-order-offer-jti';
    orderPayload.body.data[0].resource = {
      meta: {
        claims: {
          '@context': 'org.schema',
          [SchemaOrgOrderClaim.PaymentMethod]: 'Stripe',
          [SchemaOrgOrderClaim.PartOfInvoice]: 'host-transaction-missing-offer',
        },
      },
    };

    const orderSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Order/_batch',
      headers: { 'content-type': 'application/json' },
      body: orderPayload,
    });

    expect(orderSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();

    const orderPoll = await pollJsonBody(harness.app, orderSubmit.headers.location, orderPayload.thid);
    expect(orderPoll.status).toBe(200);

    // Step 2: poll the failed commercial response and assert the exact public
    // claim contract that callers must provide on Order.
    const errorEntry = orderPoll.body.data[0];
    expect(errorEntry.response.status).toBe('400');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain(
      `Missing required claim in Order: '${HOST_ORDER_REQUIRED_INPUT_DISPLAY_CLAIMS[0]}'`,
    );
  });

  it('returns a required-field error when _transaction omits Service.category', async () => {
    // Step 1: remove the host-required sector claim before submission.
    const transactionPayload = structuredClone(ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST) as any;
    transactionPayload.thid = 'host-transaction-missing-category-thid';
    transactionPayload.jti = 'host-transaction-missing-category-jti';
    transactionPayload.body.data[0].resource = transactionPayload.body.data[0].resource || {};
    const claims = transactionPayload.body.data[0].resource.meta?.claims || {};
    delete claims[HOST_TRANSACTION_REQUIRED_INPUT_CLAIMS[1]];
    transactionPayload.body.data[0].resource.meta = {
      claims: {
        ...claims,
        [SchemaOrgPersonClaim.Email]: 'admin1@acme.org',
        'org.schema.Person.hasOccupation.identifier.value': 'RESPRSN',
      },
    };
    delete transactionPayload.body.data[0].meta;

    const transactionSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Organization/_transaction',
      headers: { 'content-type': 'application/json' },
      body: transactionPayload,
    });

    expect(transactionSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();

    const transactionPoll = await pollJsonBody(harness.app, transactionSubmit.headers.location, transactionPayload.thid);
    expect(transactionPoll.status).toBe(200);

    // Step 2: assert that `_transaction` fails on the producer side before any
    // Offer is generated, using the canonical host-required input claim path.
    const errorEntry = transactionPoll.body.data[0];
    expect(errorEntry.response.status).toBe('400');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain(
      `Missing required claim: '${HOST_TRANSACTION_REQUIRED_INPUT_CLAIMS[1]}'`,
    );
  });
});
