// Flow contract: host Orders materialize offered seats only after verification. An authenticated actor outside the buyer organization receives no invoice and cannot trigger Stripe reconciliation.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { extractBundleSearchResources } from "sos-sdk-core-ts/gateway-response-reader";
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { EXAMPLE_LICENSE_PAYMENT_METHOD_INVOICE, EXAMPLE_LICENSE_PURCHASE_INPUT } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
import { getEnvSectionId } from '../../utils/section-env';
import { buildOfferOrderIndexedAttributes } from '../../utils/offer-order-read-model';
import { EXAMPLE_LICENSE_INVOICE_ID } from 'sos-data-utils-ts/gateway-flow-examples';
import type { StoryHarness } from './helpers/story-flow';
import {
  installBasicJsonFetchMock,
  onboardTenantViaActivateAndOrder,
  pollJsonBody,
  startStoryServer,
  stopStoryServer,
} from './helpers/story-flow';
import { invokeExpress } from './helpers/invokeExpress';
import { configureAuthenticatedTestActor, configureAuthenticatedTenantController } from './helpers/authenticated-test-actor';
import {
  ORGANIZATION_LICENSE_OFFER_REQUEST,
  ORGANIZATION_LICENSE_SEARCH_REQUEST,
  ORGANIZATION_ORDER_REQUEST,
} from '../data/example-payloads';

/**
 * HTTP route contract for buying professional seats. This intentionally starts
 * at `Offer/_create`; calling the License manager or ledger directly would not
 * prove the portal-facing route, queue and Order continuation.
 */
describe('Professional license Offer/Order route story', () => {
  let harness: StoryHarness;
  let tenantId: string;
  let originalFetch: typeof global.fetch;
  let authenticatedActor: Awaited<ReturnType<typeof configureAuthenticatedTestActor>>;

  beforeAll(async () => {
    originalFetch = installBasicJsonFetchMock();
    authenticatedActor = await configureAuthenticatedTestActor({actorDid:'did:web:controller.example.com'});
    harness = await startStoryServer();
    tenantId = await onboardTenantViaActivateAndOrder(harness.app, harness.queueAdapter, authenticatedActor.authorizationHeader);
    authenticatedActor = await configureAuthenticatedTenantController({app:harness.app,tenantId,jurisdiction:'es',sector:'health-care'});
  });

  afterAll(async () => {
    global.fetch = originalFetch;
    await stopStoryServer(harness);
  });

  it('creates no serials in Offer and materializes the requested seats only after verified Order', async () => {
    const inventoryUrl = `/${tenantId}/cds-es/v1/health-care/entity/org.schema/License/_search`;
    const inventoryPayload = structuredClone(ORGANIZATION_LICENSE_SEARCH_REQUEST) as any;
    inventoryPayload.jti = randomUUID();
    inventoryPayload.iss = authenticatedActor.actorDid;
    inventoryPayload.aud = tenantId;
    const inventoryBeforeSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: inventoryUrl,
      headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
      body: inventoryPayload,
    });
    expect(inventoryBeforeSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();
    const inventoryBeforePoll = await pollJsonBody(
      harness.app,
      inventoryBeforeSubmit.headers.location,
      inventoryPayload.thid,
    );
    const inventoryBefore = extractBundleSearchResources(inventoryBeforePoll.body).length;

    const offerPayload = structuredClone(ORGANIZATION_LICENSE_OFFER_REQUEST) as any;
    offerPayload.jti = randomUUID();
    offerPayload.iss = authenticatedActor.actorDid;
    offerPayload.aud = tenantId;
    const offerUrl = `/${tenantId}/cds-es/v1/health-care/entity/org.schema/Offer/_create`;

    const offerSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: offerUrl,
      headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
      body: offerPayload,
    });
    expect(offerSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();

    const offerPoll = await pollJsonBody(harness.app, offerSubmit.headers.location, offerPayload.thid);
    expect(offerPoll.status).toBe(200);
    const offerEntry = offerPoll.body.data[0];
    const offerClaims = offerEntry.resource?.meta?.claims;
    const offerId = String(offerClaims?.[SchemaOrgOfferClaim.Identifier] || '');
    expect(offerId).toBeTruthy();
    expect(offerClaims?.[SchemaOrgOfferClaim.EligibleQuantityValue])
      .toBe(EXAMPLE_LICENSE_PURCHASE_INPUT.quantity);
    expect(offerClaims?.[SchemaOrgOfferClaim.SerialNumber]).toBeUndefined();

    const orderPayload = structuredClone(ORGANIZATION_ORDER_REQUEST) as any;
    orderPayload.jti = randomUUID();
    orderPayload.iss = authenticatedActor.actorDid;
    orderPayload.aud = tenantId;
    orderPayload.body.data[0].resource.meta.claims = {
      ...orderPayload.body.data[0].resource.meta.claims,
      [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId,
      [SchemaOrgOrderClaim.PaymentMethod]: EXAMPLE_LICENSE_PAYMENT_METHOD_INVOICE,
      [SchemaOrgOrderClaim.PartOfInvoice]: EXAMPLE_LICENSE_INVOICE_ID,
    };

    const orderSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Order/_batch',
      headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
      body: orderPayload,
    });
    expect(orderSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();
    const orderPoll = await pollJsonBody(harness.app, orderSubmit.headers.location, orderPayload.thid);
    expect(orderPoll.status).toBe(200);
    expect(orderPoll.body.data[0].response.status).toBe('201');

    const inventoryAfterPayload = structuredClone(ORGANIZATION_LICENSE_SEARCH_REQUEST) as any;
    inventoryAfterPayload.jti = randomUUID();
    inventoryAfterPayload.iss = authenticatedActor.actorDid;
    inventoryAfterPayload.thid = `${inventoryPayload.thid}-after-order`;
    inventoryAfterPayload.aud = tenantId;
    const inventoryAfterSubmit = await invokeExpress(harness.app, {
      method: 'POST',
      url: inventoryUrl,
      headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
      body: inventoryAfterPayload,
    });
    expect(inventoryAfterSubmit.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();
    const inventoryAfterPoll = await pollJsonBody(
      harness.app,
      inventoryAfterSubmit.headers.location,
      inventoryAfterPayload.thid,
    );
    const inventoryAfter = extractBundleSearchResources(inventoryAfterPoll.body).length;
    expect(inventoryAfter - inventoryBefore).toBe(EXAMPLE_LICENSE_PURCHASE_INPUT.quantity);
  });
  it('rejects a foreign actor on the host-routed professional Sandbox Order before reconciliation', async () => {
    const offerId = randomUUID();
    const session = 'cs_test_professional_route_contract';
    const storedOffer = {
      [SchemaOrgOfferClaim.Identifier]: offerId,
      [SchemaOrgOfferClaim.Price]: '2.50',
      [SchemaOrgOfferClaim.PriceCurrency]: 'CAD',
      [SchemaOrgOfferClaim.Category]: 'health-care',
      [SchemaOrgOfferClaim.EligibleQuantityValue]: '2',
      [SchemaOrgOfferClaim.AcceptedPaymentMethod]: 'Stripe',
      [SchemaOrgOfferClaim.CheckoutPageUrlTemplate]: 'https://checkout.stripe.com/c/pay/' + session,
      [SchemaOrgOrganizationClaim.AlternateName]: tenantId,
    };
    await harness.vaultRepository.put(resolveHostPhysicalCollectionName(), [{
      id: randomUUID(), status: 'pending', sequence: 0, content: {claims: storedOffer},
      indexed: {attributes: buildOfferOrderIndexedAttributes(storedOffer), hmac: {id: 'urn:unsupported', type: 'Sha256HmacKey2019'}},
    }], getEnvSectionId('communications'));

    const foreign = await configureAuthenticatedTestActor({actorDid: 'did:web:foreign-buyer.example:controller'});
    const payload = structuredClone(ORGANIZATION_ORDER_REQUEST) as any;
    payload.jti = payload.thid = randomUUID();
    payload.iss = foreign.actorDid;
    payload.aud = tenantId;
    payload.body.data[0].resource.meta.claims = {
      ...payload.body.data[0].resource.meta.claims,
      [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId,
      [SchemaOrgOrderClaim.PaymentMethod]: 'Stripe',
      [SchemaOrgOrderClaim.PartOfInvoice]: session,
    };
    const response = await invokeExpress(harness.app, {
      method: 'POST',
      url: '/host/cds-es/v1/test/registry/org.schema/Order/_batch',
      headers: {'content-type': 'application/json', authorization: foreign.authorizationHeader},
      body: payload,
    });
    expect(response.status).toBe(202);
    await harness.queueAdapter.waitForEmptyQueue();
    const poll = await pollJsonBody(harness.app, response.headers.location, payload.thid);
    expect(poll.status).toBe(200);
    expect(poll.body.data[0].response.status).toBe('403');
    expect(JSON.stringify(poll.body.data[0])).toMatch(/current organization controller/i);
    expect(JSON.stringify(poll.body.data[0])).not.toContain(session);
  });

});
