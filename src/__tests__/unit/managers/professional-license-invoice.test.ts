// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// The pilot checkout preserves the three existing professional seats and allocates one extra seat only after payment, including on replay. Its exact current controller authorizes the Offer and Order before provider lookup or receipt disclosure.
// A matched test Checkout can confirm one professional Offer repeatedly, with one seat allocation and byte-identical PDF and UBL in a valid FHIR projection. An exact payment receipt is separately attached and linked to the issued invoice without exposing the Checkout Session identifier. The issued UBL carries the trusted supplier and item identifiers and an exact unit price.
import { randomUUID } from 'node:crypto';
import { expect, it, jest } from '@jest/globals';
import { SchemaOrgIndividualProductClaim, SchemaOrgOfferClaim, SchemaOrgOrderClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import type { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE, EXAMPLE_SECTOR, EXAMPLE_TENANT_IDENTIFIER } from 'sos-data-utils-ts/gateway-flow-examples';
import { LICENSE_CATEGORY_PROFESSIONAL } from '../../../constants/domain';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { getEnvSectionId } from '../../../utils/section-env';
import { buildGatewayInvoiceBundle } from '../../../utils/invoice-bundle';
import { getTenantVaultId } from '../../../utils/tenant';

const sessionId = 'cs_test_professional_invoice';
const checkoutUrl = `https://checkout.stripe.com/c/pay/${sessionId}`;
const controllerDid = 'did:web:buyer.example.test:controller'
const otherDid = 'did:web:other.example.test:controller'
const createSession = jest.fn(async () => ({ url: checkoutUrl, livemode: false }))
const retrieveSession = jest.fn<() => Promise<object>>();
class StripeFixture {
  static Stripe = StripeFixture;
  checkout = { sessions: { create: createSession, retrieve: retrieveSession } };
}
jest.unstable_mockModule('stripe', () => ({ default: StripeFixture }));
const { HostingOfferOrderService } = await import('../../../managers/hosting/HostingOfferOrderService');

type ServiceDependencies = ConstructorParameters<typeof HostingOfferOrderService>;

it.each([
  { unitAmount: '0', amount: '0.00', currency: 'EUR', amountMinor: 0, quantity: 2, initialSeats: 0, paymentStatus: 'no_payment_required', local: false },
  { unitAmount: '125', amount: '2.50', currency: 'CAD', amountMinor: 250, quantity: 2, initialSeats: 0, paymentStatus: 'paid', local: false },
  { unitAmount: '125', amount: '1.25', currency: 'CAD', amountMinor: 125, quantity: 1, initialSeats: 3, paymentStatus: 'paid', local: false },
  { unitAmount: '125', amount: '1.25', currency: 'CAD', amountMinor: 125, quantity: 1, initialSeats: 3, paymentStatus: 'paid', local: true },
])('persists one professional invoice for a $currency $amount Checkout with $initialSeats existing seats (local: $local)', async ({
  unitAmount, amount, currency, amountMinor, quantity, initialSeats, paymentStatus, local = false,
}) => {
  const portal = local ? 'https://127.0.0.1:4443' : 'https://professional.example';
  const env = jest.replaceProperty(process, 'env', {
    ...process.env,
    NETWORK_MODE: local ? 'test' : 'test-network', DEPLOYMENT_ENV: local ? 'test' : 'staging',
    PAYMENT_ORCHESTRATION_MODE: 'portal-bff', PAYMENT_VERIFICATION_MODE: 'live',
    STRIPE_SECRET_KEY: 'sk_test_fixture', STRIPE_TEST_LICENSE_CHECKOUT_ENABLED: 'true',
    STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: `${portal}/en?stripe_checkout_session={CHECKOUT_SESSION_ID}`,
    STRIPE_TEST_LICENSE_PROFESSIONAL_CANCEL_URL: `${portal}/en`,
    STRIPE_TEST_LICENSE_PROFESSIONAL_UNIT_AMOUNT_MINOR: unitAmount,
    STRIPE_TEST_LICENSE_PROFESSIONAL_CURRENCY: currency,
  });
  try {
    const repository = new VaultMemRepository();
    const hostVault = 'host-collection';
    let currentControllers = [controllerDid];
    createSession.mockClear();
    retrieveSession.mockReset();
    const service = new HostingOfferOrderService(repository, {
      protectConfidentialData: async (doc: ConfidentialStorageDoc) => doc,
      unprotectConfidentialData: async (doc: ConfidentialStorageDoc) => doc.content,
    } as unknown as ServiceDependencies[1], {
      isTenantOperational: async () => true,
      getTenant: async () => ({didDocument: {controller: currentControllers}}),
    } as unknown as ServiceDependencies[2], {
      apiBaseUrl: 'https://gw.example.test', hostExternalDomain: 'gw.example.test',
      host: { jurisdiction: 'CA-BC' }, allowedPaymentMethods: [EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE],
    } as ServiceDependencies[3], { hostCollectionName: hostVault } as ServiceDependencies[4]);
    const tenantVault = getTenantVaultId(EXAMPLE_SECTOR, EXAMPLE_TENANT_IDENTIFIER);
    const licenseSection = getEnvSectionId('device-licenses');
    const sponsoredOrder = randomUUID();
    const initialLicenses = Array.from({ length: initialSeats }, (_, position): ConfidentialStorageDoc => {
      const seat: DeviceLicense = {
        id: randomUUID(), tenantId: EXAMPLE_TENANT_IDENTIFIER, orderId: sponsoredOrder,
        userClass: 'employee', userCategory: 'default', type: 'mobile',
        status: position === 2 ? 'available' : 'issued', plan: 'default',
        renewalCycle: '12m', reactivationEnabled: false, exp: Math.floor(Date.now() / 1000) + 86400,
      };
      return { id: seat.id, status: seat.status, sequence: 0, content: seat };
    });
    if (initialLicenses.length) await repository.put(tenantVault, initialLicenses, licenseSection);
    const seats = () => repository.getContainersInSection<ConfidentialStorageDoc>(tenantVault, licenseSection);
    const offerEntry = {
      type: 'License:Purchase', resource: { resourceType: 'Offer', meta: { claims: {
        '@context': 'org.schema',
        [SchemaOrgIndividualProductClaim.Category]: LICENSE_CATEGORY_PROFESSIONAL,
        [SchemaOrgOfferClaim.EligibleQuantityValue]: quantity,
      } } },
    };
    const createOffer = (iss: string) => service.processEmployeeLicenseOfferCreateEntry({
      tenantId: EXAMPLE_TENANT_IDENTIFIER, sector: EXAMPLE_SECTOR,
      content: {iss, aud: EXAMPLE_TENANT_IDENTIFIER, thid: 'invoice-offer', jti: randomUUID(),
        type: 'organization-license-offer', body: {data: [offerEntry]}},
    }, offerEntry);
    await expect(createOffer(otherDid)).rejects.toThrow(/current organization controller/i);
    expect(createSession).not.toHaveBeenCalled();
    const offer = await createOffer(controllerDid);
    const offerId = String(offer.resource?.meta?.claims?.[SchemaOrgOfferClaim.Identifier]);
    const session = {
      id: sessionId, livemode: false, mode: 'payment', status: 'complete',
      payment_status: paymentStatus, amount_total: amountMinor, currency: currency.toLowerCase(),
      client_reference_id: EXAMPLE_TENANT_IDENTIFIER, metadata: { offerId, quantity: String(quantity) },
    };
    const confirm = (actorDid = controllerDid, checkoutId = sessionId) =>
      service.processLicenseOrderEntry({
        [SchemaOrgOrderClaim.PaymentMethod]: EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE,
        [SchemaOrgOrderClaim.PartOfInvoice]: checkoutId,
      }, offerId, actorDid);
    await expect(confirm(otherDid)).rejects.toThrow(/current organization controller/i);
    expect(retrieveSession).not.toHaveBeenCalled();
    expect(await seats()).toHaveLength(initialSeats);
    retrieveSession.mockResolvedValueOnce({ ...session, status: 'open', payment_status: 'unpaid' });
    await expect(confirm()).rejects.toThrow(/did not match/);
    expect(await seats()).toHaveLength(initialSeats);

    retrieveSession.mockResolvedValueOnce({ ...session, client_reference_id: `${EXAMPLE_TENANT_IDENTIFIER}-other` });
    await expect(confirm()).rejects.toThrow(/did not match/);
    expect(await seats()).toHaveLength(initialSeats);

    retrieveSession.mockResolvedValueOnce({ ...session, amount_total: amountMinor + 1 });
    await expect(confirm()).rejects.toThrow(/did not match/);
    expect(await seats()).toHaveLength(initialSeats);

    // Reassign control while Stripe is returning its answer. The paid session may
    // still be recovered by the organization's current controller.
    retrieveSession.mockReset().mockImplementationOnce(async () => {
      currentControllers = [otherDid];
      return session;
    });
    await expect(confirm()).rejects.toThrow(/current organization controller/i);
    expect(await seats()).toHaveLength(initialSeats);
    currentControllers = [controllerDid];
    retrieveSession.mockResolvedValue(session);
    const [first, concurrent] = await Promise.all([confirm(), confirm()]);
    retrieveSession.mockClear().mockRejectedValue(new Error('Stripe is unavailable'));
    await expect(confirm(otherDid)).rejects.toThrow(/current organization controller/i);
    currentControllers = [otherDid];
    await expect(confirm()).rejects.toThrow(/current organization controller/i);
    currentControllers = [controllerDid];
    const repeated = await confirm();
    expect(retrieveSession).not.toHaveBeenCalled();
    await expect(confirm(controllerDid, 'cs_test_other_offer')).rejects.toThrow(/did not match/);
    expect(retrieveSession).not.toHaveBeenCalled();
    expect(first.response?.status).toBe('201');
    expect(concurrent.resource).toEqual(first.resource);
    expect(repeated.resource).toEqual(first.resource);
    const finalInventory = await seats();
    expect(finalInventory).toHaveLength(initialSeats + quantity);
    const sponsoredSeats = finalInventory.filter(seat => (seat.content as DeviceLicense).orderId === sponsoredOrder);
    expect(sponsoredSeats).toHaveLength(initialSeats);
    expect(sponsoredSeats).toEqual(expect.arrayContaining(initialLicenses));
    const communications = getEnvSectionId('communications');
    const records = await repository.listContainersInSection<ConfidentialStorageDoc>(hostVault, communications);
    expect(records).toHaveLength(2);
    const receiptRecord = records.find(record => record.content?.paymentReceipt);
    const receipt = receiptRecord?.content;

    const bundle = first.resource as { entry: { resource: { id: string; identifier?: { value: string }[]; content?: { attachment: { contentType: string; data: string } }[] } }[] };
    const resources = bundle.entry.map(entry => entry.resource);
    const attachments = resources.flatMap(resource => resource.content ?? []).map(content => content.attachment);
    const pdf = attachments.find(attachment => attachment.contentType === 'application/pdf');
    const xml = attachments.find(attachment => attachment.contentType === 'application/xml');
    expect(Buffer.from(pdf?.data ?? '', 'base64').toString('ascii', 0, 5)).toBe('%PDF-');
    const invoiceReference = resources[0].identifier?.[0]?.value;
    expect(invoiceReference).toEqual(expect.any(String));
    expect(invoiceReference).not.toBe(sessionId);
    expect(Buffer.from(xml?.data ?? '', 'base64').toString('utf8')).toContain(`<cbc:ID>${invoiceReference}</cbc:ID>`);
    expect(Buffer.from(xml?.data ?? '', 'base64').toString('utf8'))
      .toContain(`<cbc:PayableAmount currencyID="${currency}">${amount}</cbc:PayableAmount>`);
    const ubl = Buffer.from(xml?.data ?? '', 'base64').toString('utf8');
    expect(ubl).toContain('<cac:PartyIdentification><cbc:ID>did:web:gw.example.test</cbc:ID></cac:PartyIdentification>');
    expect(ubl).toContain(`<cac:SellersItemIdentification><cbc:ID>${LICENSE_CATEGORY_PROFESSIONAL}</cbc:ID></cac:SellersItemIdentification>`);
    expect(ubl).toContain(`<cac:Price><cbc:PriceAmount currencyID="${currency}">${(Number(unitAmount) / 100).toFixed(2)}</cbc:PriceAmount></cac:Price>`);
    expect(receipt).toMatchObject({
      claims: {[SchemaOrgOrderClaim.PartOfInvoice]: invoiceReference},
      paymentReceipt: {paymentMethod: EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE, checkoutSessionId: sessionId, amountTotalMinor: amountMinor, currency},
    });
    const receiptDocument = resources.find(resource => resource.identifier?.[0]?.value?.endsWith('-payment-receipt'));
    const receiptAttachment = receiptDocument?.content?.[0]?.attachment;
    expect(receiptAttachment?.contentType).toBe('application/json');
    const receiptJson = Buffer.from(receiptAttachment?.data ?? '', 'base64').toString('utf8');
    expect(JSON.parse(receiptJson)).toMatchObject({
      receiptReference: receiptDocument?.identifier?.[0]?.value,
      invoiceReference,
      amountTotalMinor: amountMinor,
      currency,
      environment: 'sandbox',
      paymentStatus: amountMinor ? 'paid' : 'no-payment-required',
    });
    expect(receiptJson).not.toContain(sessionId);
    expect(resources.map(resource => resource.id)).toEqual(resources.map(() => expect.stringMatching(/^[A-Za-z0-9.-]{1,64}$/)));

    if (amountMinor > 0) return;
    retrieveSession.mockResolvedValue(session);
    const historicalClaims = { ...first.resource?.meta?.claims, [SchemaOrgOrderClaim.PartOfInvoice]: sessionId };
    const historicalBundle = await buildGatewayInvoiceBundle({
      invoiceId: sessionId, subjectReference: `urn:tenant:${EXAMPLE_TENANT_IDENTIFIER}`,
      issuedAt: '2026-01-21T00:00:00Z', amount: '0.00', currency: 'EUR', quantity,
    });
    await repository.put(hostVault, [{ ...receiptRecord!, content: { claims: historicalClaims, invoiceBundle: historicalBundle } }], communications);
    expect((await confirm()).resource).toEqual({ ...historicalBundle, meta: { claims: historicalClaims } });
    expect(await seats()).toHaveLength(initialSeats + quantity);
  } finally {
    env.restore();
  }
});
