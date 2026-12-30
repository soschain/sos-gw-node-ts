// Flow contract: accept a completed Stripe sandbox session for one exact zero-EUR tenant Offer.
// A pending or mismatched session grants no authority to allocate seats.
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim } from 'antifraud-data-utils-ts/schema-org-claims';

const retrieve = jest.fn<(id: string) => Promise<object>>();
jest.unstable_mockModule('stripe', () => ({
  default: class {
    checkout = { sessions: { retrieve } };
  },
}));
const { verifyOrderPaymentConfirmation } = await import('../../../utils/payment-confirmation');

const session = {
  id: 'cs_test_zero_offer',
  livemode: false,
  mode: 'payment',
  status: 'complete',
  payment_status: 'no_payment_required',
  amount_total: 0,
  currency: 'eur',
  client_reference_id: 'test-tenant',
  metadata: { offerId: 'test-offer', quantity: '2' },
};
const order = {
  tenantId: 'test-tenant',
  offerClaims: {
    [SchemaOrgOfferClaim.Identifier]: 'test-offer',
    [SchemaOrgOfferClaim.Price]: '0',
    [SchemaOrgOfferClaim.PriceCurrency]: 'EUR',
    [SchemaOrgOfferClaim.AcceptedPaymentMethod]: 'Stripe',
    [SchemaOrgOfferClaim.CheckoutPageUrlTemplate]: 'https://checkout.stripe.com/c/pay/cs_test_zero_offer',
    [SchemaOrgOfferClaim.EligibleQuantityValue]: '2',
  },
  orderClaims: {
    [SchemaOrgOrderClaim.PaymentMethod]: 'Stripe',
    [SchemaOrgOrderClaim.PartOfInvoice]: session.id,
  },
};

describe('Stripe zero-EUR checkout', () => {
  const saved = { ...process.env };
  beforeEach(() => {
    process.env = {
      ...saved, STRIPE_SECRET_KEY: 'sk_test_local_fixture',
      PAYMENT_ORCHESTRATION_MODE: 'portal-bff', PAYMENT_VERIFICATION_MODE: 'live',
      NETWORK_MODE: 'test-network', DEPLOYMENT_ENV: 'staging',
    };
    retrieve.mockReset().mockResolvedValue(session);
  });
  afterEach(() => { process.env = saved; });

  it('accepts a completed no-cost session bound to the tenant and offer', async () => {
    await expect(verifyOrderPaymentConfirmation(order)).resolves.toMatchObject({
      verified: true, invoiceId: session.id, sandboxCheckoutSessionId: session.id,
    });
    expect(retrieve).toHaveBeenCalledWith(session.id);
  });

  it('checks exact paid sandbox evidence in the opted-in local test runtime', async () => {
    process.env.NETWORK_MODE = 'local-network';
    process.env.DEPLOYMENT_ENV = 'test';
    process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED = 'true';
    const paid = {...order, offerClaims: {...order.offerClaims,
      [SchemaOrgOfferClaim.Price]: '2.50', [SchemaOrgOfferClaim.PriceCurrency]: 'CAD',
    }};
    retrieve.mockResolvedValue({...session, amount_total: 250, currency: 'cad', payment_status: 'paid'});
    await expect(verifyOrderPaymentConfirmation(paid)).resolves.toMatchObject({
      sandboxCheckoutSessionId: session.id, sandboxCheckoutPayment: {amountTotalMinor: 250, currency: 'CAD'},
    });
    delete process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED;
    await expect(verifyOrderPaymentConfirmation(paid)).rejects.toThrow('Stripe sandbox Checkout did not match');
    expect(retrieve).toHaveBeenCalledTimes(1);
  });

  it.each([
    { status: 'open' },
    { payment_status: 'paid' },
    { amount_total: 100 },
    { currency: 'cad' },
    { livemode: true },
    { client_reference_id: 'other-tenant' },
    { metadata: { offerId: 'other-offer', quantity: '2' } },
    { metadata: { offerId: 'test-offer', quantity: '3' } },
  ])('rejects a session with mismatched confirmation fields %j', async (changes) => {
    retrieve.mockResolvedValue({ ...session, ...changes });
    await expect(verifyOrderPaymentConfirmation(order)).rejects.toThrow('Stripe sandbox Checkout did not match');
  });
  it('requires verification by the payment provider for Stripe at zero EUR', async () => {
    process.env.PAYMENT_VERIFICATION_MODE = 'mock';
    await expect(verifyOrderPaymentConfirmation(order)).rejects.toThrow('requires provider verification');
    expect(retrieve).not.toHaveBeenCalled();
  });

  it('rejects a different payment method for a sandbox licence Offer', async () => {
    await expect(verifyOrderPaymentConfirmation({
      ...order,
      orderClaims: { ...order.orderClaims, [SchemaOrgOrderClaim.PaymentMethod]: 'TestNetworkVirtual' },
    })).rejects.toThrow('requires Stripe Checkout confirmation');
    expect(retrieve).not.toHaveBeenCalled();
  });

  it('rejects an invoice as proof of the sandbox Checkout', async () => {
    await expect(verifyOrderPaymentConfirmation({
      ...order,
      orderClaims: { ...order.orderClaims, [SchemaOrgOrderClaim.PartOfInvoice]: 'in_unrelated' },
    })).rejects.toThrow('requires a Checkout Session ID');
    expect(retrieve).not.toHaveBeenCalled();
  });

  it('rejects a matching sandbox session on Network', async () => {
    process.env.NETWORK_MODE = 'network';
    await expect(verifyOrderPaymentConfirmation(order)).rejects.toThrow('Stripe sandbox Checkout did not match');
  });

});
