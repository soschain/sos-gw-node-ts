// Flow contract: an opt-in Test Network licence Offer can open the exact zero-EUR Stripe sandbox Checkout.
// Unconfigured or unsafe environments preserve policy and never create a session.
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOfferClaim } from 'antifraud-data-utils-ts/schema-org-claims';

const create = jest.fn<(parameters: object, options: object) => Promise<object>>();
class StripeFixture {
  checkout = { sessions: { create } };
}
jest.unstable_mockModule('stripe', () => ({
  default: { Stripe: StripeFixture },
}));
const { prepareStripeSandboxLicenseOffer } = await import('../../../utils/order-communication');

const checkoutUrl = 'https://checkout.stripe.com/c/pay/cs_test_license_fixture';
const claims = Object.freeze({
  [SchemaOrgOfferClaim.Identifier]: 'test-offer',
  [SchemaOrgOfferClaim.Price]: '49.99',
  [SchemaOrgOfferClaim.PriceCurrency]: 'CAD',
  [SchemaOrgOfferClaim.EligibleQuantityValue]: 8,
  [SchemaOrgOfferClaim.AcceptedPaymentMethod]: 'Stripe',
});

describe('Stripe sandbox licence Offer', () => {
  const saved = { ...process.env };
  beforeEach(() => {
    process.env = {
      ...saved, STRIPE_TEST_LICENSE_CHECKOUT_ENABLED: 'true',
      STRIPE_SECRET_KEY: 'sk_test_local_fixture',
      STRIPE_SUCCESS_URL: 'https://portal.example/checkout?session={CHECKOUT_SESSION_ID}',
      STRIPE_CANCEL_URL: 'https://portal.example/checkout/cancel',
      PAYMENT_ORCHESTRATION_MODE: 'portal-bff', PAYMENT_VERIFICATION_MODE: 'live',
      NETWORK_MODE: 'test-network', DEPLOYMENT_ENV: 'staging',
    };
    create.mockReset().mockResolvedValue({ url: checkoutUrl, livemode: false });
  });
  afterEach(() => { process.env = saved; });

  it('creates a correlated EUR 0 hosted session for the requested seat quantity', async () => {
    const offer = await prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2);
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        mode: 'payment',
        client_reference_id: 'test-tenant',
        metadata: { offerId: 'test-offer', quantity: '2' },
        line_items: [expect.objectContaining({
          quantity: 2, price_data: expect.objectContaining({ unit_amount: 0, currency: 'eur' }),
        })],
      }),
      expect.objectContaining({ idempotencyKey: expect.any(String) }),
    );
    expect(offer).toMatchObject({
      [SchemaOrgOfferClaim.Price]: '0.00',
      [SchemaOrgOfferClaim.PriceCurrency]: 'EUR',
      [SchemaOrgOfferClaim.EligibleQuantityValue]: 2,
      [SchemaOrgOfferClaim.CheckoutPageUrlTemplate]: checkoutUrl,
    });
  });

  it('preserves ordinary pricing while the sandbox feature is disabled', async () => {
    delete process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED;
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2)).resolves.toBe(claims);
    expect(create).not.toHaveBeenCalled();
  });

  it.each([
    { NETWORK_MODE: 'network' },
    { DEPLOYMENT_ENV: 'production' },
    { STRIPE_SECRET_KEY: 'sk_live_local_fixture' },
    { PAYMENT_VERIFICATION_MODE: 'mock' },
    { STRIPE_SUCCESS_URL: 'https://portal.example/checkout' },
  ])('does not contact Stripe with unsafe configuration %j', async (changes) => {
    Object.assign(process.env, changes);
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2)).rejects.toThrow();
    expect(create).not.toHaveBeenCalled();
  });

  it('rejects a Checkout destination outside the approved Stripe origin', async () => {
    create.mockResolvedValue({ url: 'https://unrelated.example/c/pay/test', livemode: false });
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2)).rejects.toThrow();
  });
});
