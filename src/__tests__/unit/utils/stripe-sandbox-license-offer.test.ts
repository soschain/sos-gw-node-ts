// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// An opt-in Test Network licence Offer can open the exact zero-EUR Stripe sandbox Checkout.
// The Offer issuer chooses the portal return and may set an exact professional sandbox seat price.
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOfferClaim } from 'antifraud-data-utils-ts/schema-org-claims';

const create = jest.fn<(parameters: object, options: object) => Promise<object>>();
class StripeFixture {
  checkout = { sessions: { create } };
}
jest.unstable_mockModule('stripe', () => ({
  default: StripeFixture,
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
      STRIPE_SUCCESS_URL: 'https://general.example/checkout?stripe_checkout_session={CHECKOUT_SESSION_ID}',
      STRIPE_CANCEL_URL: 'https://general.example/checkout/cancel',
      STRIPE_TEST_LICENSE_PERSONAL_SUCCESS_URL: 'https://personal.example/en?stripe_checkout_session={CHECKOUT_SESSION_ID}',
      STRIPE_TEST_LICENSE_PERSONAL_CANCEL_URL: 'https://personal.example/en',
      STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: 'https://professional.example/en?stripe_checkout_session={CHECKOUT_SESSION_ID}',
      STRIPE_TEST_LICENSE_PROFESSIONAL_CANCEL_URL: 'https://professional.example/en',
      PAYMENT_ORCHESTRATION_MODE: 'portal-bff', PAYMENT_VERIFICATION_MODE: 'live',
      NETWORK_MODE: 'test-network', DEPLOYMENT_ENV: 'staging',
    };
    create.mockReset().mockResolvedValue({ url: checkoutUrl, livemode: false });
  });
  afterEach(() => { process.env = saved; });

  it.each(['personal', 'professional'] as const)('creates a correlated EUR 0 hosted session that returns to the %s portal', async portal => {
    const offer = await prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, portal);
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        mode: 'payment',
        success_url: `https://${portal}.example/en?stripe_checkout_session={CHECKOUT_SESSION_ID}`,
        cancel_url: `https://${portal}.example/en`,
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

  it.each(['c', 'g'])('charges the configured sandbox cents per professional seat with a /%s/pay Checkout', async path => {
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_UNIT_AMOUNT_MINOR = '125';
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_CURRENCY = 'CAD';
    const hosted = checkoutUrl.replace('/c/pay/', '/' + path + '/pay/') + '#opaque';
    create.mockResolvedValue({ url: hosted, livemode: false });
    const offer = await prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional');
    expect(create).toHaveBeenCalledWith(expect.objectContaining({
      adaptive_pricing: { enabled: false },
      line_items: [expect.objectContaining({
        quantity: 2, price_data: expect.objectContaining({ unit_amount: 125, currency: 'cad' }),
      })],
    }), expect.any(Object));
    expect(offer[SchemaOrgOfferClaim.Price]).toBe('2.50');
    expect(offer[SchemaOrgOfferClaim.PriceCurrency]).toBe('CAD');
    expect(offer).toMatchObject({[SchemaOrgOfferClaim.CheckoutPageUrlTemplate]: hosted});
  });

  it.each(['test', 'local-network'])('uses the same paid Professional Checkout on %s with HTTPS loopback returns', async network => {
    process.env.NETWORK_MODE = network;
    process.env.DEPLOYMENT_ENV = 'test';
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_UNIT_AMOUNT_MINOR = '125';
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_CURRENCY = 'CAD';
    const success = 'https://127.0.0.1:4443/en?stripe_checkout_session={CHECKOUT_SESSION_ID}';
    const cancel = 'https://127.0.0.1:4443/en';
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL = success;
    process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_CANCEL_URL = cancel;
    const offer = await prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional');
    expect(offer[SchemaOrgOfferClaim.Price]).toBe('2.50');
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ success_url: success, cancel_url: cancel }), expect.any(Object));
  });

  it('keeps public returns and Personal out of the Professional local opt-in', async () => {
    process.env.NETWORK_MODE = 'local-network';
    process.env.DEPLOYMENT_ENV = 'test';
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional')).rejects.toThrow();
    process.env.STRIPE_TEST_LICENSE_PERSONAL_SUCCESS_URL = 'https://localhost/en?stripe_checkout_session={CHECKOUT_SESSION_ID}';
    process.env.STRIPE_TEST_LICENSE_PERSONAL_CANCEL_URL = 'https://localhost/en';
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'personal')).rejects.toThrow();
    expect(create).not.toHaveBeenCalled();
  });

  it('preserves ordinary pricing while the sandbox feature is disabled', async () => {
    delete process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED;
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional')).resolves.toBe(claims);
    expect(create).not.toHaveBeenCalled();
  });

  it.each([
    { NETWORK_MODE: 'network' },
    { DEPLOYMENT_ENV: 'production' },
    { STRIPE_SECRET_KEY: 'sk_live_local_fixture' },
    { PAYMENT_VERIFICATION_MODE: 'mock' },
    { STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: '' },
    { STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: 'https://professional.example/en' },
    { STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: 'https://professional.example/en?session={CHECKOUT_SESSION_ID}' },
    { STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL: 'https://professional.example/en?stripe_checkout_session=%7BCHECKOUT_SESSION_ID%7D' },
    { STRIPE_TEST_LICENSE_PROFESSIONAL_CANCEL_URL: 'https://personal.example/en' },
  ])('does not contact Stripe with unsafe configuration %j', async (changes) => {
    Object.assign(process.env, changes);
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional')).rejects.toThrow();
    expect(create).not.toHaveBeenCalled();
  });

  it('rejects a Checkout destination outside the approved Stripe origin', async () => {
    create.mockResolvedValue({ url: 'https://unrelated.example/c/pay/test', livemode: false });
    await expect(prepareStripeSandboxLicenseOffer(claims, 'test-tenant', 2, 'professional')).rejects.toThrow();
  });
});
