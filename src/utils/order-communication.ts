// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
// File: src/utils/order-communication.ts

import Stripe from 'stripe';
import { v4 as uuidv4 } from 'uuid';
import { SchemaOrgOfferClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import {
  PAYMENT_METHOD_STRIPE,
  PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF,
  PAYMENT_VERIFICATION_MODE_LIVE,
  isLocalProfessionalStripeSandboxRuntime,
  isStripeSandboxCurrency,
  isStripeSandboxPaymentRuntime,
  stripeSandboxCheckoutId,
  stripeSandboxMaximumAmountMinor,
  resolvePaymentOrchestrationMode,
  resolvePaymentVerificationMode,
} from './payment-confirmation';

interface PaymentContext {
  offerId: string;
  tenantId: string;
  tenantDid: string;
  senderDid: string;
  quantity?: number;
  price?: string;
  currency?: string;
  now?: Date;
  email?: string;
  legalName?: string;
  addressCountry?: string;
  addressRegion?: string;
  addressLocality?: string;
  postalCode?: string;
  streetAddress?: string;
  activationCode?: string;
  activationCategory?: string;
  paymentMethod?: string;
  paymentUrl?: string;
  invoiceId?: string;
  paymentConfirmed?: boolean;
}

interface PaymentCommunicationResult {
  communicationId: string;
  paymentUrl: string;
  claims: Record<string, any>;
}

function stripeIsConfigured(): boolean {
  return Boolean(process.env.STRIPE_SECRET_KEY);
}

function isStripeInvoiceEnabled(): boolean {
  return (process.env.INVOICE_PROVIDER || 'internal').toLowerCase() === 'stripe';
}

function isStripePaymentEnabled(): boolean {
  return (process.env.PAYMENT_PROVIDER || 'stripe').toLowerCase() === 'stripe';
}

function stripeTaxEnabled(): boolean {
  return String(process.env.STRIPE_TAX_ENABLED || '').toLowerCase() === 'true';
}

function invoiceFlow(): 'pre' | 'post' {
  return (process.env.INVOICE_FLOW || 'pre').toLowerCase() === 'post' ? 'post' : 'pre';
}

function toStripeAmount(price: string | undefined): number | undefined {
  if (!price) return undefined;
  const parsed = Number(price);
  if (!Number.isFinite(parsed) || parsed < 0) return undefined;
  return Math.round(parsed * 100);
}

async function createStripeCheckoutUrl(
  context: PaymentContext,
): Promise<string> {
  if (!stripeIsConfigured() || !isStripePaymentEnabled()) return '';
  if (!process.env.STRIPE_SUCCESS_URL || !process.env.STRIPE_CANCEL_URL) return '';
  const amount = toStripeAmount(context.price);
  if (!amount || amount <= 0) return '';

  const stripeClient = new Stripe(process.env.STRIPE_SECRET_KEY!, {
    apiVersion: '2026-02-25.clover',
  });

  const session = await stripeClient.checkout.sessions.create({
    mode: 'payment',
    success_url: process.env.STRIPE_SUCCESS_URL!,
    cancel_url: process.env.STRIPE_CANCEL_URL!,
    client_reference_id: context.tenantId,
    metadata: {
      quantity: String(context.quantity ?? 1),
      offerId: context.offerId,
    },
    automatic_tax: { enabled: stripeTaxEnabled() },
    line_items: [
      {
        quantity: context.quantity ?? 1,
        price_data: {
          currency: (context.currency || 'EUR').toLowerCase(),
          unit_amount: amount,
          product_data: {
            name: 'License purchase',
          },
        },
      },
    ],
  });

  return session.url || '';
}

/** Applies only to additional-seat Offers on an explicit Test Network profile. */
export async function prepareStripeSandboxLicenseOffer<T extends Record<string, unknown>>(
  claims: T,
  tenantId: string,
  quantity: number,
  portal: 'personal' | 'professional',
): Promise<T> {
  if (process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED !== 'true') return claims;

  const key = process.env.STRIPE_SECRET_KEY || '';
  const env = `STRIPE_TEST_LICENSE_${portal.toUpperCase()}`;
  const successUrl = process.env[`${env}_SUCCESS_URL`]?.trim() || '';
  const cancelUrl = process.env[`${env}_CANCEL_URL`]?.trim() || '';
  const success = URL.canParse(successUrl) ? new URL(successUrl) : undefined;
  const cancel = URL.canParse(cancelUrl) ? new URL(cancelUrl) : undefined;
  const sessionParam = 'stripe_checkout_session';
  const localCheckout = isLocalProfessionalStripeSandboxRuntime();
  const returnsToLocalProfessional = portal === 'professional'
    && !!success && ['localhost', '127.0.0.1', '[::1]'].includes(success.hostname);
  if (!isStripeSandboxPaymentRuntime(key)
    || resolvePaymentOrchestrationMode() !== PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF
    || resolvePaymentVerificationMode() !== PAYMENT_VERIFICATION_MODE_LIVE
    || (localCheckout && !returnsToLocalProfessional)
    || !success || !cancel
    || success.protocol !== 'https:' || cancel.origin !== success.origin
    || success.username || success.password || cancel.username || cancel.password
    || !success.search.slice(1).split('&').includes(`${sessionParam}={CHECKOUT_SESSION_ID}`)
    || success.searchParams.getAll(sessionParam).length !== 1 || cancel.searchParams.has(sessionParam)
    || claims[SchemaOrgOfferClaim.AcceptedPaymentMethod] !== PAYMENT_METHOD_STRIPE) {
    throw new ManagerError(`Stripe sandbox licence Checkout is not configured for the ${portal} portal.`, IssueType.Required);
  }

  const offerId = claims[SchemaOrgOfferClaim.Identifier];
  if (typeof offerId !== 'string' || !offerId.trim() || !tenantId.trim()
    || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 100) {
    throw new ManagerError('Stripe sandbox Checkout requires a tenant, Offer and seat quantity.', IssueType.Invalid);
  }

  const rawUnitAmount = portal === 'professional'
    ? process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_UNIT_AMOUNT_MINOR?.trim() ?? '0' : '0';
  const unitAmount = Number(rawUnitAmount);
  const totalAmount = unitAmount * quantity;
  const currency = unitAmount > 0
    ? process.env.STRIPE_TEST_LICENSE_PROFESSIONAL_CURRENCY?.trim().toUpperCase() || 'EUR' : 'EUR';
  if (!/^\d{1,8}$/u.test(rawUnitAmount) || totalAmount > stripeSandboxMaximumAmountMinor || !isStripeSandboxCurrency(currency)) {
    throw new ManagerError('Invalid professional sandbox licence price.', IssueType.Invalid);
  }

  const stripeClient = new Stripe(key, { apiVersion: '2026-02-25.clover' });
  const session = await stripeClient.checkout.sessions.create({
    mode: 'payment',
    success_url: successUrl,
    cancel_url: cancelUrl,
    client_reference_id: tenantId,
    metadata: { offerId, quantity: String(quantity) },
    adaptive_pricing: { enabled: false },
    line_items: [{
      quantity,
      price_data: { currency: currency.toLowerCase(), unit_amount: unitAmount, product_data: { name: 'License purchase' } },
    }],
  }, { idempotencyKey: `licence-checkout:${offerId}` });

  if (session.livemode !== false || !session.url || !URL.canParse(session.url)
    || new URL(session.url).origin !== 'https://checkout.stripe.com'
    || (unitAmount > 0 && !stripeSandboxCheckoutId(session.url))) {
    throw new ManagerError('Stripe did not return an approved sandbox Checkout URL.', IssueType.Conflict);
  }
  return {
    ...claims,
    [SchemaOrgOfferClaim.Price]: (totalAmount / 100).toFixed(2),
    [SchemaOrgOfferClaim.PriceCurrency]: currency,
    [SchemaOrgOfferClaim.EligibleQuantityValue]: quantity,
    [SchemaOrgOfferClaim.CheckoutPageUrlTemplate]: session.url,
  };
}

async function createStripeInvoice(
  context: PaymentContext,
): Promise<{ paymentUrl: string; invoiceId: string; paymentDueDate?: string }> {
  if (!stripeIsConfigured() || !isStripeInvoiceEnabled()) {
    return { paymentUrl: '', invoiceId: '' };
  }
  const amount = toStripeAmount(context.price);
  if (!amount || amount <= 0) {
    return { paymentUrl: '', invoiceId: '' };
  }

  const stripeClient = new Stripe(process.env.STRIPE_SECRET_KEY!, {
    apiVersion: '2026-02-25.clover',
  });

  const customer = await stripeClient.customers.create({
    name: context.legalName || context.tenantId,
    email: context.email,
    address: context.addressCountry
      ? {
          country: context.addressCountry,
          state: context.addressRegion,
          city: context.addressLocality,
          postal_code: context.postalCode,
          line1: context.streetAddress,
        }
      : undefined,
    metadata: {
      tenantId: context.tenantId,
      offerId: context.offerId,
    },
  });

  await stripeClient.invoiceItems.create({
    customer: customer.id,
    currency: (context.currency || 'EUR').toLowerCase(),
    quantity: context.quantity ?? 1,
    amount: amount,
    description: 'License purchase',
  });

  const draftInvoice = await stripeClient.invoices.create({
    customer: customer.id,
    collection_method: 'send_invoice',
    days_until_due: 7,
    auto_advance: true,
    automatic_tax: { enabled: stripeTaxEnabled() },
    metadata: {
      tenantId: context.tenantId,
      offerId: context.offerId,
    },
  });

  const finalized = await stripeClient.invoices.finalizeInvoice(draftInvoice.id);
  const paymentUrl = finalized.hosted_invoice_url || '';
  const paymentDueDate = finalized.due_date
    ? new Date(finalized.due_date * 1000).toISOString()
    : undefined;
  return { paymentUrl, invoiceId: finalized.id, paymentDueDate };
}

export async function buildPaymentCommunication(
  context: PaymentContext,
): Promise<PaymentCommunicationResult> {
  const now = context.now || new Date();
  let paymentUrl = context.paymentUrl || '';
  let invoiceId = context.invoiceId || '';
  let paymentMethod = context.paymentMethod || '';
  let paymentDueDate: string | undefined;

  if (!context.paymentConfirmed && !paymentUrl && !invoiceId && isStripeInvoiceEnabled() && stripeIsConfigured() && invoiceFlow() === 'pre') {
    const stripeInvoice = await createStripeInvoice(context);
    paymentUrl = stripeInvoice.paymentUrl;
    invoiceId = stripeInvoice.invoiceId;
    paymentDueDate = stripeInvoice.paymentDueDate;
    paymentMethod = paymentUrl || invoiceId ? 'Stripe' : paymentMethod;
  }

  if (!context.paymentConfirmed && !paymentUrl && isStripePaymentEnabled() && stripeIsConfigured() && invoiceFlow() === 'post') {
    paymentUrl = await createStripeCheckoutUrl(context);
    paymentMethod = paymentUrl ? 'Stripe' : paymentMethod;
  }

  const communicationId = uuidv4();

  const claims: Record<string, any> = {
    '@context': 'org.schema',
    '@type': 'Order:Invoice',
    'org.schema.Order.acceptedOffer.identifier': context.offerId,
    'org.schema.Order.partOfInvoice': paymentUrl || invoiceId || undefined,
    'org.schema.Order.paymentMethod': paymentMethod || (paymentUrl ? 'Stripe' : undefined),
    'org.schema.Order.paymentDueDate': paymentDueDate,
    'org.schema.Order.paymentUrl': paymentUrl || undefined,
    'org.schema.Order.invoiceIssuedAt': now.toISOString(),
  };
  // Activation details are encoded as org.schema IndividualProduct claims to stay
  // aligned with the schema vocabulary used across Organization/Family flows.
  if (context.activationCode) {
    (claims as any)['org.schema.IndividualProduct.serialNumber'] = context.activationCode;
  }
  if (context.activationCategory) {
    (claims as any)['org.schema.IndividualProduct.category'] = context.activationCategory;
  }
  Object.keys(claims).forEach((key) => {
    if (claims[key] === undefined) delete claims[key];
  });
  return { communicationId, paymentUrl, claims };
}

export function readOfferPaymentContext(
  claims: Record<string, any>,
): Pick<PaymentContext, 'quantity' | 'price' | 'currency'> {
  return {
    quantity: Number(claims[SchemaOrgOfferClaim.EligibleQuantityValue] || 1),
    price: claims[SchemaOrgOfferClaim.Price] as string | undefined,
    currency: claims[SchemaOrgOfferClaim.PriceCurrency] as string | undefined,
  };
}
