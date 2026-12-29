// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.

import Stripe from 'stripe';
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import {
  PaymentProviderIds,
} from 'sos-data-utils-ts/payment';

export const PAYMENT_ORCHESTRATION_MODE_GW_CORE = 'gw-core';
export const PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF = 'portal-bff';
export const PAYMENT_VERIFICATION_MODE_LIVE = 'live';
export const PAYMENT_VERIFICATION_MODE_MOCK = 'mock';
export const PAYMENT_METHOD_STRIPE = 'Stripe';
export const PAYMENT_METHOD_TEST_NETWORK_VIRTUAL = 'TestNetworkVirtual';
export const PAYMENT_METHOD_EVM_TRANSFER = PaymentProviderIds.EvmTransfer;

export type PaymentOrchestrationMode =
  typeof PAYMENT_ORCHESTRATION_MODE_GW_CORE
  | typeof PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF;

export type PaymentVerificationMode =
  typeof PAYMENT_VERIFICATION_MODE_LIVE
  | typeof PAYMENT_VERIFICATION_MODE_MOCK;

export type PaymentConfirmationResult = Readonly<{
  verified: boolean;
  paymentMethod?: string;
  invoiceId?: string;
  paymentUrl?: string;
  sandboxCheckoutSessionId?: string;
}>;

function normalizeText(value: unknown): string | undefined {
  const text = typeof value === 'string' ? value.trim() : '';
  return text || undefined;
}

function resolveOrderPrice(claims: Record<string, unknown>): number {
  const raw = claims[SchemaOrgOfferClaim.Price];
  const parsed = typeof raw === 'number' ? raw : Number(raw || 0);
  return Number.isFinite(parsed) ? parsed : 0;
}

function isExplicitZeroPrice(price: unknown): boolean {
  return price === 0 || (typeof price === 'string' && /^0(?:\.0+)?$/.test(price.trim()));
}

export function resolvePaymentOrchestrationMode(): PaymentOrchestrationMode {
  const value = String(process.env.PAYMENT_ORCHESTRATION_MODE || '').trim().toLowerCase();
  if (value === PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF) return PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF;
  return PAYMENT_ORCHESTRATION_MODE_GW_CORE;
}

export function resolvePaymentVerificationMode(): PaymentVerificationMode {
  const value = String(process.env.PAYMENT_VERIFICATION_MODE || '').trim().toLowerCase();
  if (value === PAYMENT_VERIFICATION_MODE_LIVE) return PAYMENT_VERIFICATION_MODE_LIVE;
  return PAYMENT_VERIFICATION_MODE_MOCK;
}

export function isTestNetworkVirtualPaymentEnabled(): boolean {
  const networkMode = String(process.env.NETWORK_MODE || '').trim().toLowerCase();
  const deploymentEnvironment = String(process.env.DEPLOYMENT_ENV || '').trim().toLowerCase();
  const virtualStage = networkMode === 'test-network'
    || (networkMode === 'test' && deploymentEnvironment === 'dev');
  return virtualStage && resolvePaymentVerificationMode() === PAYMENT_VERIFICATION_MODE_MOCK;
}

function extractStripeReference(
  invoiceId: string | undefined,
  paymentUrl: string | undefined,
): Readonly<{ invoiceId?: string; checkoutSessionId?: string }> {
  const normalizedInvoiceId = normalizeText(invoiceId);
  const normalizedPaymentUrl = normalizeText(paymentUrl);
  if (normalizedInvoiceId?.startsWith('in_')) return { invoiceId: normalizedInvoiceId };
  if (normalizedInvoiceId?.startsWith('cs_')) return { checkoutSessionId: normalizedInvoiceId };
  if (normalizedPaymentUrl?.includes('/checkout/')) {
    const fragments = normalizedPaymentUrl.split('/');
    const checkoutSessionId = normalizeText(fragments[fragments.length - 1]);
    if (checkoutSessionId?.startsWith('cs_')) return { checkoutSessionId };
  }
  return {};
}

async function verifyStripePaymentLive(
  invoiceId: string | undefined,
  paymentUrl: string | undefined,
  offerClaims: Record<string, unknown>,
  tenantId: string | undefined,
): Promise<string | undefined> {
  if (!process.env.STRIPE_SECRET_KEY) {
    throw new ManagerError('Stripe live payment verification requires STRIPE_SECRET_KEY.', IssueType.Required);
  }
  const stripeClient = new Stripe(process.env.STRIPE_SECRET_KEY, { apiVersion: '2026-02-25.clover' });
  const refs = extractStripeReference(invoiceId, paymentUrl);
  const testNetworkZeroOffer = process.env.NETWORK_MODE === 'test-network'
    && isExplicitZeroPrice(offerClaims[SchemaOrgOfferClaim.Price]);
  if (testNetworkZeroOffer && !refs.checkoutSessionId) {
    throw new ManagerError('Stripe no-cost Checkout requires a Checkout Session ID.', IssueType.Required);
  }
  if (refs.invoiceId) {
    const invoice = await stripeClient.invoices.retrieve(refs.invoiceId);
    if (invoice.status !== 'paid') {
      throw new ManagerError(`Stripe invoice '${refs.invoiceId}' is not paid.`, IssueType.Conflict);
    }
    return;
  }
  if (refs.checkoutSessionId) {
    const session = await stripeClient.checkout.sessions.retrieve(refs.checkoutSessionId);
    if (testNetworkZeroOffer || session.payment_status === 'no_payment_required') {
      const offerId = normalizeText(offerClaims[SchemaOrgOfferClaim.Identifier]);
      const currency = normalizeText(offerClaims[SchemaOrgOfferClaim.PriceCurrency])?.toLowerCase();
      const quantity = Number(offerClaims[SchemaOrgOfferClaim.EligibleQuantityValue]);
      if (process.env.NETWORK_MODE !== 'test-network' || process.env.DEPLOYMENT_ENV === 'production'
        || !tenantId || !offerId || currency !== 'eur' || !isExplicitZeroPrice(offerClaims[SchemaOrgOfferClaim.Price])
        || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 100
        || session.id !== refs.checkoutSessionId || session.livemode !== false
        || session.mode !== 'payment' || session.status !== 'complete'
        || session.payment_status !== 'no_payment_required'
        || session.amount_total !== 0 || session.currency !== currency
        || session.client_reference_id !== tenantId || session.metadata?.offerId !== offerId
        || session.metadata?.quantity !== String(quantity)) {
        throw new ManagerError('Stripe no-cost Checkout did not match the authorized Test Network Offer.', IssueType.Conflict);
      }
      return session.id;
    }
    if (session.payment_status !== 'paid') {
      throw new ManagerError(`Stripe checkout session '${refs.checkoutSessionId}' is not paid.`, IssueType.Conflict);
    }
    return;
  }
  throw new ManagerError(
    'Stripe payment confirmation requires an invoice id (`in_...`) or checkout session id (`cs_...`).',
    IssueType.Required,
  );
}

export async function verifyOrderPaymentConfirmation(input: {
  orderClaims: Record<string, unknown>;
  offerClaims: Record<string, unknown>;
  tenantId?: string;
}): Promise<PaymentConfirmationResult> {
  const { orderClaims, offerClaims } = input;
  const amount = resolveOrderPrice(offerClaims);
  const checkoutUrl = normalizeText(offerClaims[SchemaOrgOfferClaim.CheckoutPageUrlTemplate]);
  const sandboxCheckoutOffer = isExplicitZeroPrice(offerClaims[SchemaOrgOfferClaim.Price])
    && offerClaims[SchemaOrgOfferClaim.AcceptedPaymentMethod] === PAYMENT_METHOD_STRIPE
    && checkoutUrl && URL.canParse(checkoutUrl) && new URL(checkoutUrl).origin === 'https://checkout.stripe.com';
  if (sandboxCheckoutOffer && (resolvePaymentOrchestrationMode() !== PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF
    || normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentMethod]) !== PAYMENT_METHOD_STRIPE)) {
    throw new ManagerError('The sandbox licence Offer requires Stripe Checkout confirmation.', IssueType.Conflict);
  }
  if (amount <= 0 && resolvePaymentOrchestrationMode() === PAYMENT_ORCHESTRATION_MODE_GW_CORE) {
    return {
      verified: true,
      paymentMethod: normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentMethod]),
      invoiceId: normalizeText(orderClaims[SchemaOrgOrderClaim.PartOfInvoice]),
      paymentUrl: normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentUrl]),
    };
  }

  if (resolvePaymentOrchestrationMode() === PAYMENT_ORCHESTRATION_MODE_GW_CORE) {
    return {
      verified: true,
      paymentMethod: normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentMethod]),
      invoiceId: normalizeText(orderClaims[SchemaOrgOrderClaim.PartOfInvoice]),
      paymentUrl: normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentUrl]),
    };
  }

  const paymentMethod = normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentMethod]);
  const invoiceId = normalizeText(orderClaims[SchemaOrgOrderClaim.PartOfInvoice]);
  const paymentUrl = normalizeText(orderClaims[SchemaOrgOrderClaim.PaymentUrl]);
  if (!paymentMethod) {
    throw new ManagerError(
      'Portal-managed payment confirmation requires Order.paymentMethod in the order claims.',
      IssueType.Required,
    );
  }
  if (!invoiceId && !paymentUrl) {
    throw new ManagerError(
      'Portal-managed payment confirmation requires Order.partOfInvoice or Order.paymentUrl.',
      IssueType.Required,
    );
  }

  if (paymentMethod === PAYMENT_METHOD_STRIPE) {
    const verificationMode = resolvePaymentVerificationMode();
    if ((sandboxCheckoutOffer || (process.env.NETWORK_MODE === 'test-network'
      && isExplicitZeroPrice(offerClaims[SchemaOrgOfferClaim.Price])))
      && verificationMode !== PAYMENT_VERIFICATION_MODE_LIVE) {
      throw new ManagerError('Stripe no-cost Checkout requires provider verification.', IssueType.Required);
    }
    if (verificationMode === PAYMENT_VERIFICATION_MODE_LIVE) {
      const sandboxCheckoutSessionId = await verifyStripePaymentLive(invoiceId, paymentUrl, offerClaims, input.tenantId);
      if (sandboxCheckoutSessionId) {
        return { verified: true, paymentMethod, invoiceId: sandboxCheckoutSessionId, sandboxCheckoutSessionId };
      }
      if (sandboxCheckoutOffer) {
        throw new ManagerError('The sandbox licence Offer requires Stripe Checkout confirmation.', IssueType.Conflict);
      }
    }
    return { verified: true, paymentMethod, invoiceId, paymentUrl };
  }

  if (paymentMethod === PAYMENT_METHOD_EVM_TRANSFER) {
    if (paymentUrl) {
      throw new ManagerError(
        'BFF-reconciled EVM Orders must not send wallet or transaction data to GW.',
        IssueType.Forbidden,
      );
    }
    return { verified: true, paymentMethod, invoiceId };
  }

  if (paymentMethod === PAYMENT_METHOD_TEST_NETWORK_VIRTUAL) {
    if (!isTestNetworkVirtualPaymentEnabled()) {
      throw new ManagerError(
        'The virtual payment provider is restricted to Test Network with mock verification.',
        IssueType.Forbidden,
      );
    }
    const price = offerClaims[SchemaOrgOfferClaim.Price];
    if (!isExplicitZeroPrice(price)) {
      throw new ManagerError('The virtual payment provider requires a zero-price Offer.', IssueType.Forbidden);
    }
    if (!invoiceId?.startsWith('virtual_test_network_')) {
      throw new ManagerError(
        'The virtual payment provider requires a server-generated Test Network payment reference.',
        IssueType.Required,
      );
    }
    return { verified: true, paymentMethod, invoiceId, paymentUrl };
  }

  if (String(process.env.ALLOW_NON_STRIPE_PAYMENT_CONFIRMATION || '').trim().toLowerCase() === 'true') {
    return { verified: true, paymentMethod, invoiceId, paymentUrl };
  }

  throw new ManagerError(
    `Unsupported payment method '${paymentMethod}' for portal-managed confirmation.`,
    IssueType.NotSupported,
  );
}
