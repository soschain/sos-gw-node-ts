import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';
import { v4 as uuidv4, v5 as uuidv5 } from 'uuid';
import { BundleEntry } from 'sos-data-utils-ts/bundle-contract';
import { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgOrganizationClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { EntityLifecycleStatus } from '../../gdc-backend-utils-node/models/enums';
import { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import type { IServerConfig } from '../../config';
import type { IKmsService } from '../../gdc-backend-utils-node/models/IKmsService';
import type { IVaultRepository } from '../../database/repositories/vault/vault.repository';
import type { IHostingTenantRegistry } from '../IHostingTenantRegistry';
import type { IHostRuntime } from '../IHostRuntime';
import {
  buildOfferOrderIndexedAttributes,
  buildOfferOrderSearchRow,
  extractOfferOrderSearchClaims,
  matchOfferOrderSearchClaims,
  readProjectedOfferOrderClaims,
} from '../../utils/offer-order-read-model';
import { getEnvSectionId } from '../../utils/section-env';
import { composeHostDidWebId } from '../../utils/did-backend';
import { getTenantVaultId } from '../../utils/tenant';
import { buildPaymentCommunication, prepareStripeSandboxLicenseOffer, readOfferPaymentContext } from '../../utils/order-communication';
import { buildGatewayInvoiceBundle } from '../../utils/invoice-bundle';
import {
  isTestNetworkVirtualPaymentEnabled, PAYMENT_METHOD_TEST_NETWORK_VIRTUAL, verifyOrderPaymentConfirmation,
  isStripeSandboxPaymentRuntime, stripeSandboxCheckoutId, PAYMENT_METHOD_STRIPE,
  resolvePaymentOrchestrationMode, resolvePaymentVerificationMode, PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF,
  PAYMENT_VERIFICATION_MODE_LIVE,
} from '../../utils/payment-confirmation';
import { persistStripeLicenseFulfillment, stripeLicenseFulfillmentId } from '../../utils/stripe-license-fulfillment';
import { generateLicenseOffer } from '../../utils/offer';
import { getAuthenticatedJobActorDid } from '../../utils/authenticated-job-actor';
import { getClaimValue, normalizeContextualizedClaims } from '../../utils/claims';
import { LICENSE_CATEGORY_PROFESSIONAL } from '../../constants/domain';
import { buildSearchResponseEntries } from '../../utils/didcomm-response';
import { GatewayResponseEntryTypes } from '../../shared/gateway-response-types';

type StoredProfessionalOrder = {
  claims: ClaimsRecord;
  invoiceBundle: Record<string, unknown>;
  paymentReceipt?: { paymentMethod: string; checkoutSessionId: string };
};

function confirmedOrderResponse(stored: StoredProfessionalOrder): BundleEntry {
  return {
    type: GatewayResponseEntryTypes.OrganizationOrder,
    resource: { ...stored.invoiceBundle, meta: { claims: stored.claims } },
    response: { status: String(HttpStatusCodes.Created) },
  };
}

export class HostingOfferOrderService {
  constructor(
    private readonly vaultRepository: IVaultRepository,
    private readonly kmsService: IKmsService,
    private readonly tenantsCacheManager: IHostingTenantRegistry,
    private readonly config: IServerConfig,
    private readonly hostRuntime: IHostRuntime,
  ) {}

  /**
   * Reads the portable plaintext projection when present and otherwise opens
   * the host-owned JWE. Firestore persists the confidential document boundary
   * (`jwe` plus protected indexes), so administrative Offer/Order reads must
   * not assume the in-memory adapter's optional `meta.claims` projection.
   */
  private async readClaims(secureDoc: ConfidentialStorageDoc): Promise<Record<string, unknown>> {
    const projected = readProjectedOfferOrderClaims(secureDoc);
    if (Object.keys(projected).length > 0) return projected;
    const content = await this.kmsService.unprotectConfidentialData(secureDoc, 'host');
    return readProjectedOfferOrderClaims({ content } as ConfidentialStorageDoc);
  }

  /**
   * Uses protected attributes when the stored generation contains them. Older
   * pending registrations indexed only status and Offer identifier, so an
   * empty indexed result falls back to the host-authorized section scan; the
   * caller still decrypts and applies the exact requested claims afterwards.
   */
  private async findSearchCandidates(
    sectionId: string,
    where: Array<{ name: string; value: string }>,
  ): Promise<ConfidentialStorageDoc[]> {
    if (where.length === 0) {
      return this.vaultRepository.listContainersInSection(this.hostRuntime.hostCollectionName, sectionId);
    }
    const indexed = await this.vaultRepository.query(
      this.hostRuntime.hostCollectionName,
      { sectionId, where },
      { hydrate: false },
    );
    return indexed.length > 0
      ? indexed as ConfidentialStorageDoc[]
      : this.vaultRepository.listContainersInSection(this.hostRuntime.hostCollectionName, sectionId);
  }

  /**
   * Creates a host-authored professional-seat Offer for an already active
   * tenant. The signed controller request supplies only the requested seat
   * quantity; price, currency, payment methods and identifier remain host
   * policy. Serial numbers are created only after an accepted Order, never in
   * the quotation. Persisting the Offer in the host communication section
   * lets the existing host `Order/_batch` continuation resolve it without
   * moving tenant keys or trusting browser-authored commercial evidence.
   */
  async processEmployeeLicenseOfferCreateEntry(
    job: Pick<import('sos-data-utils-ts/confidential-job').JobRequest, 'tenantId' | 'sector' | 'content'>,
    entry: BundleEntry,
  ): Promise<BundleEntry> {
    const tenantId = String(job.tenantId || '').trim();
    const sector = String(job.sector || '').trim() as GatewaySector;
    if (!tenantId || !sector) {
      throw new ManagerError('Professional-seat Offer requires tenantId and sector.', IssueType.Required);
    }
    const tenantVaultId = getTenantVaultId(sector, tenantId);
    if (!(await this.tenantsCacheManager.isTenantOperational(tenantVaultId))) {
      throw new ManagerError(`Tenant vault not found: ${tenantVaultId}`, IssueType.NotFound);
    }

    const requestedClaims = normalizeContextualizedClaims(entry.resource?.meta?.claims || {});
    const category = String(getClaimValue<string>(
      requestedClaims,
      'org.schema.IndividualProduct.category',
    ) || '').trim();
    const quantity = Number(getClaimValue<unknown>(
      requestedClaims,
      SchemaOrgOfferClaim.EligibleQuantityValue,
    ));
    if (category !== LICENSE_CATEGORY_PROFESSIONAL) {
      throw new ManagerError('Professional-seat Offer requires the professional category.', IssueType.Invalid);
    }
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
      throw new ManagerError('Professional-seat Offer quantity must be an integer from 1 to 100.', IssueType.Value);
    }

    const sandboxEnabled = process.env.STRIPE_TEST_LICENSE_CHECKOUT_ENABLED === 'true';
    const actorDid = getAuthenticatedJobActorDid(job);
    if (sandboxEnabled) await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);

    const paymentMethods = this.config.allowedPaymentMethods;
    const virtual = paymentMethods.length === 1 && paymentMethods[0] === PAYMENT_METHOD_TEST_NETWORK_VIRTUAL
      && isTestNetworkVirtualPaymentEnabled();
    const claims: ClaimsRecord = await prepareStripeSandboxLicenseOffer({
      ...generateLicenseOffer(
        quantity,
        composeHostDidWebId(this.config.apiBaseUrl, this.config.hostExternalDomain),
        this.config.host.jurisdiction || '',
        sector,
        this.config.allowedPaymentMethods,
      ),
      ...(virtual ? { [SchemaOrgOfferClaim.Price]: '0.00', [SchemaOrgOfferClaim.PriceCurrency]: 'CAD' } : {}),
      [SchemaOrgOrganizationClaim.AlternateName]: tenantId,
      [SchemaOrgServiceClaim.Category]: sector,
    }, tenantId, quantity, 'professional');
    delete claims[SchemaOrgOfferClaim.SerialNumber];
    const offerId = String(claims[SchemaOrgOfferClaim.Identifier]);
    const document: ConfidentialStorageDoc & { meta?: Record<string, unknown> } = {
      id: uuidv4(),
      status: EntityLifecycleStatus.Pending,
      sequence: 0,
      meta: { claims },
      indexed: {
        attributes: buildOfferOrderIndexedAttributes(claims),
        hmac: { id: 'urn:unsupported', type: 'Sha256HmacKey2019' },
      },
      content: { claims },
    };
    const protectedDocument = await this.kmsService.protectConfidentialData(document, 'host');
    if (sandboxEnabled) await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);
    await this.vaultRepository.put(
      this.hostRuntime.hostCollectionName,
      [protectedDocument],
      getEnvSectionId('communications'),
    );

    return {
      type: GatewayResponseEntryTypes.OrganizationLicenseOffer,
      resource: { id: offerId, meta: { claims } } as any,
      response: { status: String(HttpStatusCodes.Created) },
    };
  }

  async processOfferSearchEntry(job: { tenantId?: string }, entry: BundleEntry): Promise<BundleEntry[]> {
    const filters = extractOfferOrderSearchClaims(entry);
    const routedTenantId = String(job.tenantId || '').trim();
    const tenantIdFilter = routedTenantId.toLowerCase() === 'host' ? '' : routedTenantId;
    const where = Object.entries(filters)
      .filter(([key, value]) => !key.startsWith('@') && value !== undefined && value !== null && String(value).trim() !== '')
      .map(([name, value]) => ({ name, value: String(value).trim() }));
    const tenantWhere = tenantIdFilter
      ? [...where, { name: SchemaOrgOrganizationClaim.AlternateName, value: tenantIdFilter }]
      : where;
    const tenantRecords = await this.findSearchCandidates(getEnvSectionId('tenants'), tenantWhere);
    const communicationRecords = await this.findSearchCandidates(getEnvSectionId('communications'), tenantWhere);

    const matches: Record<string, unknown>[] = [];
    const seenIds = new Set<string>();
    for (const secureDoc of [...tenantRecords, ...communicationRecords] as ConfidentialStorageDoc[]) {
      const claims = { ...await this.readClaims(secureDoc) };
      if (!claims[SchemaOrgOfferClaim.Identifier] && claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier]) {
        claims[SchemaOrgOfferClaim.Identifier] = claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier];
      }
      const alternateName = String(claims[SchemaOrgOrganizationClaim.AlternateName] || '').trim();
      if (tenantIdFilter && alternateName && alternateName !== tenantIdFilter) continue;
      if (!claims[SchemaOrgOfferClaim.Identifier]) continue;
      if (!matchOfferOrderSearchClaims(claims, filters)) continue;
      const row = buildOfferOrderSearchRow(secureDoc, claims, SchemaOrgOfferClaim.Identifier);
      const rowId = String(row.id || '').trim();
      if (rowId && seenIds.has(rowId)) continue;
      if (rowId) seenIds.add(rowId);
      matches.push(row);
    }

    return buildSearchResponseEntries(GatewayResponseEntryTypes.OfferSearch, matches);
  }

  async processOrderSearchEntry(job: { tenantId?: string }, entry: BundleEntry): Promise<BundleEntry[]> {
    const filters = extractOfferOrderSearchClaims(entry);
    const routedTenantId = String(job.tenantId || '').trim();
    const tenantIdFilter = routedTenantId.toLowerCase() === 'host' ? '' : routedTenantId;
    const where = Object.entries(filters)
      .filter(([key, value]) => !key.startsWith('@') && value !== undefined && value !== null && String(value).trim() !== '')
      .map(([name, value]) => ({ name, value: String(value).trim() }));
    const tenantWhere = tenantIdFilter
      ? [...where, { name: SchemaOrgOrganizationClaim.AlternateName, value: tenantIdFilter }]
      : where;
    const tenantRecords = await this.findSearchCandidates(getEnvSectionId('tenants'), tenantWhere);
    const orderRecords = await this.findSearchCandidates(getEnvSectionId('communications'), tenantWhere);

    const allowedOfferIds = new Set<string>();
    for (const secureDoc of tenantRecords as ConfidentialStorageDoc[]) {
      const claims = await this.readClaims(secureDoc);
      const alternateName = String(claims[SchemaOrgOrganizationClaim.AlternateName] || '').trim();
      if (tenantIdFilter && alternateName && alternateName !== tenantIdFilter) continue;
      const offerId = String(claims[SchemaOrgOfferClaim.Identifier] || '').trim();
      if (offerId) allowedOfferIds.add(offerId);
    }

    const matches: Record<string, unknown>[] = [];
    for (const secureDoc of orderRecords as ConfidentialStorageDoc[]) {
      const claims = await this.readClaims(secureDoc);
      const acceptedOfferId = String(claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier] || '').trim();
      const alternateName = String(claims[SchemaOrgOrganizationClaim.AlternateName] || '').trim();
      if (!acceptedOfferId) continue;
      if (allowedOfferIds.size > 0 && !allowedOfferIds.has(acceptedOfferId) && (!tenantIdFilter || alternateName !== tenantIdFilter)) continue;
      if (!matchOfferOrderSearchClaims(claims, filters)) continue;
      matches.push(buildOfferOrderSearchRow(secureDoc, claims, SchemaOrgOrderClaim.AcceptedOfferIdentifier));
    }

    return buildSearchResponseEntries(GatewayResponseEntryTypes.OrderSearch, matches);
  }

  private async assertCurrentSandboxBuyer(vaultId: string, actorDid: string | undefined): Promise<void> {
    // getTenant reads the authoritative registration and refreshes lifecycle state.
    const tenant = actorDid ? await this.tenantsCacheManager.getTenant(vaultId) : undefined;
    const controller = tenant?.didDocument?.controller;
    const controllers = Array.isArray(controller) ? controller : [controller];
    if (!actorDid || !controllers.includes(actorDid) || !await this.tenantsCacheManager.isTenantOperational(vaultId)) {
      throw new ManagerError('Only a current organization controller may manage its professional Sandbox checkout.', IssueType.Forbidden);
    }
  }

  async processLicenseOrderEntry(orderClaims: ClaimsRecord, offerId: string, actorDid?: string): Promise<BundleEntry> {
    const hostCollectionName = this.hostRuntime.hostCollectionName;

    const communicationRecords = await this.vaultRepository.query(
      hostCollectionName,
      { sectionId: getEnvSectionId('communications'), where: [{ name: SchemaOrgOfferClaim.Identifier, value: offerId }] },
      { hydrate: false },
    );

    let matchedOfferClaims: Record<string, unknown> | undefined;
    for (const secureDoc of communicationRecords as ConfidentialStorageDoc[]) {
      const candidateClaims = await this.readClaims(secureDoc);
      if (String(candidateClaims[SchemaOrgOfferClaim.Identifier] || '').trim() === offerId) {
        matchedOfferClaims = candidateClaims;
        break;
      }
    }
    if (!matchedOfferClaims) {
      throw new ManagerError(`No pending registration or commercial offer found for offerId: '${offerId}'`, IssueType.NotFound);
    }

    const tenantId = String(matchedOfferClaims[SchemaOrgOrganizationClaim.AlternateName] || '').trim();
    const sector = String(matchedOfferClaims[SchemaOrgOfferClaim.Category] || matchedOfferClaims[SchemaOrgServiceClaim.Category] || '').trim();
    if (!tenantId || !sector) {
      throw new ManagerError('Commercial license offer is missing tenant alternateName or sector.', IssueType.Required);
    }

    const tenantVaultId = getTenantVaultId(sector as GatewaySector, tenantId);
    const checkoutUrl = matchedOfferClaims[SchemaOrgOfferClaim.CheckoutPageUrlTemplate];
    const approvedSession = typeof checkoutUrl === 'string' ? stripeSandboxCheckoutId(checkoutUrl) : undefined;
    if (approvedSession) await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);
    if (approvedSession && orderClaims[SchemaOrgOrderClaim.PartOfInvoice] === approvedSession
      && orderClaims[SchemaOrgOrderClaim.PaymentMethod] === PAYMENT_METHOD_STRIPE
      && matchedOfferClaims[SchemaOrgOfferClaim.AcceptedPaymentMethod] === PAYMENT_METHOD_STRIPE
      && isStripeSandboxPaymentRuntime(process.env.STRIPE_SECRET_KEY ?? '')
      && resolvePaymentOrchestrationMode() === PAYMENT_ORCHESTRATION_MODE_PORTAL_BFF
      && resolvePaymentVerificationMode() === PAYMENT_VERIFICATION_MODE_LIVE) {
      const receipt = await this.vaultRepository.get<ConfidentialStorageDoc>(
        hostCollectionName, stripeLicenseFulfillmentId(tenantVaultId, offerId), getEnvSectionId('communications'),
      );
      if (receipt) {
        const stored = await this.kmsService.unprotectConfidentialData<StoredProfessionalOrder>(receipt, 'host');
        if (stored.paymentReceipt?.checkoutSessionId === approvedSession
          && stored.paymentReceipt.paymentMethod === PAYMENT_METHOD_STRIPE
          && stored.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier] === offerId
          && stored.claims[SchemaOrgOrganizationClaim.AlternateName] === tenantId) {
          await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);
          return confirmedOrderResponse(stored);
        }
      }
    }

    const verification = await verifyOrderPaymentConfirmation({ orderClaims, offerClaims: matchedOfferClaims, tenantId });
    if (!verification.verified) {
      throw new ManagerError(`Payment confirmation failed for offerId '${offerId}'.`, IssueType.Conflict);
    }

    const hostDid = composeHostDidWebId(this.config.apiBaseUrl, this.config.hostExternalDomain);
    const checkoutSessionId = verification.sandboxCheckoutSessionId;
    const invoiceId = checkoutSessionId
      ? uuidv5(JSON.stringify(['professional-licence-invoice', hostDid, tenantId, offerId]), uuidv5.URL)
      : verification.invoiceId;
    const quantity = Number(matchedOfferClaims[SchemaOrgOfferClaim.EligibleQuantityValue] || 1);
    const expiryDate = new Date(Date.now());
    expiryDate.setFullYear(expiryDate.getFullYear() + 1);
    const exp = Math.floor(expiryDate.getTime() / 1000);
    const licenseDocs: ConfidentialStorageDoc[] = [];
    for (let i = 0; i < quantity; i++) {
      const licenseId = uuidv4();
      const license: DeviceLicense = {
        id: licenseId,
        tenantId,
        orderId: invoiceId || offerId,
        userClass: 'employee',
        userCategory: 'default',
        type: 'mobile',
        status: 'available',
        plan: 'default',
        renewalCycle: '12m',
        reactivationEnabled: false,
        exp,
      };
      licenseDocs.push({ id: licenseId, status: license.status, sequence: 0, content: license });
    }
    if (!checkoutSessionId) {
      await this.vaultRepository.put(tenantVaultId, licenseDocs, getEnvSectionId('device-licenses'));
    }

    const paymentCommunication = await buildPaymentCommunication({
      offerId,
      tenantId,
      tenantDid: '',
      senderDid: hostDid,
      paymentMethod: verification.paymentMethod,
      paymentUrl: verification.paymentUrl,
      invoiceId,
      paymentConfirmed: true,
      ...readOfferPaymentContext(matchedOfferClaims),
    });
    paymentCommunication.claims[SchemaOrgOrganizationClaim.AlternateName] = tenantId;
    const invoiceBundle = await buildGatewayInvoiceBundle({
      invoiceId: String(paymentCommunication.claims[SchemaOrgOrderClaim.PartOfInvoice] || invoiceId || offerId),
      subjectReference: `urn:tenant:${tenantId}`,
      issuerReference: hostDid,
      recipientReference: `urn:tenant:${tenantId}`,
      issuedAt: String(paymentCommunication.claims['org.schema.Order.invoiceIssuedAt'] || new Date().toISOString()),
      quantity: quantity || undefined,
      itemName: 'Employee licences',
      amount: String(matchedOfferClaims[SchemaOrgOfferClaim.Price] ?? ''),
      currency: String(matchedOfferClaims[SchemaOrgOfferClaim.PriceCurrency] || ''),
      ...(verification.sandboxCheckoutPayment ? {
        sandboxPaymentReceipt: { ...verification.sandboxCheckoutPayment, itemIdentifier: LICENSE_CATEGORY_PROFESSIONAL },
      } : {}),
      paymentMethod: verification.paymentMethod,
      paymentUrl: verification.paymentUrl,
    });

    const communicationDoc: ConfidentialStorageDoc & { meta?: Record<string, unknown> } = {
      id: paymentCommunication.communicationId,
      status: EntityLifecycleStatus.Active,
      sequence: 0,
      meta: { claims: paymentCommunication.claims },
      indexed: {
        attributes: buildOfferOrderIndexedAttributes(paymentCommunication.claims),
        hmac: { id: 'urn:unsupported', type: 'Sha256HmacKey2019' },
      },
      content: {
        claims: paymentCommunication.claims,
        invoiceBundle,
        ...(checkoutSessionId ? { paymentReceipt: { paymentMethod: verification.paymentMethod, checkoutSessionId, ...verification.sandboxCheckoutPayment } } : {}),
      },
    };
    if (checkoutSessionId) {
      await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);
      const receipt = await persistStripeLicenseFulfillment({
        repository: this.vaultRepository,
        offerId,
        licenseVault: tenantVaultId,
        licenseSection: getEnvSectionId('device-licenses'),
        receiptVault: hostCollectionName,
        receiptSection: getEnvSectionId('communications'),
        licenseDocs,
      }, id => this.kmsService.protectConfidentialData({ ...communicationDoc, id }, 'host'));
      const stored = await this.kmsService.unprotectConfidentialData<StoredProfessionalOrder>(receipt, 'host');
      await this.assertCurrentSandboxBuyer(tenantVaultId, actorDid);
      return confirmedOrderResponse(stored);
    }

    const secureCommunicationDoc = await this.kmsService.protectConfidentialData(communicationDoc, 'host');
    await this.vaultRepository.put(hostCollectionName, [secureCommunicationDoc], getEnvSectionId('communications'));

    return {
      type: GatewayResponseEntryTypes.OrganizationOrder,
      resource: { ...(invoiceBundle as any), meta: { ...((invoiceBundle as any).meta || {}), claims: paymentCommunication.claims } },
      response: { status: String(HttpStatusCodes.Created) },
    };
  }
}
