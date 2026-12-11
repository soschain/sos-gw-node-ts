// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Host onboarding preserves network kind, tenant business sector, and Offer -> Order inventory across both search envelopes.
/**
 * TEST SECTOR USAGE: This test uses both network (infra) and business (functional) sectors.
 *
 * - Network sector (e.g., 'test', 'test-network', 'network') is used for host/infra onboarding.
 * - Business sector (e.g., 'health-care', 'animal-health') is used for tenant/vaultId/resource operations.
 *
 * WARNING: Never mix these in the test setup or assertions. If you use the wrong sector, onboarding will fail or produce inconsistent results.
 */
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
// File: src/__tests__/unit/managers/HostingManager.OfferOrder.test.ts

import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { scryptSync } from 'node:crypto';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { IServerConfig } from '../../../config';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { JobStatus } from 'sos-data-utils-ts/confidential-job';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';
import { IStorageAdapter } from '../../../database/storage/IStorageAdapter';
import { ILogger } from '../../../loggers/ILogger';
import { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import {EXAMPLE_LICENSE_INVALID_OFFER_ID} from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { extractBundleSearchResources } from 'sos-sdk-core-ts/gateway-response-reader';
import { SchemaOrgIndividualProductClaim, SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';

// Create a mock KMS service for testing.
export const mockKmsService: jest.Mocked<IKmsService> = {
  init: jest.fn(async () => {}),
  provisionKeys: jest.fn() as jest.MockedFunction<IKmsService['provisionKeys']>,
  getPublicJwks: jest.fn() as jest.MockedFunction<IKmsService['getPublicJwks']>,
  decodeRequest: jest.fn(),
  signWithManagedKey: jest.fn(),
  signWithReconstructedKey: jest.fn(),
  encodeResponse: jest.fn(),
  protectConfidentialData: jest.fn(async (doc: ConfidentialStorageDoc, entityId: string): Promise<ConfidentialStorageDoc> => {
    // In this mock, we retain the content so that unprotect can retrieve it.
    const secureDoc = { ...doc, jwe: { ciphertext: 'encrypted-content' }, content: doc.content };
    delete (secureDoc as any).protectedAttributes;
    return secureDoc;
  }),
  unprotectConfidentialData: jest.fn(async (doc: ConfidentialStorageDoc, entityId: string) =>
    Promise.resolve(doc.content as any),
  ),
  createDetachedJws: jest.fn(),
  createCompactJws: jest.fn(),
  getHostPublicJwkSet: jest.fn(),
  getPublicVerificationKey: jest.fn(),
  getPublicEncryptionKey: jest.fn(),
  getHmacBase64Url: jest.fn(),
  protectAttributesNameAndValue: jest.fn(),
};
import {
  ORGANIZATION_REGISTRATION_JOB,
  ORGANIZATION_ORDER_JOB,
} from '../../data/example-jobs';
import { testClaimsHostInitialization } from '../../data/end-to-end.data';
import { SchemaOrgOrganizationClaim, SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import * as tenantUtils from '../../../utils/tenant';
import { getEnvSectionId } from '../../../utils/section-env';
import { testTenant1LegalName } from '../../data/organization.data';
const unexpectedFabric=()=>{throw new Error('Unexpected Fabric transport in isolated host/device unit.');};
jest.unstable_mockModule('@hyperledger/fabric-gateway',()=>({connect:unexpectedFabric,signers:{newPrivateKeySigner:unexpectedFabric},checkpointers:{inMemory:unexpectedFabric,file:unexpectedFabric}}));
const { HostingManager } = await import('../../../managers/HostingManager');
import { HOST_ORDER_REQUIRED_INPUT_DISPLAY_CLAIMS } from '../../../managers/hosting/hosting-claim-contracts';
import { generateLicenseOffer } from '../../../utils/offer';
import { buildOfferOrderIndexedAttributes } from '../../../utils/offer-order-read-model';
import { GatewayClaim } from '../../../shared/gateway-claim-contract';


export const mockStorageAdapter: jest.Mocked<IStorageAdapter> = {
  upload: jest.fn(),
};

export const mockLogger: jest.Mocked<ILogger> = {
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
};

describe('HostingManager - Offer/Order Flow', () => {
  let hostingManager: InstanceType<typeof HostingManager>;
  let vaultRepository: VaultMemRepository;
  let mockTenantsCacheManager: jest.Mocked<TenantsCacheManager>;
  let mockConfig: IServerConfig;
  let hostCollectionName: string;

  beforeEach(async () => {
    jest.clearAllMocks();
    // Use the intelligent, self-learning mock repository
    vaultRepository = new VaultMemRepository();
    hostCollectionName = tenantUtils.generateTenantCollectionNameFromClaims(
      testClaimsHostInitialization,
    );
    mockTenantsCacheManager = new TenantsCacheManager(
      vaultRepository,
      () => mockKmsService,
      hostCollectionName,
    ) as jest.Mocked<TenantsCacheManager>;

    mockConfig = {
      securityMode: 'demo',
      networkMode: 'test',
      fhirLegacy: true,
      jsonLegacy: true,
      didcommPlainEnabled: true,
      demoAllowInsecureBearer: true,
      nodeEnv: 'test',
      port: 3000,
      apiHostname: 'testhost',
      hostExternalDomain: 'testhost.com',
      apiBaseUrl: 'http://testhost:3000',
      namespace: 'test-namespace',
      sectorsAllowed: [GatewaySector.HEALTH_CARE, GatewaySector.SYSTEM, GatewaySector.HEALTH_INSURANCE],
      dbProvider: 'mem',
      queueProvider: 'mem',
      storageProvider: 'mem',
      allowedPaymentMethods: ['Stripe'],
      host: {
        legalName: 'Test Host',
        jurisdiction: 'us',
        idType: 'test-id',
        idValue: '12345',
      },
      maxHeaderSize: 16384,
      mongo: { dbName: 'test' },
      firebase: {},
    };

    hostingManager = new HostingManager(
      vaultRepository,
      mockKmsService,
      mockTenantsCacheManager,
      mockStorageAdapter,
      mockLogger,
      mockConfig,
      { hostCollectionName, hostDid: 'did:web:testhost.com' },
    );

    mockKmsService.getPublicJwks.mockResolvedValue({
      keys: [
        { kid: 'sig-key-1', use: 'sig', alg: 'ML-DSA-44' } as any,
        { kid: 'enc-key-1', use: 'enc', crv: 'ML-KEM-768' } as any,
      ],
    });

    // HostingManager expects provisioning to return at least one signing key (kty=AKP)
    // and one encryption key (kty=OKP), each with a `kid`, when it needs to build
    // an admin employee DID document during order finalization.
    mockKmsService.provisionKeys.mockResolvedValue({
      keys: [
        { kty: 'AKP', kid: 'sig-key-1', use: 'sig', alg: 'ML-DSA-44' },
        { kty: 'OKP', kid: 'enc-key-1', use: 'enc', crv: 'ML-KEM-768' },
      ],
    } as any);

    // Bootstrap the host. This will teach the mock repository the host's collection name.
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();

    // Mock the storage adapter to simulate a successful file upload.
    mockStorageAdapter.upload.mockResolvedValue({
      publicUrl: 'https://storage.example.com/terms.pdf',
      encodedMultiHash: 'zQm...',
    });
  });


  it('should create a PROVISIONAL tenant record and return an Offer', async () => {
    const job = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const responsePayload = await hostingManager.process(job);
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    expect(entry.type).toBe('Organization-registration-offer-v1.0');
    expect(entry.resource.meta.claims[SchemaOrgOfferClaim.Identifier]).toBeDefined();

    const claims = job.content!.body!.data[0]!.resource!.meta!.claims;
    // BUSINESS sector is used for vaultId (never network sector)
    const tenantAlternateName =
      claims[SchemaOrgOrganizationClaim.AlternateName]
      || claims[SchemaOrgOrganizationClaim.IdentifierValue];
    const tenantVaultId = tenantUtils.getTenantVaultId(
      claims[SchemaOrgServiceClaim.Category] as GatewaySector,
      tenantAlternateName,
    );

    const provisionalDoc = (await vaultRepository.get(
      hostCollectionName,
      tenantVaultId,
      getEnvSectionId('tenants'),
    )) as ConfidentialStorageDoc;
    expect(provisionalDoc).toBeDefined();
    expect(provisionalDoc.content).toBeDefined();
    expect(provisionalDoc.content!.status).toBe('pending');
    expect(
      provisionalDoc.content!.claims[SchemaOrgOrganizationClaim.LegalName],
    ).toBe(testTenant1LegalName);
  });

  it('should process an Order to finalize a registration', async () => {
    // Step 1: Create the provisional registration to get an Offer ID
    const registrationJob = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const offerResponse = await hostingManager.process(registrationJob);
    const offerId = offerResponse.body.data[0].resource.meta.claims[
      SchemaOrgOfferClaim.Identifier
    ] as string;
    expect(offerId).toBeDefined();

    // Step 2: Create and process the Order
    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = offerId;

    const finalResponse = await hostingManager.process(orderJob);

    // Assert the final response
    const finalEntry = finalResponse.body.data[0];
    expect(finalEntry.response.status).toBe('201');
    expect(['Organization-order-response-v1.0', 'Organization-order-request-v1.0']).toContain(finalEntry.type);
    expect(
      finalEntry.resource.meta.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier],
    ).toBe(offerId);
    // `networkKind=test` has no blockchain, but Order must still return the
    // controller activation licence needed by Token/_exchange and DCR.
    expect(finalEntry.resource.meta.claims[SchemaOrgIndividualProductClaim.SerialNumber])
      .toEqual(expect.any(String));

    // Assert the state of the finalized tenant record in the host's vault
    const regClaims = registrationJob.content!.body!.data[0]!.resource!.meta!.claims;
    // BUSINESS sector is used for vaultId (never network sector)
    const tenantAlternateName =
      regClaims[SchemaOrgOrganizationClaim.AlternateName]
      || regClaims[SchemaOrgOrganizationClaim.IdentifierValue];
    const tenantVaultId = tenantUtils.getTenantVaultId(
      regClaims[SchemaOrgServiceClaim.Category] as GatewaySector,
      tenantAlternateName,
    );
    const finalDoc = (await vaultRepository.get(
      hostCollectionName,
      tenantVaultId,
      getEnvSectionId('tenants'),
    )) as ConfidentialStorageDoc;
    expect(finalDoc).toBeDefined();
    expect(finalDoc.content).toBeDefined();
    expect(finalDoc.sequence).toBe(1);
    expect(finalDoc.content!.status).toBe('active');
    expect(finalDoc.content!.networkStatus[0].status).toBe('active');
    expect(finalDoc.content!.didDocument).toBeDefined();
    expect(finalEntry.resource.meta.claims[GatewayClaim.OrganizationDid])
      .toBe(finalDoc.content!.didDocument.id);

    // Assert that the tenant's own vault and resources were created
    const tenantCollectionName =
      tenantUtils.generateTenantCollectionNameFromClaims(regClaims);
    const legalParticipantDoc = await vaultRepository.get(
      tenantCollectionName,
      'legal-participant.vc.json',
      getEnvSectionId('.well-known'),
    );
    expect(legalParticipantDoc).toBeDefined();
    const controllerDocs = await vaultRepository.getContainersInSection(
      tenantCollectionName,
      getEnvSectionId('employees'),
    );
    expect(controllerDocs).toHaveLength(1);
    const controllers = Array.isArray(finalDoc.content!.didDocument.controller)
      ? finalDoc.content!.didDocument.controller
      : [finalDoc.content!.didDocument.controller];
    expect(controllers).toEqual([(controllerDocs[0] as any).content?.didDocument?.id]);

    const communications = await vaultRepository.getContainersInSection(
      hostCollectionName,
      getEnvSectionId('communications'),
    );
    expect(communications.length).toBeGreaterThan(0);
  });

  it('issues a telephone-only Organization controller licence without inventing an email', async () => {
    // Trusted memory-manager fixture: real online bearer/VC admission is tested
    // separately; this case exercises the actual pending Offer -> Order state.
    const registrationJob = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const claims = registrationJob.content!.body!.data[0]!.resource!.meta!.claims;
    delete claims[SchemaOrgPersonClaim.Email];
    claims[SchemaOrgPersonClaim.Telephone] = safe.phoneE164;
    expect(claims).not.toHaveProperty(SchemaOrgPersonClaim.Email);
    const offerResponse = await hostingManager.process(registrationJob);
    const offerId = offerResponse.body.data[0].resource.meta.claims[SchemaOrgOfferClaim.Identifier];
    expect(offerId).toEqual(expect.any(String));
    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier] = offerId;
    const response = await hostingManager.process(orderJob);
    if (response.body.data[0].response.status !== '201') {
      throw new Error(`telephone_order_rejected:${JSON.stringify(response.body.data[0])}`);
    }
    expect(response.body.data[0].response.status).toBe('201');
    const activationCode = response.body.data[0].resource.meta.claims[SchemaOrgIndividualProductClaim.SerialNumber];
    expect(activationCode).toEqual(expect.any(String));
    const sector = claims[SchemaOrgServiceClaim.Category];
    if (sector !== GatewaySector.HEALTH_CARE) throw new Error('Fixture requires its governed health-care sector');
    const tenantVaultId = tenantUtils.getTenantVaultId(
      sector,
      claims[SchemaOrgOrganizationClaim.AlternateName] || claims[SchemaOrgOrganizationClaim.IdentifierValue],
    );
    const licences = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(tenantVaultId, getEnvSectionId('device-licenses'));
    const actorIdentifier = buildStableActorIdentifier({ contactKind: 'phone', contact: safe.phoneE164 });
    expect(licences.map(doc => doc.content)).toContainEqual(expect.objectContaining({
      activationCode, issuedToPhone: safe.phoneE164,
      activatedBy: actorIdentifier,
    }));
    expect(licences.map(doc => doc.content)).not.toContainEqual(expect.objectContaining({ issuedToEmail: expect.any(String) }));
    const tenantCollection = tenantUtils.generateTenantCollectionNameFromClaims(claims);
    const employees = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(tenantCollection, getEnvSectionId('employees'));
    expect(employees.map(doc => doc.content)).toContainEqual(expect.objectContaining({
      claims: expect.objectContaining({ [SchemaOrgPersonClaim.SameAs]: actorIdentifier }),
    }));
  });

  it('assigns the exact delivered postal code when the pending record has a server-owned VC binding', async () => {
    const code = 'UNID-ABC1234567';
    const pepper = 'test-host-postal-pepper';
    const salt = 'test-postal-salt';
    process.env.HOST_POSTAL_ACTIVATION_PEPPER = pepper;
    const registrationJob = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const offerResponse = await hostingManager.process(registrationJob);
    const offerId = offerResponse.body.data[0].resource.meta.claims[SchemaOrgOfferClaim.Identifier] as string;
    const regClaims = registrationJob.content!.body!.data[0]!.resource!.meta!.claims;
    const alternateName = regClaims[SchemaOrgOrganizationClaim.AlternateName]
      || regClaims[SchemaOrgOrganizationClaim.IdentifierValue];
    const tenantVaultId = tenantUtils.getTenantVaultId(
      regClaims[SchemaOrgServiceClaim.Category] as GatewaySector, alternateName,
    );
    const pending = await vaultRepository.get(hostCollectionName, tenantVaultId, getEnvSectionId('tenants')) as ConfidentialStorageDoc;
    (pending.content as any).postalActivationCodeBinding = {
      algorithm: 'scrypt-v1', salt,
      digest: scryptSync(`${code}:${pepper}`, salt, 32).toString('base64url'),
    };
    await vaultRepository.put(hostCollectionName, [pending], getEnvSectionId('tenants'));
    const storedPending = await vaultRepository.get(hostCollectionName, tenantVaultId, getEnvSectionId('tenants')) as ConfidentialStorageDoc;
    expect((storedPending.content as any).postalActivationCodeBinding).toEqual(expect.objectContaining({ algorithm: 'scrypt-v1', salt }));
    expect(process.env.HOST_POSTAL_ACTIVATION_PEPPER).toBe(pepper);

    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier] = offerId;
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[SchemaOrgOrderClaim.ConfirmationNumber] = code;
    const response = await hostingManager.process(orderJob);

    expect(response.body.data[0].response.status).toBe('201');
    expect(response.body.data[0].resource.meta.claims[SchemaOrgIndividualProductClaim.SerialNumber]).toBe(code);
    const licenses = await vaultRepository.getContainersInSection(tenantVaultId, getEnvSectionId('device-licenses'));
    expect(licenses.some(doc => ((doc as ConfidentialStorageDoc).content as any)?.activationCode === code)).toBe(true);
    delete process.env.HOST_POSTAL_ACTIVATION_PEPPER;
  });

  it('should accept one portal-managed commercial Order and emit extra employee seats for an active tenant', async () => {
    process.env.PAYMENT_ORCHESTRATION_MODE = 'portal-bff';
    process.env.PAYMENT_VERIFICATION_MODE = 'mock';

    const registrationJob = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const offerResponse = await hostingManager.process(registrationJob);
    const registrationOfferId = offerResponse.body.data[0].resource.meta.claims[
      SchemaOrgOfferClaim.Identifier
    ] as string;

    const registrationOrder = structuredClone(ORGANIZATION_ORDER_JOB);
    registrationOrder.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = registrationOfferId;
    await hostingManager.process(registrationOrder);

    const regClaims = registrationJob.content!.body!.data[0]!.resource!.meta!.claims;
    const tenantAlternateName =
      regClaims[SchemaOrgOrganizationClaim.AlternateName]
      || regClaims[SchemaOrgOrganizationClaim.IdentifierValue];
    const tenantVaultId = tenantUtils.getTenantVaultId(
      regClaims[SchemaOrgServiceClaim.Category] as GatewaySector,
      tenantAlternateName,
    );

    const extraOfferClaims = generateLicenseOffer(
      2,
      'did:web:testhost.com',
      'us',
      GatewaySector.HEALTH_CARE,
      ['Stripe'],
    );
    extraOfferClaims[SchemaOrgOrganizationClaim.AlternateName] = tenantAlternateName;

    const secureOfferDoc = await mockKmsService.protectConfidentialData({
      id: String(extraOfferClaims[SchemaOrgOfferClaim.Identifier]),
      status: 'active',
      sequence: 0,
      meta: { claims: extraOfferClaims },
      indexed: {
        attributes: buildOfferOrderIndexedAttributes(extraOfferClaims as Record<string, unknown>),
        hmac: { id: 'urn:unsupported', type: 'Sha256HmacKey2019' },
      },
      content: { claims: extraOfferClaims },
    } as ConfidentialStorageDoc, 'host');
    await vaultRepository.put(hostCollectionName, [secureOfferDoc], getEnvSectionId('communications'));

    const beforeLicenses = await vaultRepository.getContainersInSection(
      tenantVaultId,
      getEnvSectionId('device-licenses'),
    );

    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = String(extraOfferClaims[SchemaOrgOfferClaim.Identifier]);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.PaymentMethod
    ] = 'Stripe';
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.PartOfInvoice
    ] = 'in_test_001';

    const responsePayload = await hostingManager.process(orderJob);
    const finalEntry = responsePayload.body.data[0];

    expect(finalEntry.response.status).toBe('201');
    expect(finalEntry.type).toBe('Organization-order-response-v1.0');
    expect(finalEntry.resource.meta.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier]).toBe(
      extraOfferClaims[SchemaOrgOfferClaim.Identifier],
    );
    expect(finalEntry.resource.meta.claims[SchemaOrgOrderClaim.PartOfInvoice]).toBe('in_test_001');
    expect(finalEntry.resource?.resourceType).toBe('Bundle');
    expect(
      finalEntry.resource?.entry?.some?.((bundleEntry: any) => bundleEntry?.resource?.resourceType === 'Invoice'),
    ).toBe(true);

    const afterLicenses = await vaultRepository.getContainersInSection(
      tenantVaultId,
      getEnvSectionId('device-licenses'),
    );
    expect(afterLicenses.length).toBe(beforeLicenses.length + 2);
  });

  it('should return a 404 Not Found for an Order with an invalid offerId', async () => {
    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    orderJob.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = EXAMPLE_LICENSE_INVALID_OFFER_ID;

    const responsePayload = await hostingManager.process(orderJob);

    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('404');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain(
      'No pending registration or commercial offer found for offerId',
    );
  });

  /**
   * Consumer contract guard for `Order/_batch`.
   *
   * This test must fail if Order processing ever starts accepting a payload
   * that omits `Order.acceptedOffer.identifier`, because that would hide a
   * broken producer (`_activate` or `_transaction`) instead of surfacing it.
   */
  it('should return a 400 Bad Request for an Order without acceptedOffer.identifier', async () => {
    // Step 1: remove both accepted-offer representations so the manager cannot
    // recover through alias resolution and must fail the consumer contract.
    const orderJob = structuredClone(ORGANIZATION_ORDER_JOB);
    delete orderJob.content!.body!.data[0]!.resource!.meta!.claims.Order?.acceptedOffer;
    delete orderJob.content!.body!.data[0]!.resource!.meta!.claims[HOST_ORDER_REQUIRED_INPUT_DISPLAY_CLAIMS[0]];
    delete orderJob.content!.body!.data[0]!.resource!.meta!.claims[SchemaOrgOrderClaim.AcceptedOfferIdentifier];

    const responsePayload = await hostingManager.process(orderJob);

    // Step 2: assert the external public claim label, not an internal storage
    // key, because that is the contract integrators actually see.
    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('400');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain(
      `Missing required claim in Order: '${HOST_ORDER_REQUIRED_INPUT_DISPLAY_CLAIMS[0]}'`,
    );
  });

  it('should reopen hosted Offer and Order records through _search for portal-style read models', async () => {
    process.env.PAYMENT_ORCHESTRATION_MODE = 'portal-bff';
    process.env.PAYMENT_VERIFICATION_MODE = 'mock';

    const registrationJob = structuredClone(ORGANIZATION_REGISTRATION_JOB);
    const registrationOfferResponse = await hostingManager.process(registrationJob);
    const registrationOfferId = registrationOfferResponse.body.data[0].resource.meta.claims[
      SchemaOrgOfferClaim.Identifier
    ] as string;

    const registrationOrder = structuredClone(ORGANIZATION_ORDER_JOB);
    registrationOrder.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = registrationOfferId;
    await hostingManager.process(registrationOrder);

    const regClaims = registrationJob.content!.body!.data[0]!.resource!.meta!.claims;
    const tenantAlternateName =
      regClaims[SchemaOrgOrganizationClaim.AlternateName]
      || regClaims[SchemaOrgOrganizationClaim.IdentifierValue];

    const extraOfferClaims = generateLicenseOffer(
      2,
      'did:web:testhost.com',
      'us',
      GatewaySector.HEALTH_CARE,
      ['Stripe'],
    );
    extraOfferClaims[SchemaOrgOrganizationClaim.AlternateName] = tenantAlternateName;
    const offerId = String(extraOfferClaims[SchemaOrgOfferClaim.Identifier]);

    const secureOfferDoc = await mockKmsService.protectConfidentialData({
      id: offerId,
      status: 'active',
      sequence: 0,
      meta: { claims: extraOfferClaims },
      indexed: {
        attributes: buildOfferOrderIndexedAttributes(extraOfferClaims as Record<string, unknown>),
        hmac: { id: 'urn:unsupported', type: 'Sha256HmacKey2019' },
      },
      content: { claims: extraOfferClaims },
    } as ConfidentialStorageDoc, 'host');
    await vaultRepository.put(hostCollectionName, [secureOfferDoc], getEnvSectionId('communications'));

    const commercialOrder = structuredClone(ORGANIZATION_ORDER_JOB);
    commercialOrder.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.AcceptedOfferIdentifier
    ] = offerId;
    commercialOrder.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.PaymentMethod
    ] = 'Stripe';
    commercialOrder.content!.body!.data[0]!.resource!.meta!.claims[
      SchemaOrgOrderClaim.PartOfInvoice
    ] = 'in_test_search_001';
    await hostingManager.process(commercialOrder);

    const offerSearch = await hostingManager.process({
      id: 'job-host-offer-search-1',
      status: JobStatus.DRAFT,
      sequence: 0,
      createdAtTimestamp: Date.now(),
      tenantId: tenantAlternateName,
      sector: GatewaySector.HEALTH_CARE,
      section: 'entity',
      format: 'org.schema',
      action: '_search',
      resourceType: 'Offer',
      content: {
        body: {
          data: [{
            type: 'Offer-search-request-v1.0',
            meta: { claims: { [SchemaOrgOfferClaim.Identifier]: offerId } },
            resource: { meta: { claims: { [SchemaOrgOfferClaim.Identifier]: offerId } } },
          }],
        },
      } as any,
    });

    expect(offerSearch.body.data[0].response.status).toBe('200');
    expect(extractBundleSearchResources(offerSearch.body).length).toBeGreaterThanOrEqual(1);

    const orderSearch = await hostingManager.process({
      id: 'job-host-order-search-1',
      status: JobStatus.DRAFT,
      sequence: 0,
      createdAtTimestamp: Date.now(),
      tenantId: tenantAlternateName,
      sector: GatewaySector.HEALTH_CARE,
      section: 'entity',
      format: 'org.schema',
      action: '_search',
      resourceType: 'Order',
      content: {
        body: {
          data: [{
            type: 'Order-search-request-v1.0',
            meta: { claims: { [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId } },
            resource: { meta: { claims: { [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId } } },
          }],
        },
      } as any,
    });

    expect(orderSearch.body.data[0].response.status).toBe('200');
    expect(extractBundleSearchResources(orderSearch.body).length).toBeGreaterThanOrEqual(1);
  });
});
