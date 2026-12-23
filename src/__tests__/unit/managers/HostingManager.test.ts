// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
// File: src/__tests__/unit/managers/HostingManager.test.ts

import * as uuid from 'uuid';
import { REPOSITORY_SAFE_EXAMPLES as SAFE } from 'sos-data-utils-ts/repository-privacy';
import { jest } from '@jest/globals';
import {
  ORGANIZATION_ORDER_JOB,
  ORGANIZATION_REGISTRATION_JOB,
} from '../../data/example-jobs';
import {
  testHostData,
  testTenant1Data,
  testClaimsTenant1Registration,
  testClaimsHostInitialization,
  testClaimsTenant1AlternateNameInvalidPrefix,
} from '../../data/end-to-end.data';
import * as tenantUtils from '../../../utils/tenant';
import { SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import {
  buildLegalSectorOrganizationAssetId,
  buildLegalSectorOrganizationUrn,
} from 'sos-data-utils-ts/legal-sector-organization-urn';
import { buildPublicAliasLedgerAssetId } from 'sos-data-utils-ts/public-alias-ledger';
import { getEnvSectionId } from '../../../utils/section-env';
import { resolveHostPhysicalCollectionName } from '../../../config/storage-layout';
import type { IVaultRepository } from '../../../database/repositories/vault/vault.repository';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { JobRequest, JobStatus } from 'sos-data-utils-ts/confidential-job';
import { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { EntityConfig, OrganizationConfig } from '../../../gdc-backend-utils-node/models/entity';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IServerConfig } from '../../../config';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';
import { IStorageAdapter } from '../../../database/storage/IStorageAdapter';
import { JwkSet } from 'antifraud-data-utils-ts/cryptography';
import { initializeHostServicesConfig, initializeTenantServicesConfig } from '../../../utils/services';
import { populateDidDocumentServices } from '../../../utils/did-document';

import { ILogger } from '../../../loggers/ILogger';
import { testTenant1LegalName } from '../../data/organization.data';
import { composeHostDidWebId, createHostedDidWeb } from '../../../utils/did-backend';

const uuidMock = {
  ...uuid,
  v4: jest.fn(),
  validate: jest.fn(),
};

jest.unstable_mockModule('uuid', () => uuidMock);

const { v4: uuidv4, validate: uuidValidate } = await import('uuid');
const { HostingManager } = await import('../../../managers/HostingManager');
const { ManageAssetOrganization } = await import('../../../blockchain/fabric/v3/manageAssetOrganization');
const { ManageAssetCryptographicKey } = await import('../../../blockchain/fabric/v3/manageAssetCryptographicKey');
const { ManageAssetSubjectKeyBinding } = await import('../../../blockchain/fabric/v3/manageAssetSubjectKeyBinding');
const { ManageAssetArtifact } = await import('../../../blockchain/fabric/v3/manageAssetArtifact');
const { ManageAssetArtifactEvent } = await import('../../../blockchain/fabric/v3/manageAssetArtifactEvent');
const {
  registerOrganizationOnLedger,
  upsertOrganizationSectorHostingBindingOnLedger,
} = await import('../../../utils/ledger-organization-registration');

const mockStorageAdapter: jest.Mocked<IStorageAdapter> = {
  upload: jest.fn(),
};

const mockLogger: jest.Mocked<ILogger> = {
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
};


const mockPublicKeys: JwkSet = {
  keys: [
    { kid: 'key-1', kty: 'OKP', crv: 'Ed25519', x: '...', use: 'sig' },
    { kid: 'key-2', kty: 'OKP', crv: 'X25519', x: '...', use: 'enc' },
  ],
};

// Create a mock KMS service for testing.
const mockKmsService: jest.Mocked<IKmsService> = {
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

const testBaseJobForClaims = (claims: ClaimsRecord): JobRequest => ({
  id: 'job-id-123',
  status: JobStatus.DRAFT,
  sequence: 0,
  createdAtTimestamp: Date.now(),
  tenantId: (claims as any)[SchemaOrgOrganizationClaim.AlternateName] || 'host',
  jurisdiction: (claims as any)[SchemaOrgOrganizationClaim.AddressCountry],
  resourceType: 'Organization',
  section: 'registry',
  format: 'org.schema',
  action: '_batch',
  content: {
    iss: 'did:web:requester.example.com',
    jti: 'mock-jti-123',
    aud: 'did:web:api.example.com',
    thid: 'test-thid-123',
    type: 'json',
    body: {
      data: [
        {
          request: { method: 'POST' },
          type: 'Organization-registration-form-v1.0',
          resource: { meta: { claims } },
        },
      ],
    },
  },
  httpMethod: 'POST',
  requestUrl: '/default',
});

describe('HostingManager', () => {
  let hostingManager: InstanceType<typeof HostingManager>;
  let vaultRepository: IVaultRepository;
  let mockTenantsCacheManager: jest.Mocked<TenantsCacheManager>;
  let mockConfig: IServerConfig;
  const originalEnv = process.env;

  beforeEach(async () => {
    // This setup mirrors the new Offer/Order Flow tests for consistency.
    jest.clearAllMocks();
    (uuidv4 as jest.Mock).mockReturnValue('new-mocked-uuid-v4');
    (uuidValidate as jest.Mock).mockReturnValue(true);
    jest.spyOn(ManageAssetArtifact.prototype, 'read').mockRejectedValue(new Error('Artifact not found'));

    vaultRepository = new VaultMemRepository();
    const hostCollectionName = resolveHostPhysicalCollectionName();
    mockTenantsCacheManager = new TenantsCacheManager(vaultRepository, () => mockKmsService, hostCollectionName) as jest.Mocked<TenantsCacheManager>;

    mockConfig = {
      securityMode: 'demo',
      networkMode: 'test',
      fhirLegacy: true,
      jsonLegacy: true,
      didcommPlainEnabled: true,
      demoAllowInsecureBearer: true,
      nodeEnv: 'test',
      port: 3000,
      maxHeaderSize: 16384,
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
        adminUid: 'host-admin-001',
      },
      mongo: { dbName: 'test' },
      firebase: {},
    };

    const hostCollectionNameForRuntime = resolveHostPhysicalCollectionName();
    const hostRuntime = {
      hostCollectionName: hostCollectionNameForRuntime,
      hostDid: composeHostDidWebId(mockConfig.apiBaseUrl, mockConfig.hostExternalDomain),
    };

    hostingManager = new HostingManager(
      vaultRepository,
      mockKmsService,
      mockTenantsCacheManager,
      mockStorageAdapter,
      mockLogger,
      mockConfig,
      hostRuntime,
    );
    
    mockKmsService.getPublicJwks.mockResolvedValue(mockPublicKeys);
    
    // Bootstrap the host. This will teach the mock repository the host's collection name.
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('[1 HOST: should process the "host" initialization]', async () => {
    const job = testBaseJobForClaims(testClaimsHostInitialization);
    // In the real bootstrap, the host isn't in the cache yet, so we clear the mock for this one test.
    jest.spyOn(vaultRepository, 'get').mockResolvedValue(undefined as any);

    const responsePayload = await hostingManager.process(job);

    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    // Host registration should now also return an offer, aligning with the tenant flow.
    expect(entry.type).toBe('Organization-registration-offer-v1.0');
  });

  it('[1.0a HOST] returns a DIDComm-wrapped paginated Bundle for the authorized host Organization search', async () => {
    const responsePayload = await hostingManager.process({
      action: '_search',
      resourceType: 'Organization',
      content: {
        thid: 'host-organization-search-001',
        iss: 'did:web:host-controller.example',
        meta: { bearer: { jwt: { payload: { sub: 'host-admin-001' } } } },
        body: {
          resourceType: 'Bundle',
          type: 'searchset',
          data: [{
            type: 'Organization-search-v1.0',
            resource: { resourceType: 'Organization', meta: { claims: {} } },
            request: { method: 'GET', url: 'Organization/_search' },
          }],
          meta: { pagination: { pageSize: 10 } },
        },
      },
    } as any);

    expect(responsePayload).toMatchObject({
      type: 'hosting-response',
      thid: 'host-organization-search-001',
      aud: 'did:web:host-controller.example',
      body: {
        resourceType: 'Bundle',
        type: 'searchset',
        total: 0,
        data: [],
        meta: { pagination: { pageSize: 10, returned: 0, hasNext: false } },
      },
    });
  });

  it('[1.0b HOST] returns an OperationOutcome entry when a tenant controller attempts the host directory search', async () => {
    const responsePayload = await hostingManager.process({
      action: '_search',
      resourceType: 'Organization',
      content: {
        thid: 'host-organization-search-denied-001',
        iss: 'did:web:tenant-controller.example',
        meta: { bearer: { jwt: { payload: { sub: 'tenant-controller-001' } } } },
        body: {
          resourceType: 'Bundle',
          type: 'searchset',
          data: [{
            type: 'Organization-search-v1.0',
            resource: { resourceType: 'Organization', meta: { claims: {} } },
          }],
        },
      },
    } as any);

    expect(responsePayload.body.resourceType).toBe('Bundle');
    expect(responsePayload.body.data[0].response.outcome.resourceType).toBe('OperationOutcome');
    expect(responsePayload.body.data[0].response.outcome.issue[0].diagnostics).toMatch(/host operator/i);
  });

  it('[1.1 HOST] reconciles a stale persisted host service surface and restores Organization/_transaction', async () => {
    const hostCollectionName = await mockTenantsCacheManager.getCollectionName('host') as string;
    const secureHostDoc = await vaultRepository.get(
      hostCollectionName,
      'host',
      getEnvSectionId('tenants'),
    ) as ConfidentialStorageDoc;
    expect(secureHostDoc).toBeDefined();

    const staleHostConfig = structuredClone(secureHostDoc.content as any);
    staleHostConfig.didConfig.service = staleHostConfig.didConfig.service.map((service: any) => (
      Array.isArray(service?.actions)
        ? { ...service, actions: service.actions.filter((action: string) => action !== '_transaction') }
        : service
    ));
    staleHostConfig.didDocument.id = 'did:web:gw.internal.svc.cluster.local';
    staleHostConfig.didDocument.service = [];

    const staleSecureDoc = await mockKmsService.protectConfidentialData({
      ...secureHostDoc,
      content: staleHostConfig,
    } as ConfidentialStorageDoc, 'host');
    await vaultRepository.put(hostCollectionName, [staleSecureDoc], getEnvSectionId('tenants'));
    await mockTenantsCacheManager.refreshTenant('host');

    const updated = await hostingManager.reconcilePersistedHostRuntimeConfig();
    expect(updated).toBe(true);

    const refreshedServices = await mockTenantsCacheManager.getDidServiceConfig('host');
    const expectedServices = initializeHostServicesConfig(
      mockConfig.sectorsAllowed as GatewaySector[],
      mockConfig.nodeEnv,
      mockConfig.networkMode,
    );

    expect(refreshedServices).toEqual(expectedServices);
    expect((await mockTenantsCacheManager.getDidDocument('host'))?.id).toBe(
      composeHostDidWebId(mockConfig.apiBaseUrl, mockConfig.hostExternalDomain),
    );
    const refreshedHost = await mockTenantsCacheManager.getTenant('host');
    expect(refreshedHost?.governanceVc?.issuer).toBe(
      composeHostDidWebId(mockConfig.apiBaseUrl, mockConfig.hostExternalDomain),
    );
    expect(refreshedHost?.governanceVc?.proof?.[0]?.verificationMethod).toBe(
      `${composeHostDidWebId(mockConfig.apiBaseUrl, mockConfig.hostExternalDomain)}#key-1`,
    );
    expect(refreshedHost?.didDocument?.verificationMethod?.every((method: any) =>
      method.id.startsWith(`${composeHostDidWebId(mockConfig.apiBaseUrl, mockConfig.hostExternalDomain)}#`),
    )).toBe(true);
    expect(
      refreshedServices?.some((service: any) =>
        service?.selector?.section === 'registry'
        && service?.selector?.format === 'org.schema'
        && Array.isArray(service?.actions)
        && service.actions.includes('_transaction'))
    ).toBe(true);
  });

  it('[1.1a HOST] retries interrupted DID credential publication without changing keys or tenants', async () => {
    const collection = await mockTenantsCacheManager.getCollectionName('host') as string;
    const section = getEnvSectionId('tenants');
    const before = await vaultRepository.get<ConfidentialStorageDoc>(collection, 'host', section);
    expect(before).toBeDefined();
    const originalHost = await mockKmsService.unprotectConfidentialData<OrganizationConfig>(before!, 'host');
    const tenant = { ...before!, id: SAFE.tenantId, content: { ...structuredClone(originalHost), didDocument: { ...originalHost.didDocument!, id: SAFE.didWeb } } };
    await vaultRepository.put(collection, [tenant], section);
    const tenantBefore = structuredClone(await vaultRepository.get(collection, SAFE.tenantId, section));
    const keysBefore = structuredClone(mockPublicKeys);
    const originalPut = vaultRepository.put.bind(vaultRepository);
    let failPublication = true;
    const put = jest.spyOn(vaultRepository, 'put').mockImplementation(async (target, docs, targetSection) => {
      if (targetSection === getEnvSectionId('.well-known') && failPublication) {
        failPublication = false;
        throw new Error('injected well-known write failure');
      }
      return originalPut(target, docs, targetSection);
    });
    mockConfig.apiBaseUrl = SAFE.httpsBaseUrl;
    mockConfig.hostExternalDomain = SAFE.domain;
    await expect(hostingManager.reconcilePersistedHostRuntimeConfig()).rejects.toThrow('injected well-known write failure');
    const interrupted = await vaultRepository.get<ConfidentialStorageDoc>(collection, 'host', section);
    const persisted = await mockKmsService.unprotectConfidentialData<OrganizationConfig>(interrupted!, 'host');
    const signatures = mockKmsService.createDetachedJws.mock.calls.length;

    expect(await hostingManager.reconcilePersistedHostRuntimeConfig()).toBe(true);
    for (const [id, expected] of [['legal-participant.vc.json', persisted.governanceVc], ['vc.json', persisted.governanceVc], ['self-description.json', persisted.selfDescriptionVc]] as const) {
      const doc = await vaultRepository.get<ConfidentialStorageDoc>(collection, id, getEnvSectionId('.well-known'));
      expect(await mockKmsService.unprotectConfidentialData(doc!, 'host')).toEqual(expected);
    }
    const repaired = await vaultRepository.get<ConfidentialStorageDoc>(collection, 'host', section);
    const finalHost = await mockKmsService.unprotectConfidentialData<OrganizationConfig>(repaired!, 'host');
    expect(finalHost.claims).toEqual(originalHost.claims);
    expect(finalHost.didDocument?.alsoKnownAs).toEqual(originalHost.didDocument?.alsoKnownAs || []);
    expect(finalHost.meta.hostRuntimeReconciliation).toBeUndefined();
    expect(mockPublicKeys).toEqual(keysBefore);
    expect(mockKmsService.createDetachedJws).toHaveBeenCalledTimes(signatures);
    expect(await vaultRepository.get(collection, SAFE.tenantId, section)).toEqual(tenantBefore);
    expect(put.mock.calls.every(([target, docs]) => target === collection && docs.every(doc => ['host', 'legal-participant.vc.json', 'vc.json', 'self-description.json'].includes(doc.id)))).toBe(true);
    put.mockClear();
    expect(await hostingManager.reconcilePersistedHostRuntimeConfig()).toBe(false);
    expect(put).not.toHaveBeenCalled();
  });

  it('[1.1b HOST] refuses an inconsistent pending DID publication before writing', async () => {
    const collection = await mockTenantsCacheManager.getCollectionName('host') as string;
    const section = getEnvSectionId('tenants');
    const before = await vaultRepository.get<ConfidentialStorageDoc>(collection, 'host', section);
    const host = await mockKmsService.unprotectConfidentialData<OrganizationConfig>(before!, 'host');
    host.meta.hostRuntimeReconciliation = { version: 1, targetDid: SAFE.didWeb, transcriptSha256: '0'.repeat(64) };
    await vaultRepository.put(collection, [await mockKmsService.protectConfidentialData({ ...before!, content: host }, 'host')], section);
    const put = jest.spyOn(vaultRepository, 'put');
    await expect(hostingManager.reconcilePersistedHostRuntimeConfig()).rejects.toThrow(/reconciliation.*inconsistent/i);
    expect(put).not.toHaveBeenCalled();
  });

  it('[1.2c TENANT] preserves regional jurisdiction and removes retired individual Composition advertisements', async () => {
    const tenantId = SAFE.tenantId, sector = GatewaySector.HEALTH_CARE;
    const vaultId = tenantUtils.getTenantVaultId(sector, tenantId);
    const collection = await mockTenantsCacheManager.getCollectionName('host') as string;
    const did = createHostedDidWeb(composeHostDidWebId(SAFE.httpsBaseUrl),tenantId,{jurisdiction:'CA-BC',version:'v1',sector});
    const claims: ClaimsRecord = {
      [SchemaOrgOrganizationClaim.AlternateName]:tenantId,
      [SchemaOrgOrganizationClaim.AddressCountry]:'CA',
      [SchemaOrgOrganizationClaim.AddressRegion]:'CA-BC',
      [SchemaOrgOrganizationClaim.IdentifierType]:'UUID',
      [SchemaOrgOrganizationClaim.IdentifierValue]:SAFE.resourceUuid,
      [SchemaOrgServiceClaim.Category]:sector,
    };
    const retiredServices = ['_batch', '_batch-response'].map(action => ({
      id: `${did}#individual:org.hl7.fhir.r4:composition:${action}`,
      type: 'DataService',
      serviceEndpoint: `${SAFE.httpsBaseUrl}/individual/org.hl7.fhir.r4/Composition/${action}`,
    }));
    const tenant = {status:'active',claims,didConfig:{service:[]},didDocument:{'@context':'https://www.w3.org/ns/did/v1',id:did,service:retiredServices}};
    await vaultRepository.put(collection,[await mockKmsService.protectConfidentialData({id:vaultId,status:'active',sequence:0,content:tenant},'host')],getEnvSectionId('tenants'));
    expect(await hostingManager.reconcileTenantServiceCatalog()).toBe(1);
    const stored = await vaultRepository.get<ConfidentialStorageDoc>(collection,vaultId,getEnvSectionId('tenants'));
    const refreshed = await mockKmsService.unprotectConfidentialData<OrganizationConfig>(stored!,'host');
    expect(refreshed.didDocument?.id).toBe(did);
    expect(refreshed.claims).toEqual(claims);
    const expected = populateDidDocumentServices(did,mockConfig.apiBaseUrl,initializeTenantServicesConfig(sector,[]),true,{alternateName:tenantId,jurisdiction:'CA-BC',version:'v1',sector},mockConfig.apiBaseUrl);
    expect(refreshed.didDocument?.service).toEqual(expected);
    expect(JSON.stringify(refreshed.didDocument?.service)).not.toContain('/cds-CA/');
  });

  it('[1.2a TENANT] migrates stale canonical twin routes without requiring split-runtime configuration', async () => {
    const tenantId = 'VATES-G02793480';
    const sector = GatewaySector.HEALTH_CARE;
    const tenantVaultId = tenantUtils.getTenantVaultId(sector, tenantId);
    const hostCollectionName = await mockTenantsCacheManager.getCollectionName('host') as string;
    const claims: ClaimsRecord = {
      [SchemaOrgOrganizationClaim.AlternateName]: tenantId,
      [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
      [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
      [SchemaOrgOrganizationClaim.IdentifierValue]: tenantId,
      [SchemaOrgOrganizationClaim.Url]: SAFE.httpsBaseUrl,
      [SchemaOrgServiceClaim.Category]: sector,
    };
    const did = `did:web:tenant.example:${tenantId}`;
    const customService = {
      id: `${did}#custom-audit`,
      type: 'AuditService',
      serviceEndpoint: 'https://audit.tenant.example/events',
    };
    const obsoleteCompositionSearch = {
      id: `${did}#digitaltwin:org.hl7.fhir.r4:composition:_search`,
      type: 'ApiService',
      serviceEndpoint: `https://tenant.example/${tenantId}/cds-ES/v1/${sector}/digitaltwin/org.hl7.fhir.r4/Composition/_search`,
    };
    const stored = await mockKmsService.protectConfidentialData({
      id: tenantVaultId,
      status: 'active',
      sequence: 0,
      content: {
        status: 'active',
        claims,
        didConfig: { service: [] },
        didDocument: {
          '@context': 'https://www.w3.org/ns/did/v1',
          id: did,
          service: [obsoleteCompositionSearch, customService],
        },
      },
    } as ConfidentialStorageDoc, 'host');
    await vaultRepository.put(hostCollectionName, [stored], getEnvSectionId('tenants'));
    expect(await hostingManager.reconcileTenantServiceCatalog()).toBe(1);

    const refreshed = await vaultRepository.get(
      hostCollectionName,
      tenantVaultId,
      getEnvSectionId('tenants'),
    ) as ConfidentialStorageDoc;
    const services = (refreshed.content as any).didDocument.service as any[];
    expect(services.some(service =>
      service.id.endsWith('#digitaltwin:org.hl7.fhir.r4:researchsubject:_search'))).toBe(true);
    expect(services.some(service =>
      service.id.endsWith('#digitaltwin:org.hl7.fhir.r4:composition:_search'))).toBe(false);
    expect(services).toContainEqual(customService);
  });

  it('[1.2b TENANT] repairs a stale operational catalog when the public DID catalog is already canonical', async () => {
    const tenantId = 'VATES-G02793479';
    const sector = 'animal-research' as GatewaySector;
    const tenantVaultId = tenantUtils.getTenantVaultId(sector, tenantId);
    const hostCollectionName = await mockTenantsCacheManager.getCollectionName('host') as string;
    const claims: ClaimsRecord = {
      [SchemaOrgOrganizationClaim.AlternateName]: tenantId,
      [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
      [SchemaOrgOrganizationClaim.IdentifierType]: 'VAT',
      [SchemaOrgOrganizationClaim.IdentifierValue]: tenantId,
      [SchemaOrgOrganizationClaim.Url]: SAFE.httpsBaseUrl,
      [SchemaOrgServiceClaim.Category]: sector,
    };
    const did = `did:web:sos-gw.unid.online:${tenantId}`;
    const canonicalConfig = initializeTenantServicesConfig(sector, []);
    const canonicalPublicServices = populateDidDocumentServices(
      did,
      SAFE.httpsBaseUrl,
      canonicalConfig,
      true,
      { alternateName: tenantId, jurisdiction: 'ES', version: 'v1', sector },
      SAFE.httpsBaseUrl,
    );
    const stored = await mockKmsService.protectConfidentialData({
      id: tenantVaultId,
      status: 'active',
      sequence: 0,
      content: {
        status: 'active',
        claims,
        didConfig: { service: [] },
        didDocument: {
          '@context': 'https://www.w3.org/ns/did/v1',
          id: did,
          service: canonicalPublicServices,
        },
      },
    } as ConfidentialStorageDoc, 'host');
    await vaultRepository.put(hostCollectionName, [stored], getEnvSectionId('tenants'));

    expect(await hostingManager.reconcileTenantServiceCatalog()).toBe(1);

    const refreshed = await vaultRepository.get(
      hostCollectionName,
      tenantVaultId,
      getEnvSectionId('tenants'),
    ) as ConfidentialStorageDoc;
    expect((refreshed.content as any).didConfig.service).toEqual(canonicalConfig);
    expect((refreshed.content as any).didConfig.service).toEqual(expect.arrayContaining([
      expect.objectContaining({
        selector: expect.objectContaining({ section: 'individual', format: 'org.schema' }),
        serviceEndpoint: 'Organization',
        actions: expect.arrayContaining(['_search']),
      }),
    ]));
  });

  it('[5 TENANT (Happy Path): should create full tenant config and protect it', async () => {
    // PRE-CONDITION: Ensure host vault exists before creating a tenant.
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    
    const putSpy = jest.spyOn(vaultRepository, 'put');
    const initialProtectCalls = mockKmsService.protectConfidentialData.mock.calls.length;

    const job = testBaseJobForClaims(testClaimsTenant1Registration);
    const createVaultSpy = jest.spyOn(vaultRepository, 'createNewVault');

    const responsePayload = await hostingManager.process(job);
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    expect(entry.type).toBe('Organization-registration-offer-v1.0');

    // Verify the provisional document was created in the host's vault
    const tenantVaultId = tenantUtils.getTenantVaultId(
      testClaimsTenant1Registration[SchemaOrgServiceClaim.Category] as GatewaySector,
      testClaimsTenant1Registration[SchemaOrgOrganizationClaim.AlternateName]
    );
    const provisionalDoc = await vaultRepository.get(
      await mockTenantsCacheManager.getCollectionName('host') as string,
      tenantVaultId,
      getEnvSectionId('tenants')
    ) as ConfidentialStorageDoc;
    expect(provisionalDoc).toBeDefined();
    expect(provisionalDoc.content).toBeDefined();
    expect(provisionalDoc.content!.status).toBe('pending');
    expect(provisionalDoc.content!.claims[SchemaOrgOrganizationClaim.LegalName]).toBe(testTenant1LegalName);

    // In the initial registration, no vault is created for the tenant yet.
    expect(createVaultSpy).not.toHaveBeenCalled();
    // Keys are not provisioned until the order is processed.
    expect(mockKmsService.provisionKeys).not.toHaveBeenCalledWith(tenantVaultId);
  });

  it('[ledger] registers organization, keys, bindings and artifacts on identity-local', async () => {
    mockConfig.networkMode = 'local-network';
    mockConfig.ledger = {
      enabled: true,
      mspId: 'Org1MSP',
      chaincodeName: 'organization-sc',
      schemaUrl: 'https://schema.example.org/organization',
    };
    const createOrganizationSpy = jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization').mockResolvedValue({ created: true, asset: {} });
    const registerKeySpy = jest.spyOn(ManageAssetCryptographicKey.prototype, 'ensureKey').mockResolvedValue({ created: true, asset: {} });
    const upsertBindingSpy = jest.spyOn(ManageAssetSubjectKeyBinding.prototype, 'upsertSubjectKeyBinding').mockResolvedValue({} as any);
    const upsertArtifactSpy = jest.spyOn(ManageAssetArtifact.prototype, 'upsertArtifact').mockResolvedValue({} as any);
    const createArtifactEventSpy = jest.spyOn(ManageAssetArtifactEvent.prototype, 'createArtifactEvent').mockResolvedValue({} as any);

    const signingJwk = {
      kid: 'sig-key-1',
      kty: 'EC',
      crv: 'P-256',
      x: 'f83OJ3D2xF4nA6J9x6fW3f0r0nD2wU6s5n4b3a2Z1YQ',
      y: 'x_FEzRu9QkMNFcM8Qk4HkncNHNrF4Pjk6HoydxHDB6Q',
      use: 'sig',
      alg: 'ES256',
    } as any;
    const encryptionJwk = {
      kid: 'enc-key-1',
      kty: 'EC',
      crv: 'P-256',
      x: '2hJf4nA6J9x6fW3f0r0nD2wU6s5n4b3a2Z1YQf83OJ3',
      y: '7hJf4nA6J9x6fW3f0r0nD2wU6s5n4b3a2Z1YQf83OJ3',
      use: 'enc',
      alg: 'ECDH-ES',
    } as any;
    const signedHash = 'signed-pdf-hash-001';
    const unsignedHash = 'unsigned-pdf-hash-001';
    const ledgerOrgId = 'urn:org:tax:acme-id';

    await registerOrganizationOnLedger({
      ledgerConfig: mockConfig.ledger,
      hostJurisdiction: mockConfig.host.jurisdiction,
      namespace: mockConfig.namespace,
      hostExternalDomain: mockConfig.hostExternalDomain,
      logger: mockLogger,
      orgId: 'ignored-legacy-org-id',
      organization: {
        id: 'urn:test:org:acme-id',
        type: 'Organization',
        meta: {
          claims: {
            [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
            [SchemaOrgOrganizationClaim.IdentifierValue]: 'acme-id',
            [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
            [SchemaOrgOrganizationClaim.AlternateName]: 'acme-id',
          },
        },
      } as any,
      config: {
        governanceVc: { id: 'urn:vc:governance:1' } as any,
        selfDescriptionVc: { id: 'urn:vc:self-description:1' } as any,
        didDocument: {
          id: 'did:web:api.acme.org',
          verificationMethod: [
            { id: 'did:web:api.acme.org#sig-key-1', publicKeyJwk: signingJwk as any },
            { id: 'did:web:api.acme.org#enc-key-1', publicKeyJwk: encryptionJwk as any },
          ],
        },
      } as any,
      evidence: [{
        digest: [
          { type: 'DocumentHash', hashAlg: 'SHA256', hashValue: unsignedHash },
          { type: 'SignedDocumentHash', hashAlg: 'SHA256', hashValue: signedHash },
        ],
        signature: { type: 'pdf-pades', signatureValue: 'mock-signature' },
        x5c: ['leaf-cert', 'issuer-cert'],
      }] as any,
      role: 'tenant',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
    });

    expect(createOrganizationSpy).toHaveBeenCalledTimes(1);
    expect(createOrganizationSpy).toHaveBeenCalledWith('Org1MSP', ledgerOrgId, expect.objectContaining({
      orgId: ledgerOrgId,
      vc: expect.objectContaining({
        id: 'urn:vc:governance:1',
      }),
    }));

    const signingThumbprint = toJwkThumbprintSha256Urn(signingJwk as any);
    const encryptionThumbprint = toJwkThumbprintSha256Urn(encryptionJwk as any);

    expect(registerKeySpy).toHaveBeenCalledTimes(2);
    expect(registerKeySpy).toHaveBeenNthCalledWith(1, 'Org1MSP', signingThumbprint, expect.objectContaining({
      keyId: signingThumbprint,
      orgId: ledgerOrgId,
      kid: 'sig-key-1',
      use: 'sig',
      purpose: 'organization-signing',
    }));
    expect(registerKeySpy).toHaveBeenNthCalledWith(2, 'Org1MSP', encryptionThumbprint, expect.objectContaining({
      keyId: encryptionThumbprint,
      orgId: ledgerOrgId,
      kid: 'enc-key-1',
      use: 'enc',
      purpose: 'organization-encryption',
    }));

    expect(upsertBindingSpy).toHaveBeenCalledTimes(2);
    expect(upsertBindingSpy).toHaveBeenNthCalledWith(1, 'Org1MSP', `organization_${ledgerOrgId}__${signingThumbprint}`, expect.objectContaining({
      subjectType: 'organization',
      subjectId: ledgerOrgId,
      keyId: signingThumbprint,
      relationship: 'organization-signing',
      status: 'active',
    }));
    expect(upsertBindingSpy).toHaveBeenNthCalledWith(2, 'Org1MSP', `organization_${ledgerOrgId}__${encryptionThumbprint}`, expect.objectContaining({
      subjectType: 'organization',
      subjectId: ledgerOrgId,
      keyId: encryptionThumbprint,
      relationship: 'organization-encryption',
      status: 'active',
    }));

    const sectorOrganizationUrn = buildLegalSectorOrganizationUrn({
      sector: GatewaySector.HEALTH_CARE,
      country: 'ES',
      identifierType: 'TAX',
      identifierValue: 'acme-id',
    });
    const sectorBindingId = buildLegalSectorOrganizationAssetId(sectorOrganizationUrn);
    expect(upsertArtifactSpy).toHaveBeenCalledTimes(2);
    expect(upsertArtifactSpy).toHaveBeenCalledWith('Org1MSP', sectorBindingId, expect.objectContaining({
      artifactId: sectorBindingId,
      hash: buildPublicAliasLedgerAssetId('did:web:api.acme.org'),
      hashAlg: 'sha3-384-multihash',
      artifactType: 'organization-sector-hosting-binding',
      declaredBy: ledgerOrgId,
      declaredByType: 'tenant',
      status: 'validated',
      meta: {
        attributes: expect.objectContaining({
          organizationId: ledgerOrgId,
          legalSectorOrganizationUrn: sectorOrganizationUrn,
          sector: GatewaySector.HEALTH_CARE,
          tenantDid: 'did:web:api.acme.org',
          providerDomain: mockConfig.hostExternalDomain,
        }),
      },
    }));
    expect(upsertArtifactSpy).toHaveBeenCalledWith('Org1MSP', `artifact_sha256_${signedHash}`, expect.objectContaining({
      artifactId: `artifact_sha256_${signedHash}`,
      hash: signedHash,
      hashAlg: 'sha256',
      artifactType: 'pdf',
      declaredBy: ledgerOrgId,
      declaredByType: 'tenant',
      status: 'declared',
      meta: expect.objectContaining({
        attributes: expect.objectContaining({
          unsignedDocumentHash: unsignedHash,
          signatureType: 'pdf-pades',
        }),
      }),
    }));

    expect(createArtifactEventSpy).toHaveBeenCalledTimes(1);
    expect(createArtifactEventSpy).toHaveBeenCalledWith('Org1MSP', expect.stringContaining(`artifact_sha256_${signedHash}__signature-observed-`), expect.objectContaining({
      artifactId: `artifact_sha256_${signedHash}`,
      eventType: 'declaration',
      eventSubType: 'pdf-signature-observed',
      actor: ledgerOrgId,
      actorType: 'tenant',
      artifactHash: signedHash,
      artifactHashAlg: 'sha256',
      status: 'active',
    }));
  });

  it('[ledger] falls back to verificationMethod id when a JWK thumbprint is unavailable', async () => {
    mockConfig.networkMode = 'local-network';
    mockConfig.ledger = {
      enabled: true,
      mspId: 'Org1MSP',
      chaincodeName: 'organization-sc',
      schemaUrl: 'https://schema.example.org/organization',
    };
    jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization').mockResolvedValue({ created: true, asset: {} });
    const registerKeySpy = jest.spyOn(ManageAssetCryptographicKey.prototype, 'ensureKey').mockResolvedValue({ created: true, asset: {} });
    const upsertBindingSpy = jest.spyOn(ManageAssetSubjectKeyBinding.prototype, 'upsertSubjectKeyBinding').mockResolvedValue({} as any);
    jest.spyOn(ManageAssetArtifact.prototype, 'upsertArtifact').mockResolvedValue({} as any);
    jest.spyOn(ManageAssetArtifactEvent.prototype, 'createArtifactEvent').mockResolvedValue({} as any);
    const ledgerOrgId = 'urn:org:tax:fallback-org';
    await registerOrganizationOnLedger({
      ledgerConfig: mockConfig.ledger,
      hostJurisdiction: mockConfig.host.jurisdiction,
      namespace: mockConfig.namespace,
      hostExternalDomain: mockConfig.hostExternalDomain,
      logger: mockLogger,
      orgId: 'legacy-fallback-id',
      organization: {
        id: 'urn:test:org:fallback',
        type: 'Organization',
        meta: {
          claims: {
            [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
            [SchemaOrgOrganizationClaim.IdentifierValue]: 'fallback-org',
            [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
            [SchemaOrgOrganizationClaim.AlternateName]: 'fallback-org',
          },
        },
      } as any,
      config: {
        governanceVc: { id: 'urn:vc:governance:fallback' } as any,
        didDocument: {
          id: 'did:web:fallback.example.org',
          verificationMethod: [
            {
              id: 'did:web:fallback.example.org#sig-akp',
              publicKeyJwk: {
                kid: 'sig-akp',
                use: 'sig',
              } as any,
            },
            {
              id: 'did:web:fallback.example.org#enc-okp',
              publicKeyJwk: {
                kid: 'enc-okp',
                use: 'enc',
              } as any,
            },
          ],
        },
      } as any,
      role: 'tenant',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
    });

    expect(registerKeySpy).toHaveBeenNthCalledWith(1, 'Org1MSP', 'did:web:fallback.example.org#sig-akp', expect.objectContaining({
      keyId: 'did:web:fallback.example.org#sig-akp',
      kid: 'sig-akp',
      thumbprint: undefined,
    }));
    expect(registerKeySpy).toHaveBeenNthCalledWith(2, 'Org1MSP', 'did:web:fallback.example.org#enc-okp', expect.objectContaining({
      keyId: 'did:web:fallback.example.org#enc-okp',
      kid: 'enc-okp',
      thumbprint: undefined,
    }));
    expect(upsertBindingSpy).toHaveBeenNthCalledWith(1, 'Org1MSP', `organization_${ledgerOrgId}__did:web:fallback.example.org#sig-akp`, expect.objectContaining({
      subjectId: ledgerOrgId,
      keyId: 'did:web:fallback.example.org#sig-akp',
      meta: expect.objectContaining({
        attributes: expect.objectContaining({
          thumbprintMissing: true,
        }),
      }),
    }));
    expect(upsertBindingSpy).toHaveBeenNthCalledWith(2, 'Org1MSP', `organization_${ledgerOrgId}__did:web:fallback.example.org#enc-okp`, expect.objectContaining({
      subjectId: ledgerOrgId,
      keyId: 'did:web:fallback.example.org#enc-okp',
      meta: expect.objectContaining({
        attributes: expect.objectContaining({
          thumbprintMissing: true,
        }),
      }),
    }));
  });

  // Regression: the public and hosted did:web aliases expose the same physical
  // JWKs. Fabric asset ids are JWK thumbprints, so aliases must not submit the
  // same key twice in one activation transaction.
  it('[ledger] registers one key and binding for aliased verification methods that share a JWK thumbprint', async () => {
    mockConfig.networkMode = 'local-network';
    mockConfig.ledger = {
      enabled: true,
      mspId: 'Org1MSP',
      chaincodeName: 'organization-sc',
      schemaUrl: 'https://schema.example.org/organization',
    };
    jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization').mockResolvedValue({ created: true, asset: {} });
    const ensureKeySpy = jest.spyOn(ManageAssetCryptographicKey.prototype, 'ensureKey').mockResolvedValue({ created: true, asset: {} });
    const upsertBindingSpy = jest.spyOn(ManageAssetSubjectKeyBinding.prototype, 'upsertSubjectKeyBinding').mockResolvedValue({} as any);
    const sharedJwk = {
      kid: 'shared-signing-key',
      kty: 'EC',
      crv: 'P-256',
      x: 'f83OJ3D2xF4nA6J9x6fW3f0r0nD2wU6s5n4b3a2Z1YQ',
      y: 'x_FEzRu9QkMNFcM8Qk4HkncNHNrF4Pjk6HoydxHDB6Q',
      use: 'sig',
      alg: 'ES256',
    } as any;
    const publicDid = 'did:web:globaldatacare.es:onehealth-research:organization:taxid:VATES-B42215152';
    const hostedDid = 'did:web:uhc-gw.unid.online:VATES-B42215152:cds-ES:v1:onehealth-research';
    const ledgerOrgId = 'urn:org:tax:VATES-B42215152';

    await registerOrganizationOnLedger({
      ledgerConfig: mockConfig.ledger,
      hostJurisdiction: mockConfig.host.jurisdiction,
      namespace: mockConfig.namespace,
      hostExternalDomain: mockConfig.hostExternalDomain,
      logger: mockLogger,
      orgId: ledgerOrgId,
      organization: {
        id: ledgerOrgId,
        type: 'Organization',
        meta: {
          claims: {
            [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
            [SchemaOrgOrganizationClaim.IdentifierValue]: 'VATES-B42215152',
          },
        },
      } as any,
      config: {
        governanceVc: { id: 'urn:vc:governance:aliased-did' } as any,
        didDocument: {
          id: publicDid,
          alsoKnownAs: [hostedDid],
          verificationMethod: [
            { id: `${publicDid}#${sharedJwk.kid}`, publicKeyJwk: sharedJwk },
            { id: `${hostedDid}#${sharedJwk.kid}`, publicKeyJwk: { ...sharedJwk } },
          ],
        },
      } as any,
      role: 'tenant',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
    });

    const keyId = toJwkThumbprintSha256Urn(sharedJwk);
    expect(ensureKeySpy).toHaveBeenCalledTimes(1);
    expect(ensureKeySpy).toHaveBeenCalledWith('Org1MSP', keyId, expect.objectContaining({
      keyId,
      orgId: ledgerOrgId,
    }));
    expect(upsertBindingSpy).toHaveBeenCalledTimes(1);
    expect(upsertBindingSpy).toHaveBeenCalledWith(
      'Org1MSP',
      `organization_${ledgerOrgId}__${keyId}`,
      expect.objectContaining({
        keyId,
        meta: {
          attributes: expect.objectContaining({
            verificationMethodId: `${publicDid}#${sharedJwk.kid}`,
            verificationMethodIds: [
              `${publicDid}#${sharedJwk.kid}`,
              `${hostedDid}#${sharedJwk.kid}`,
            ],
          }),
        },
      }),
    );
  });

  // Fabric Gateway puts deterministic chaincode failures in endorsement
  // details while its top-level message remains a generic gRPC ABORTED.
  it('[ledger] maps a structured Fabric organization conflict detail to 409', async () => {
    mockConfig.ledger = {
      enabled: true,
      mspId: 'Org1MSP',
      chaincodeName: 'organization-sc',
      schemaUrl: 'https://schema.example.org/organization',
    };
    const conflict = Object.assign(
      new Error('10 ABORTED: failed to collect enough transaction endorsements'),
      {
        code: 10,
        details: [{
          address: 'peer0:7051',
          mspId: 'Org1MSP',
          message: 'chaincode response 500, ORGANIZATION_CONFLICT:urn:org:tax:VATES-B42215152',
        }],
      },
    );
    jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization').mockRejectedValue(conflict);

    await expect(registerOrganizationOnLedger({
      ledgerConfig: mockConfig.ledger,
      hostJurisdiction: mockConfig.host.jurisdiction,
      namespace: mockConfig.namespace,
      hostExternalDomain: mockConfig.hostExternalDomain,
      logger: mockLogger,
      orgId: 'urn:org:tax:VATES-B42215152',
      organization: {
        id: 'urn:org:tax:VATES-B42215152',
        type: 'Organization',
        meta: {
          claims: {
            [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
            [SchemaOrgOrganizationClaim.IdentifierValue]: 'VATES-B42215152',
          },
        },
      } as any,
      config: {
        governanceVc: { id: 'urn:vc:governance:conflicting-org' } as any,
      } as any,
      role: 'tenant',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
    })).rejects.toMatchObject({
      code: 'conflict',
      status: '409',
    });
  });

  // A generic endorsement failure has no stable domain-conflict token and may
  // be caused by peer availability or policy, so callers must not receive 409.
  it('[ledger] keeps an unclassified Fabric ABORTED endorsement failure as 500', async () => {
    mockConfig.ledger = {
      enabled: true,
      mspId: 'Org1MSP',
      chaincodeName: 'organization-sc',
      schemaUrl: 'https://schema.example.org/organization',
    };
    jest.spyOn(ManageAssetOrganization.prototype, 'ensureOrganization').mockRejectedValue(
      new Error('10 ABORTED: failed to collect enough transaction endorsements'),
    );

    await expect(registerOrganizationOnLedger({
      ledgerConfig: mockConfig.ledger,
      hostJurisdiction: mockConfig.host.jurisdiction,
      namespace: mockConfig.namespace,
      hostExternalDomain: mockConfig.hostExternalDomain,
      logger: mockLogger,
      orgId: 'urn:org:tax:VATES-B42215152',
      organization: {
        id: 'urn:org:tax:VATES-B42215152',
        type: 'Organization',
        meta: {
          claims: {
            [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
            [SchemaOrgOrganizationClaim.IdentifierValue]: 'VATES-B42215152',
          },
        },
      } as any,
      config: {
        governanceVc: { id: 'urn:vc:governance:retryable-endorsement' } as any,
      } as any,
      role: 'tenant',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
    })).rejects.toMatchObject({
      code: 'exception',
      status: '500',
    });
  });

  it('[5.1 TENANT] derives alternateName from identifier.value for legal organizations when omitted', async () => {
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();

    const { [SchemaOrgOrganizationClaim.AlternateName]: _ignored, ...claimsWithoutAlternateName } = testClaimsTenant1Registration;
    const job = testBaseJobForClaims(claimsWithoutAlternateName as ClaimsRecord);

    const responsePayload = await hostingManager.process(job);
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');

    const expectedAlternateName = String(claimsWithoutAlternateName[SchemaOrgOrganizationClaim.IdentifierValue]);
    expect(entry.resource?.meta?.claims?.[SchemaOrgOrganizationClaim.AlternateName]).toBe(expectedAlternateName);

    const tenantVaultId = tenantUtils.getTenantVaultId(
      claimsWithoutAlternateName[SchemaOrgServiceClaim.Category] as GatewaySector,
      expectedAlternateName,
    );
    const provisionalDoc = await vaultRepository.get(
      await mockTenantsCacheManager.getCollectionName('host') as string,
      tenantVaultId,
      getEnvSectionId('tenants')
    ) as ConfidentialStorageDoc;

    expect(provisionalDoc).toBeDefined();
    expect(provisionalDoc.content?.claims?.[SchemaOrgOrganizationClaim.AlternateName]).toBe(expectedAlternateName);
  });

  it("[3 DEMO: should use a non-UUID identifier directly in 'demo' mode", async () => {
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    const demoClaims = { ...testClaimsTenant1Registration, [SchemaOrgPersonClaim.Identifier]: testTenant1Data.member.admin1.mockedUuid };
    const job = testBaseJobForClaims(demoClaims);
    (uuidValidate as jest.Mock).mockReturnValue(false);

    const responsePayload = await hostingManager.process(job, 'demo');
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    expect(entry.type).toBe('Organization-registration-offer-v1.0');
  });

  it("[2] TENANT: should generate a new UUID for an invalid identifier", async () => {
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    const invalidClaims = { ...testClaimsTenant1Registration, [SchemaOrgPersonClaim.Identifier]: 'invalid-uuid-format' };
    const job = testBaseJobForClaims(invalidClaims);
    (uuidValidate as jest.Mock).mockReturnValue(false);

    const responsePayload = await hostingManager.process(job);
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    expect(entry.type).toBe('Organization-registration-offer-v1.0');
  });

  it("[4] TENANT: should generate a new UUID if identifier claim is missing", async () => {
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    const { [SchemaOrgPersonClaim.Identifier]: _, ...noIdClaims } = testClaimsTenant1Registration;
    const job = testBaseJobForClaims(noIdClaims as ClaimsRecord);
    (uuidv4 as jest.Mock).mockReturnValue('new-mocked-uuid-v4');

    const responsePayload = await hostingManager.process(job);
    const entry = responsePayload.body.data[0];
    expect(entry.response.status).toBe('201');
    expect(entry.type).toBe('Organization-registration-offer-v1.0');
  });

  it("[6] TENANT: should produce an error entry for an invalid alternateName format", async () => {
    const job = testBaseJobForClaims(testClaimsTenant1AlternateNameInvalidPrefix);

    const responsePayload = await hostingManager.process(job);
    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('400');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain('Invalid alternateName');
  });

  it("[7] TENANT: should produce an error entry if vaultId already exists", async () => {
    const vaultExistsSpy = jest.spyOn(vaultRepository, 'vaultExists').mockResolvedValue(true);
    const job = testBaseJobForClaims(testClaimsTenant1Registration);

    const responsePayload = await hostingManager.process(job);

    const sector = testClaimsTenant1Registration[SchemaOrgServiceClaim.Category] as GatewaySector;
    const alternateName = testClaimsTenant1Registration[SchemaOrgOrganizationClaim.AlternateName];
    const expectedVaultId = tenantUtils.getTenantVaultId(sector, alternateName);

    expect(vaultExistsSpy).toHaveBeenCalledWith(expectedVaultId);
    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('409');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain(`a vault for '${expectedVaultId}' already exists`);
  });
  
  it("[8 TENANT: should produce an error entry if identifier and country combination already exists", async () => {
    // PRE-CONDITION: Ensure host vault exists
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    
    // Arrange: Simulate that the vault for this tenant already exists.
    jest.spyOn(vaultRepository, 'vaultExists').mockResolvedValue(true);
    
    const job = testBaseJobForClaims(testClaimsTenant1Registration);

    // Act
    const responsePayload = await hostingManager.process(job);

    // Assert
    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('409');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain('already exists');
  });

  it('[9] TENANT: should produce an error entry if sector claim contains multiple values', async () => {
    const claimsWithMultipleSectors = {
      ...testClaimsTenant1Registration,
      [SchemaOrgServiceClaim.Category]: 'health-care,insurance',
    };
    const job = testBaseJobForClaims(claimsWithMultipleSectors);
    
    const responsePayload = await hostingManager.process(job);
    
    const errorEntry = responsePayload.body.data[0];
    expect(errorEntry.response.status).toBe('400');
    expect(errorEntry.response.outcome.issue[0].diagnostics).toContain('Multiple sectors (comma-separated) are not allowed');
    expect(errorEntry.response.outcome.issue[0].code).toBe('value');
  });

  it('[10] TENANT: should persist all original claims in the tenant configuration', async () => {
    // PRE-CONDITION: Ensure host vault exists before creating a tenant.
    await hostingManager.bootstrapHost(testClaimsHostInitialization);
    await mockTenantsCacheManager.loadHost();
    const initialProtectCalls = mockKmsService.protectConfidentialData.mock.calls.length;

    const job = testBaseJobForClaims(testClaimsTenant1Registration);

    await hostingManager.process(job);

    // In the Offer/Order flow, only a provisional document is created initially.
    // We expect one call to protect this provisional document.
    expect(mockKmsService.protectConfidentialData).toHaveBeenCalledTimes(initialProtectCalls + 1);

    // The call should be for the tenant's provisional registration document.
    const docToProtect = mockKmsService.protectConfidentialData.mock.calls[initialProtectCalls][0];
    const provisionalConfig = docToProtect.content as EntityConfig;

    expect(provisionalConfig.claims).toBeDefined();
    const claims = provisionalConfig.claims as ClaimsRecord;

    // Check that all original claims are preserved in the provisional record.
    expect(claims[SchemaOrgOrganizationClaim.LegalName]).toBe(
      testClaimsTenant1Registration[SchemaOrgOrganizationClaim.LegalName],
    );
    expect(claims[SchemaOrgServiceClaim.Category]).toBe(
      testClaimsTenant1Registration[SchemaOrgServiceClaim.Category],
    );
    expect(claims[SchemaOrgPersonClaim.Email]).toBe(testClaimsTenant1Registration[SchemaOrgPersonClaim.Email]);
  });

  it('[ledger] updates the current provider under one stable sector organization asset', async () => {
    // The smart-contract API is unchanged: artifact-sc receives the stable
    // sector/legal key and the GW replaces only its current provider binding.
    const upsertArtifactSpy = jest.spyOn(ManageAssetArtifact.prototype, 'upsertArtifact').mockResolvedValue({} as any);
    const claims = {
      [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
      [SchemaOrgOrganizationClaim.IdentifierValue]: 'acme-id',
      [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
    };
    const sectorUrn = buildLegalSectorOrganizationUrn({
      sector: GatewaySector.HEALTH_CARE,
      country: 'ES',
      identifierType: 'TAX',
      identifierValue: 'acme-id',
    });
    const artifactId = buildLegalSectorOrganizationAssetId(sectorUrn);
    const tenantDid = 'did:web:provider.example.org:acme-id:cds-ES:v1:health-care';

    await upsertOrganizationSectorHostingBindingOnLedger({
      mspId: 'Host1MSP',
      channelName: 'identity-eu',
      organizationId: 'urn:org:tax:acme-id',
      organizationClaims: claims,
      tenantDid,
      providerDomain: 'provider.example.org',
      sector: GatewaySector.HEALTH_CARE,
      jurisdiction: 'ES',
      status: 'validated',
    });

    expect(upsertArtifactSpy).toHaveBeenCalledWith('Host1MSP', artifactId, expect.objectContaining({
      artifactId,
      hash: buildPublicAliasLedgerAssetId(tenantDid),
      artifactType: 'organization-sector-hosting-binding',
      status: 'validated',
    }));
  });
});
