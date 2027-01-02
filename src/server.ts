import { resolveOrganizationRecipient, type FindOrganizationRecipientRegistrations } from './services/organization-recipient-discovery';
import { createOrganizationRecipientBindingVerifier } from './services/verify-organization-recipient-ledger';
import { createReviewedWalletAuthority, readReviewedWalletAuthority } from './services/ReviewedWalletAuthority';
import { EudiVerifierClient, loadOpenId4VciAuthorizationProvider } from 'antifraud-sdk-node-ts';
import { signTenantBackendAssertion } from './services/ClearingHouseService';
import { createHash } from 'node:crypto';
import { createFirestoreWalletOfferStore } from './adapters/professional-wallet-offer-store-firestore';
import { createMemoryWalletOfferStore } from './adapters/professional-wallet-offer-store-mem';
import { createProfessionalWalletRouter, readProfessionalWalletProfile, resolveProfessionalWalletEs256TenantVaultId, type EmployerWalletProfile, type ProfessionalWalletAuthorizationCode } from './routes/professional-wallet';
import { ProfessionalWalletIssuanceManager, type EmployerIdentityWalletApproval, type EmployerQualificationWalletApproval } from './managers/ProfessionalWalletIssuanceManager';
import { ProofOfAgeWalletIssuanceManager } from './managers/ProofOfAgeWalletIssuanceManager';
import { GaiaXComplianceManager } from './managers/GaiaXComplianceManager';
import { GaiaXComplianceService } from './services/GaiaXComplianceService';
import { TenantPresentationVerificationManager } from './managers/TenantPresentationVerificationManager';
import { EquipmentReservationManager } from './managers/EquipmentReservationManager';
import { configuredEquipmentTrust } from './services/tenant-clearing-house-trust';
import { composeHostDidWebId } from './utils/did-backend';
import { decodeJwt, type JSONWebKeySet } from 'jose';
import { isLocalDemoSecurityMode, assertConfiguredRuntimeSecurityProfile } from './security/runtime-security-policy';
const isTestEnv = process.env.NODE_ENV === 'test' || process.env.JEST_WORKER_ID !== undefined;

import { createApp, resolveRequestBodyLimit } from './app';
import * as express from 'express';
import { createServer } from 'node:http';


import { getGatewayFirestore, initializeFirebase } from './utils/firebase';

// Initialize Firebase Admin SDK early if configured
if (!isTestEnv && (
  process.env.DB_PROVIDER === 'firestore'
  || process.env.STORAGE_PROVIDER === 'gcs'
  || process.env.ASYNC_RESPONSE_STORE_PROVIDER === 'firestore'
)) {
  initializeFirebase();
}

import { Worker } from './worker';
import { configureDemoEmergencyPanelRouter } from './routes/demo-emergency-panel';
import { configureSubjectIndexMatchRouter } from './routes/subject-index-match';
import { createApiRouter } from './routes/api';
import { createPersonalImagingStudyRouter } from './routes/personal-imaging-study';
import { createPersonalImagingStudyAuthorization } from './services/personal-imaging-study-authorization';
import { ImagingStudyImportManager } from './managers/ImagingStudyImportManager';
import { ImagingStudyInstanceVault } from './services/ImagingStudyInstanceVault';
import { createIncidentDeviceSmartAuthentication } from './services/IncidentDeviceSmartAuthentication';
import { createPatientDeviceAssociationRuntime } from './bootstrap/patient-device-association-runtime';
import { configurePatientDeviceAssociationCatalog } from './bootstrap/patient-device-association-catalog';
import { createPatientDeviceAssociationSubjectResolver } from './bootstrap/patient-device-association-subject';
import { professionalAssurance } from './services/LedgerPresentationVerifier';
import { parseClinicalDeviceAssignmentScope } from './services/clinical-device-assignment-scope';
import { loadRegisteredIndividualMemberAuthority } from './services/registered-individual-member-authority';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { normalizeConsentActorRole } from './utils/consent';
import { getTenantVaultId } from './utils/tenant';
import { getEnvSectionId } from './utils/section-env';
import { AppointmentReminderWorker } from './services/AppointmentReminderWorker';
import { hasCurrentBreakGlassConsent } from './security/break-glass';
import { createDiscoveryRouter } from './routes/discovery';
import { DiscoveryService } from './services/DiscoveryService';
import { IKmsService } from './gdc-backend-utils-node/models/IKmsService';
import { IVaultRepository } from './database/repositories/vault/vault.repository';
import { ManagerRegistry } from './managers/registry';
import { HostingManager } from './managers/HostingManager';
import { TenantsCacheManager } from './managers/TenantsCacheManager';
import { EmployeeManager } from './managers/EmployeeManager';
import { IcaManager } from './managers/IcaManager';
import { MessagingManager } from './managers/MessagingManager';
import { IndividualManager } from './managers/IndividualManager';
import { CredentialManager } from './managers/CredentialManager';
import { CompositionManager } from './managers/CompositionManager';
import { BlockchainAdapterMem } from './adapters/BlockchainAdapterMem';
import { CredentialLedgerAdapterMem } from './adapters/CredentialLedgerAdapterMem';
import { createNetworkRouter } from './routes/network';
import { assertStripeWebhookConfig, createWebhooksRouter } from './routes/webhooks';
import { IBlockchainAdapter } from './adapters/IBlockchainAdapter';
import { CommunicationManager, type DeviceCollectionImport } from './managers/CommunicationManager';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { createPatientDeviceCommunicationImport } from './bootstrap/patient-device-communication-import';
import { requireRegisteredIndividualController } from './utils/appointment-scheduling-authority';
import { DocumentReferenceManager } from './managers/DocumentReferenceManager';
import { DeviceRegistrationManager } from './managers/DeviceRegistrationManager';
import { IAuthorizationManager } from './managers/auth/IAuthorizationManager';
import { createFhirRouter } from './routes/fhir';
import { createGlobalErrorHandler } from './middlewares/global-error-handler';
import * as path from 'path';
import { resolveHostPhysicalCollectionName, resolveStorageScope } from './config/storage-layout';
import { assertLedgerGenesisVerificationMode } from './blockchain/fabric/v3/fabric-target-policy';
import {
  parseExpectedChannelBindings,
  verifyLedgerChannelGenesis,
  initializeRuntimeAfterLedgerProtection,
} from './services/ledger-channel-binding';
import * as swaggerUi from 'swagger-ui-express';
import { LicenseManager } from './managers/LicenseManager';
import { TokenManager } from './managers/TokenManager';
import { createAuthRouter } from './routes/auth';
import { OpenIdAuthManager } from './managers/OpenIdAuthManager';
import { ClearingHouseService } from './services/ClearingHouseService';
import { FederatedSmartVerificationManager } from './managers/FederatedSmartVerificationManager';
import { IdentityTokenManager } from './managers/IdentityTokenManager';
import { MedicationStatementManager } from './managers/MedicationStatementManager';
import { RelatedPersonManager } from './managers/RelatedPersonManager';
import { ConsentManager } from './managers/ConsentManager';
import { createApiDocsSetupOptions } from './managers/ApiDocsManager';
import { SmartAuthorizationManager } from './managers/auth/SmartAuthorizationManager';
import { AppAuthorizationManager } from './managers/AppAuthorizationManager';
import { FamilyManager } from './managers/FamilyManager';
import { registerUhcReminderExtension } from './extensions/unid/register-uhc-reminders';
import { createUhcPhoneRouter } from './routes/uhc-phone';
import { buildPhoneVerificationAdapter } from './bootstrap/build-phone-verification-adapter';
import { resolveTokenVerifierFromEnv } from './auth/token-verifier-registry';
import * as fs from 'fs';
import { createCredentialLedgerRouter } from './routes/ledger';
import { ICredentialLedgerAdapter } from './adapters/ICredentialLedgerAdapter';
import { CredentialLedgerAdapterMulti } from './adapters/CredentialLedgerAdapterMulti';
import { CredentialLedgerResolver, parseLedgerProviderMap } from './adapters/credential-ledger-resolver';
import { CredentialLedgerAdapterFabric } from './adapters/CredentialLedgerAdapterFabric';
import { createAuthorityRouter } from './routes/authority';
import { loadAuthorityArtifacts } from './utils/authority-artifacts';
import { generatePkiChainFromEnv } from './utils/pki-chain';

import { getConfig, resetServerConfig } from './config/server-config';
import { bootstrapHost } from './bootstrap/host-bootstrap';
import { registerCoreRouters } from './bootstrap/register-core-routers';
import { registerAddonRouters } from './bootstrap/register-addon-routers';
import { buildInfrastructure } from './bootstrap/build-infrastructure';
import {
  bindIncidentDeviceTenantCollections, configureRegionalIncidentDeviceAuthority,
  createRegionalIncidentDeviceRuntime, type RegionalIncidentDeviceAuthorization,
} from './bootstrap/incident-device-runtime';
import { createRegionalWearableSharingTrust } from './bootstrap/incident-wearable-trust';
import { buildManagers } from './bootstrap/build-managers';
import { buildAsyncJobInfrastructure } from './bootstrap/build-async-job-infrastructure';
import { startQueueMetricsServer } from './services/queue-operational-metrics';

function loadSwaggerSpecFromDisk(): any {
  try {
    const swaggerSpecPath = path.resolve(process.cwd(), 'swagger-spec.json');
    return JSON.parse(fs.readFileSync(swaggerSpecPath, 'utf8'));
  } catch (error) {
    console.warn(`WARN: Could not load swagger-spec.json. Did you run \`npm run build\`? Error: ${error}`);
    return {
      openapi: '3.0.0',
      info: { title: 'Swagger Spec Not Found', version: '0.0.0' },
      paths: {},
    };
  }
}

// Load pre-generated swagger spec once; /swagger-spec.json refreshes from disk on each request.
let swaggerSpec: any = loadSwaggerSpecFromDisk();

const OPENAPI_PROFILE_DOCS = [
  { name: 'CORE', url: '/docs/openapi-profiles/openapi-core.json' },
  { name: 'COMPAT', url: '/docs/openapi-profiles/openapi-compat.json' },
  { name: 'EXTENSIONS', url: '/docs/openapi-profiles/openapi-extension.json' },
  { name: 'RUNTIME', url: '/swagger-spec.json' },
];



interface StartServerOptions {
  testMiddlewares?: express.RequestHandler[];
  authManager?: IAuthorizationManager;
  /** A trusted composition supplies the selected provider and current publication and incident grants. */
  incidentDevices?: (storage: Pick<Awaited<ReturnType<typeof buildInfrastructure>>, 'vaultRepository' | 'kmsService'>) =>
    RegionalIncidentDeviceAuthorization;
  /** The host supplies its trusted inventory of devices available for patient association. */
  patientDeviceCatalog?: Parameters<typeof createPatientDeviceAssociationRuntime>[0]['listDevices'];
  /** Trusted composition supplies approved evidence and the managed document signer. */
  proofOfAge?: Readonly<{
    configurationId: string;
    doctype: string;
  } & Pick<ConstructorParameters<typeof ProofOfAgeWalletIssuanceManager>[0], 'readApprovedEvidence' | 'sign'>>;
  /** Trusted composition supplies the current reviewed identity and exact enrolled wallet. */
  reviewedEmployerIdentity?: EmployerWalletProfile & EmployerIdentityWalletApproval;
  /** Trusted composition supplies the qualification evidence, issuer proof and exact enrolled wallet. */
  reviewedEmployerQualification?: EmployerWalletProfile & EmployerQualificationWalletApproval;
  /** A trusted composition maps authorized server subjects to the current employee's wallet grant. */
  professionalWalletAuthorizationCode?: Omit<ProfessionalWalletAuthorizationCode, 'verification'> & {
    verification: Omit<ProfessionalWalletAuthorizationCode['verification'], 'reserveProof'>;
  };
  /** When false, builds the app without binding a TCP port (sandbox-safe for tests). */
  listen?: boolean;
}

function assertSecurityModeGuardrails(config: ReturnType<typeof getConfig>): void {
  assertConfiguredRuntimeSecurityProfile(config);
}

function logSecurityModeCapabilities(config: ReturnType<typeof getConfig>): void {
  const acceptsDidcommEncrypted = true;
  const acceptsDidcommPlain = config.securityMode === 'demo' || config.didcommPlainEnabled;
  const acceptsLegacyJson = config.securityMode === 'demo' || config.jsonLegacy;
  const acceptsLegacyFhir = config.securityMode === 'demo' || config.fhirLegacy;
  const allowsInsecureBearer = config.securityMode === 'demo' && config.demoAllowInsecureBearer;

  console.log(
    `[GW-API] Security mode=${config.securityMode} network-mode=${config.networkMode} capabilities: `
      + `didcomm-encrypted=${acceptsDidcommEncrypted}, `
      + `didcomm-plain=${acceptsDidcommPlain}, `
      + `didcomm-plaintext-legacy=${config.didcommPlaintextLegacyMediaTypeEnabled}, `
      + `json-legacy=${acceptsLegacyJson}, `
      + `fhir-legacy=${acceptsLegacyFhir}, `
      + `insecure-bearer=${allowsInsecureBearer}`,
  );
  if (config.didcommPlaintextLegacyMediaTypeEnabled) {
    console.warn(
      '[GW-API] WARNING: legacy DIDComm media type compatibility enabled: accepting application/didcomm-plaintext+json temporarily while dependent packages are updated. Canonical media type remains application/didcomm-plain+json.',
    );
  }
}

/**
 * Initializes and starts the Express server.
 */
async function startServer(options?: StartServerOptions) {
  const config = getConfig();
  assertSecurityModeGuardrails(config);
  assertStripeWebhookConfig();
  logSecurityModeCapabilities(config);

  // Initialize a baseline Swagger server URL; /swagger-spec.json will refine it per-request.
  if (swaggerSpec.info.title !== 'Swagger Spec Not Found') {
    swaggerSpec.servers = [{
      url: config.apiBaseUrl,
      description: `Server URL for ${config.nodeEnv} environment`,
    }];
  }

  const app = createApp();
  app.use(express.urlencoded({
    extended: true,
    limit: resolveRequestBodyLimit(),
  }));

  if (options?.testMiddlewares) {
    options.testMiddlewares.forEach((mw) => app.use(mw));
  }

  // Host registry persistence is deployment-scoped and never derived from the
  // legal organization currently operating the host.
  const hostCollectionName = resolveHostPhysicalCollectionName();
  
  // --- DEPENDENCY INJECTION ---
  const storageScope = resolveStorageScope();
  let observedLedgerBindings;
  if (storageScope.layout === 'scoped-v2') {
    const verifyGenesis = String(process.env.LEDGER_GENESIS_VERIFICATION || '')
      .trim()
      .toLowerCase() === 'true';
    const deploymentEnv = String(process.env.DEPLOYMENT_ENV || '').trim().toLowerCase();
    const networkMode = String(process.env.NETWORK_MODE || '').trim().toLowerCase();
    assertLedgerGenesisVerificationMode({ deploymentEnv, networkMode, enabled: verifyGenesis });
    if (verifyGenesis) {
      const ledgerMspId = String(process.env.LEDGER_MSP_ID || process.env.HLF_MSP_ID_ORG1 || '').trim();
      if (!ledgerMspId) throw new Error('genesis verification requires LEDGER_MSP_ID.');
      const expected = parseExpectedChannelBindings(process.env.LEDGER_CHANNEL_GENESIS_SHA256);
      observedLedgerBindings = await verifyLedgerChannelGenesis({ mspId: ledgerMspId, expected });
    }
  }

  const walletProfile = readProfessionalWalletProfile(process.env);
  const reviewedWalletAuthority = readReviewedWalletAuthority(process.env);
  const verifierUrl = process.env.PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL;
  const verifierRequestOrigin = process.env.PROFESSIONAL_WALLET_PRESENTATION_REQUEST_ORIGIN;
  if ((!verifierUrl && verifierRequestOrigin) || (verifierUrl && !walletProfile?.issuerCertificates)) {
    throw new Error('Professional wallet presentations require a verifier URL and a certificate-backed wallet issuer.');
  }
  const presentationVerifier = verifierUrl
    ? new EudiVerifierClient({ baseUrl: verifierUrl, requestUriOrigin: verifierRequestOrigin })
    : undefined;
  if (options?.proofOfAge && !walletProfile) throw new Error('Proof of Age requires a configured tenant wallet issuer.');
  if ((reviewedWalletAuthority || options?.reviewedEmployerIdentity || options?.reviewedEmployerQualification) && !walletProfile) {
    throw new Error('Reviewed employer credentials require a configured tenant wallet issuer.');
  }
  if (reviewedWalletAuthority && (options?.reviewedEmployerIdentity || options?.reviewedEmployerQualification)) {
    throw new Error('Reviewed wallet authority must have one trusted configuration source.');
  }
  const authorizationProviderPath = process.env.PROFESSIONAL_WALLET_AUTHORIZATION_PROVIDER_PATH;
  if (authorizationProviderPath !== undefined && options?.professionalWalletAuthorizationCode) {
    throw new Error('Professional wallet authorization must have one trusted configuration source.');
  }
  if ((authorizationProviderPath !== undefined || options?.professionalWalletAuthorizationCode) && !walletProfile) {
    throw new Error('Professional authorization-code issuance requires a configured tenant wallet issuer.');
  }
  const externalWalletCode = options?.professionalWalletAuthorizationCode ?? await loadOpenId4VciAuthorizationProvider<Parameters<NonNullable<ProfessionalWalletAuthorizationCode['prepareLaunch']>>[0]>(
    authorizationProviderPath,
    [reviewedWalletAuthority?.reviewedIdentity, reviewedWalletAuthority?.reviewedQualification]
      .flatMap(profile => profile ? [profile.configurationId] : []),
  );
  const localWalletStore = config.networkMode === 'test' || config.networkMode === 'local-network';
  if (walletProfile && !localWalletStore && config.dbProvider !== 'firestore') {
    throw new Error('Professional wallet issuance on a hosted network requires shared Firestore offer storage.');
  }
  const {
    vaultRepository,
    patientDeviceRecords,
    storageAdapter,
    confidentialBlobStore,
    cryptographyService,
    logger,
    tenantManager,
    kmsService,
    asyncJobPayloadProtection,
    infrastructureReplayProtectionStore,
    walletIssuerSigner,
    closeVault,
  } = await buildInfrastructure({
    config, hostCollectionName, initializeKms: false, walletProfile: walletProfile?.profile,
    es256CredentialTenantVaultId: resolveProfessionalWalletEs256TenantVaultId(
      walletProfile?.profile,
      reviewedWalletAuthority?.reviewedIdentity ?? options?.reviewedEmployerIdentity,
      reviewedWalletAuthority?.reviewedQualification ?? options?.reviewedEmployerQualification,
    ),
  });
  const personalImaging = new ImagingStudyImportManager({
    repository: vaultRepository, kms: asyncJobPayloadProtection, instances: new ImagingStudyInstanceVault(confidentialBlobStore),
  });

  if (observedLedgerBindings) {
    await initializeRuntimeAfterLedgerProtection({
      vaultRepository,
      hostCollectionName,
      observed: observedLedgerBindings,
      initializeRuntime: () => kmsService.init(),
    });
  } else {
    await kmsService.init();
  }
  let importDeviceCollection: DeviceCollectionImport | undefined;
  const resolvePatient = createPatientDeviceAssociationSubjectResolver({
    repository: vaultRepository,
    kms: kmsService,
    async resolveProvider(vaultId) {
      const collection = await tenantManager.getCollectionName(vaultId);
      const issuer = (await tenantManager.getDidDocument(vaultId))?.id;
      return collection && issuer ? { collection, issuer } : undefined;
    },
  });
  const {
    hostingManager,
    icaManager,
    messagingManager,
    employeeManager,
    blockchainAdapter,
    credentialLedgerAdapter,
    individualManager,
    familyManager,
    compositionManager,
    twinCompositionManager,
    documentReferenceManager,
    communicationManager,
    subscriptionManager,
    deviceRegistrationManager,
    licenseManager,
    appAuthManager,
    tokenManager,
    identityTokenManager,
    openIdAuthManager,
    subjectIdentityManager,
    resolveSubjectIndexMatch,
    medicationStatementManager,
    appointmentManager,
    appointmentReservations,
    locationManager,
    scheduleManager,
    slotManager,
    appointmentResponseManager,
    encounterManager,
    serviceRequestManager,
    careTaskManager,
    communicationRequestManager,
    organizationDocumentReferenceManager,
    healthcareServiceManager,
    organizationDirectoryManager,
    placeManager,
    serviceManager,
    productManager,
    catalogManager,
    publicOfferingCatalogManager,
    datasetManager,
    catalogRecordManager,
    distributionManager,
    dataServiceManager,
    provenanceManager,
    relatedPersonManager,
    researchStudyManager,
    researchStudyConsentManager,
    groupManager,
    consentManager,
    taskService,
    taskManager,
    discoveryService,
    verifyRecipientCredential,
    clearingHouseService,
    localClearingHouseVerifier,
    replayProtectionStore,
  } = buildManagers({
    config,
    vaultRepository,
    kmsService,
    tenantManager,
    hostCollectionName,
    storageAdapter,
    logger,
    cryptographyService,
    replayProtectionStore: infrastructureReplayProtectionStore,
    personalImaging,
    async resolveEmergencyPatient(input) {
      const patient = await resolvePatient(input);
      if (patient) return patient.target.kind === 'person' ? 'human' : 'animal';
    },
    async hasSummaryPatient(vaultId, subjectDid) {
      const patient = await resolvePatient({ vaultId, subjectDid });
      return patient?.target.reference === subjectDid;
    },
    resolveAppointmentRecipient: async input => (await resolvePatient({ ...input, allowPrintedCard: true }))?.target,
    resolveEmergencyPanelPatient: resolvePatient,
    async resolveClinicalDevicePatient(input) {
      const patient = await resolvePatient({ ...input, allowPrintedCard: true, includeCardAliases: true });
      if (patient) return { ...patient.target, cardAliases: patient.cardAliases };
    },
    async importDeviceCollection(input) {
      if (!importDeviceCollection) throw new ManagerError('Device collection imports are unavailable.', IssueType.NoStore);
      await importDeviceCollection(input);
    },
  });

  /**
   * Resolve the current host registration from the physical host collection.
   *
   * Keep startup behavior aligned with the older stable path used in v1.8.5:
   * - first try to warm the host cache
   * - if the host registration is still absent, bootstrap it
   * - then explicitly load it again
   *
   * This preserves the previous startup sequence while still allowing an
   * opt-in non-fatal fallback for environments where Firestore auth is
   * temporarily broken during rollout/debugging.
   */
  try {
    await tenantManager.loadHost();
    const hostTenant = await tenantManager.getTenant('host');
    if (!hostTenant) {
      console.log('[GW-API] Host tenant not found. Bootstrapping...');
      await bootstrapHost(hostingManager, config);
      // After bootstrapping, explicitly warm the cache again using the legacy
      // full-read path to preserve the previous startup semantics.
      console.log('[GW-API] Warming up host cache after bootstrap...');
      await tenantManager.getTenant('host');
    } else {
      const updated = await hostingManager.reconcilePersistedHostRuntimeConfig();
      if (updated) {
        console.log('[GW-API] Reconciled persisted host runtime service config.');
      }
    }
    const reconciledRepresentativeInventories = await hostingManager.reconcileLegacyRepresentativeSeatInventories();
    if (reconciledRepresentativeInventories > 0) {
      console.log(`[GW-API] Reconciled ${reconciledRepresentativeInventories} historical representative seat inventories.`);
    }
    const reconciledTenantServiceCatalogs = await hostingManager.reconcileTenantServiceCatalog();
    if (reconciledTenantServiceCatalogs > 0) {
      console.log(`[GW-API] Reconciled canonical service catalogs for ${reconciledTenantServiceCatalogs} tenants.`);
    }
  } catch (error) {
    const allowStartupWithoutHostWarmup =
      String(process.env.STARTUP_SKIP_HOST_CACHE_WARMUP_ON_ERROR || '').trim().toLowerCase() === 'true';
    console.warn(
      '[GW-API] Host startup cache warmup failed.'
      + (allowStartupWithoutHostWarmup ? ' Continuing because STARTUP_SKIP_HOST_CACHE_WARMUP_ON_ERROR=true.' : ''),
      error,
    );
    if (!allowStartupWithoutHostWarmup) {
      throw error;
    }
  }

  const managerRegistry: ManagerRegistry = {
    hostingManager,
    tenantManager,
    icaManager,
    messagingManager,
    identityTokenManager,
    taskManager,
    medicationStatementManager,
    appointmentManager,
    locationManager,
    scheduleManager,
    slotManager,
    appointmentResponseManager,
    encounterManager,
    serviceRequestManager,
    careTaskManager,
    communicationRequestManager,
    organizationDocumentReferenceManager,
    healthcareServiceManager,
    organizationDirectoryManager,
    placeManager,
    serviceManager,
    productManager,
    catalogManager,
    publicOfferingCatalogManager,
    datasetManager,
    catalogRecordManager,
    distributionManager,
    dataServiceManager,
    provenanceManager,
    relatedPersonManager,
    researchStudyManager,
    researchStudyConsentManager,
    groupManager,
    familyManager,
    employeeManager,
    individualManager,
    consentManager,
    compositionManager,
    twinCompositionManager,
    documentReferenceManager,
    communicationManager,
    subscriptionManager,
    deviceRegistrationManager,
    licenseManager,
    openIdAuthManager,
    subjectIdentityManager,
  };
  const worker = new Worker(managerRegistry, config.apiBaseUrl, kmsService);
  const { asyncResponseStore, queueAdapter, queueStartup } = await buildAsyncJobInfrastructure({
    queueProvider: config.queueProvider,
    responseStoreProvider: process.env.ASYNC_RESPONSE_STORE_PROVIDER,
    worker,
    payloadProtection: asyncJobPayloadProtection,
  });
  const federatedSmartVerificationManager = new FederatedSmartVerificationManager({
    kmsService,
    tenantsManager: tenantManager,
    vaultRepository,
    clearingHouseService,
    replayProtectionStore,
    cryptography: cryptographyService,
  });
  
  // This is the FHIR-specific AuthorizationManager, not our AppAuthorizationManager.
  const authManager: IAuthorizationManager = options?.authManager || new SmartAuthorizationManager();

  const findRecipientRegistrations: FindOrganizationRecipientRegistrations = async (did, sector) => {
    const vaultIds = await tenantManager.findTenantVaultIdsByDid(did, sector);
    const registrations = await Promise.all(vaultIds.map(async vaultId => (
      await tenantManager.isTenantOperational(vaultId) ? tenantManager.getTenant(vaultId) : undefined
    )));
    return registrations.filter(registration => registration != null);
  };
  const verifyRecipientBinding = createOrganizationRecipientBindingVerifier(config, findRecipientRegistrations);
  const discoveryRouter = createDiscoveryRouter(
    tenantManager, discoveryService, kmsService, logger, vaultRepository, cryptographyService,
    publicOfferingCatalogManager, config.apiBaseUrl, config.host,
    input => resolveOrganizationRecipient(input, {
      hostDid: composeHostDidWebId(config.apiBaseUrl, config.hostExternalDomain),
      findRegistrations: findRecipientRegistrations,
      verifyCredential: verifyRecipientCredential,
      verifyLedgerBinding: verifyRecipientBinding,
    }),
  );

  const authorityArtifacts: Record<string, ReturnType<typeof loadAuthorityArtifacts>> = {};
  const roles = new Set(config.localServiceRoles || []);
  if (roles.has('CA') || roles.has('ICA')) {
    const artifactsRoot = path.join(process.cwd(), 'artifacts');
    const rootDir = process.env.LOCAL_CA_ARTIFACTS_DIR || path.join(artifactsRoot, 'full-pki-chain-root-ca');
    const icaDir = process.env.LOCAL_ICA_ARTIFACTS_DIR || path.join(artifactsRoot, 'full-pki-chain-ica');
    const needsRoot = roles.has('CA') && !fs.existsSync(rootDir);
    const needsIca = roles.has('ICA') && !fs.existsSync(icaDir);

    if (needsRoot || needsIca) {
      const isDemo = isLocalDemoSecurityMode();
      if (isDemo) {
        console.log('[GW-API] Missing authority artifacts. Generating demo PKI chain from env...');
        await generatePkiChainFromEnv({ cleanOutput: true });
      } else {
        throw new Error(`[GW-API] Missing authority artifacts. Expected ${rootDir} and ${icaDir}`);
      }
    }

    if (roles.has('CA')) {
      authorityArtifacts.CA = loadAuthorityArtifacts('CA', rootDir);
    }
    if (roles.has('ICA')) {
      const rootDerPath = path.join(rootDir, 'root-cert.der');
      authorityArtifacts.ICA = loadAuthorityArtifacts('ICA', icaDir, rootDerPath);
    }
  }
  const authorityRouter = Object.keys(authorityArtifacts).length
    ? createAuthorityRouter(authorityArtifacts, asyncResponseStore)
    : undefined;
  const gaiaXComplianceService = new GaiaXComplianceService({ cryptography: cryptographyService,
    resolveTrust: async tenantDid => {
      const entries = JSON.parse(process.env.GXDCH_TENANTS_JSON || '{}');
      if (!Object.prototype.hasOwnProperty.call(entries, tenantDid)) throw new Error('Tenant GXDCH trust is not configured.');
      return entries[tenantDid];
    },
    resolveTenantKeys: async (tenantDid, vaultId) => {
      if (!vaultId || (await tenantManager.getDidDocument(vaultId))?.id !== tenantDid) throw new Error('GXDCH tenant vault does not match its registered DID.');
      return await kmsService.getPublicJwks(vaultId) as unknown as JSONWebKeySet;
    },
  });
  const gaiaXComplianceManager = new GaiaXComplianceManager(tenantManager, federatedSmartVerificationManager, gaiaXComplianceService);
  const signTenantVerificationResult = async (vaultId: string, payload: Record<string, unknown>) => {
    const key = await kmsService.getPublicVerificationKey(vaultId, undefined, 'comm_sig');
    if (!key?.kid) throw new Error('Verifier signing key is unavailable.');
    return kmsService.createCompactJws(payload, key.kid, vaultId, 'comm_sig', { typ: 'JWT' });
  };
  const tenantPresentationVerificationManager = new TenantPresentationVerificationManager({
    tenants: tenantManager, verifier: localClearingHouseVerifier, replay: replayProtectionStore, cryptography: cryptographyService,
    verifyWorkforce: async input => {
      if (input.clientAssertion !== undefined) {
        const clientId = await federatedSmartVerificationManager.verifyRegisteredClientAssertion({ compact: input.clientAssertion,
          requestUrl: input.audience, tenantDid: input.tenantDid, tenantVaultId: input.tenantVaultId });
        if (clientId !== input.clientId) throw new Error('Workforce client does not match its registered assertion.');
      }
      const proof = await localClearingHouseVerifier.verifyProfessionalWalletEligibility({ tenantDid: input.tenantDid,
        tenantVaultId: input.tenantVaultId, authorizationAudience: input.presentationAudience, presentation: input.presentation, clientId: input.clientId });
      return input.clientAssertion === undefined ? proof : { ...proof, expiresAt: Math.min(proof.expiresAt, decodeJwt(input.clientAssertion).exp ?? 0) };
    },
    resolveRequester: (recipient, requester) => {
      const entries = JSON.parse(process.env.CLEARING_HOUSE_REQUESTERS_JSON || '{}');
      if (!Object.prototype.hasOwnProperty.call(entries, recipient) || !Object.prototype.hasOwnProperty.call(entries[recipient], requester)) throw new Error('Backend requester is not trusted.');
      return entries[recipient][requester];
    },
    signResult: signTenantVerificationResult,
  });
  const incidentDeviceNamespace = process.env.INCIDENT_DEVICE_AUTHORITY_NAMESPACE;
  if (incidentDeviceNamespace?.trim() && options?.incidentDevices) {
    throw new Error('Incident device authorization has more than one source.');
  }
  const resolveIncidentCollectionName = (vaultId: string) => tenantManager.getCollectionName(vaultId);
  const configuredIncidentAuthority = configureRegionalIncidentDeviceAuthority({
    namespace: incidentDeviceNamespace, repository: vaultRepository, kms: kmsService,
    resolveCollectionName: resolveIncidentCollectionName,
    getFirestore: getGatewayFirestore, networkMode: config.networkMode, dbProvider: config.dbProvider,
  });
  const incidentDeviceAuthorization = options?.incidentDevices?.({ vaultRepository, kmsService })
    ?? (configuredIncidentAuthority && { authority: configuredIncidentAuthority });
  const resolveSmartTenant = async ({ tenantId, sector, jurisdiction }: { tenantId: string; sector: string; jurisdiction: string }) => {
    const vaultId = getTenantVaultId(sector, tenantId);
    if (!await tenantManager.isTenantOperational(vaultId)) return undefined;
    const registeredJurisdiction = await tenantManager.getTenantJurisdiction(vaultId);
    if (registeredJurisdiction?.toLowerCase() !== jurisdiction.toLowerCase()) return undefined;
    const issuer = (await tenantManager.getDidDocument(vaultId))?.id;
    return issuer ? { vaultId, issuer } : undefined;
  };
  const verifySmartAccess = async (bearer: string, vaultId: string) =>
    (await appAuthManager.verifySmartAccessToken(bearer, { vaultId })).payload ?? {};
  const authenticatePersonalImaging = createPersonalImagingStudyAuthorization({
    async resolveTenant(route) {
      const tenant = await resolveSmartTenant(route);
      if (!tenant) return undefined;
      const collection = await tenantManager.getCollectionName(tenant.vaultId);
      return collection ? { ...tenant, collection } : undefined;
    },
    verify: verifySmartAccess,
    async verifyCurrentController(input) {
      if (!await openIdAuthManager.verifyCurrentPersonalImagingController(input)) return false;
      const patient = await resolvePatient(input);
      return patient?.target.reference === input.subjectDid;
    },
  });
  const incidentDevices = incidentDeviceAuthorization && {
    ...createRegionalIncidentDeviceRuntime({
      ...incidentDeviceAuthorization,
      repository: bindIncidentDeviceTenantCollections(vaultRepository, resolveIncidentCollectionName),
      kms: kmsService,
      sharing: createRegionalWearableSharingTrust({
        repository: vaultRepository, kms: kmsService, replay: replayProtectionStore,
        tenantCollection: vaultId => tenantManager.getCollectionName(vaultId),
        tenantProviderDid: vaultId => tenantManager.getTenantDid(vaultId),
      }),
    }),
    authenticate: createIncidentDeviceSmartAuthentication({
      requireLedgerVerification: config.networkMode === 'test-network' || config.networkMode === 'network',
      resolveTenant: resolveSmartTenant,
      verify: verifySmartAccess,
      verifyCurrentReadConsent: async request => {
        await openIdAuthManager.verifyCurrentConsentContext(request);
        return true;
      },
    }),
  };
  const configuredDeviceCatalog = options?.patientDeviceCatalog
    ? undefined : configurePatientDeviceAssociationCatalog(process.env.PATIENT_DEVICE_CATALOG_JSON);
  const localEquipmentAuthorities = [composeHostDidWebId(config.apiBaseUrl, config.hostExternalDomain),
    ...[config.apiBaseUrl, ...(config.hostLegacyPublicUrls ?? [])].map(url => composeHostDidWebId(url))];
  const deviceCatalog = options?.patientDeviceCatalog ?? configuredDeviceCatalog?.listDevices;
  if (deviceCatalog && !patientDeviceRecords) {
    throw new Error('Patient device associations require durable vault storage outside local operation.');
  }
  const patientDeviceAssociations = deviceCatalog && patientDeviceRecords && createPatientDeviceAssociationRuntime({
    recordsIn: patientDeviceRecords,
    kms: kmsService,
    resolveCollection: vaultId => tenantManager.getCollectionName(vaultId),
    async resolvePatientReference({ vaultId, subjectDid, kind }) {
      const patient = await resolvePatient({ vaultId, subjectDid });
      return patient?.target.kind === kind ? patient.patientReference : undefined;
    },
    listDevices: deviceCatalog,
    ...(configuredDeviceCatalog && { localEquipmentAssignments: {
      indexes: configuredDeviceCatalog.equipmentIndexes,
      async isLocalTenant(did) {
        return localEquipmentAuthorities.some(authority => did.startsWith(`${authority}:`))
          || Boolean(await tenantManager.findTenantVaultIdByDid?.(did));
      },
      async resolveActiveVaultId(did) {
        const vaultId = await tenantManager.findTenantVaultIdByDid?.(did);
        if (!vaultId || (await tenantManager.getDidDocument(vaultId))?.id !== did
          || !await tenantManager.isTenantOperational(vaultId)) return undefined;
        return vaultId;
      },
    } }),
    async remoteEquipmentAssignments(ownerDid, { issuer, vaultId }) {
      return configuredEquipmentTrust(issuer, ownerDid)
        ? clearingHouseService.equipmentReservations({ tenantDid: issuer, tenantVaultId: vaultId, ownerDid }) : undefined;
    },
    isObservationSender: configuredDeviceCatalog?.isObservationSender,
    isControllerObservationDevice: configuredDeviceCatalog?.isControllerObservationDevice,
    async resolveObservationController(job) {
      const authority = await requireRegisteredIndividualController({
        job, tenantManager, kmsService, vaultRepository,
        resolveSubject: async input => (await resolvePatient(input))?.target,
      });
      return authority.subjectReference;
    },
    authorization: {
      resolveTenant: resolveSmartTenant,
      verify: verifySmartAccess,
      async verifyEmergency(evidence) {
        if (!await hasCurrentBreakGlassConsent(vaultRepository, evidence)) return undefined;
        return (await resolvePatient(evidence))?.target;
      },
      async verifyController({ actorDid, clientId, vaultId, subjectDid }) {
        const { profile, licence, role } = await loadRegisteredIndividualMemberAuthority({
          holder: clientId, vaultId, kmsService, vaultRepository,
        });
        if (profile.actorDid !== actorDid || licence.authorizedSubjectDid !== subjectDid
          || role !== normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) return undefined;
        return (await resolvePatient({ vaultId, subjectDid, licensedId: licence.subjectId }))?.target;
      },
      async verifyProfessional({ actorDid, clientId, vaultId, subjectDid, issuer, presentation, scope, purpose, consentIdentifiers, workforceClinic }) {
        const clinical = parseClinicalDeviceAssignmentScope(scope);
        const verifier = clinical || workforceClinic ? localClearingHouseVerifier : clearingHouseService;
        const proof = await verifier.verifyVpToken({
          tenantDid: issuer,
          tenantVaultId: vaultId,
          authenticatedClientId: clientId,
          vpToken: presentation,
          acrValues: [professionalAssurance],
          tokenIssuer: issuer,
          tokenSubject: actorDid,
          tokenScope: scope,
          tokenPurpose: purpose,
          consentIdentifiers: [...consentIdentifiers],
          ...(workforceClinic && { workforceClinic }),
        });
        if (proof.acr !== professionalAssurance || !proof.ledgerVerified) return undefined;
        return (await resolvePatient({ vaultId, subjectDid }))?.target;
      },
      async verifyRemoteProfessional({ actorDid, clientId, vaultId, subjectDid, issuer, clinicDid, presentation }) {
        const patient = await resolvePatient({ vaultId, subjectDid });
        if (!patient) return undefined;
        try {
          const proof = await clearingHouseService.recheckRegisteredWorkforce({ tenantDid: issuer, tenantVaultId: vaultId,
            clinicDid, actorDid, clientId, presentation });
          return { target: patient.target, role: proof.role };
        } catch {
          return undefined;
        }
      },
    },
  });
  if (patientDeviceAssociations) {
    importDeviceCollection = createPatientDeviceCommunicationImport(patientDeviceAssociations);
  }
  const equipmentReservations = configuredDeviceCatalog && patientDeviceAssociations && new EquipmentReservationManager({
    authenticate: input => tenantPresentationVerificationManager.authenticateBackendRequest(input),
    allowsReservation: configuredDeviceCatalog.allowsEquipmentReservation,
    resolveDirectory: patientDeviceAssociations.resolveOwnerEquipmentReservations,
    signResult: signTenantVerificationResult,
  });
  const apiRouter = createApiRouter(
    queueAdapter,
    tenantManager,
    kmsService,
    asyncResponseStore,
    vaultRepository,
    cryptographyService,
    config.apiBaseUrl,
    appAuthManager,
    replayProtectionStore,
    worker,
    federatedSmartVerificationManager,
    config.networkMode !== 'network',
    gaiaXComplianceManager,
    tenantPresentationVerificationManager,
    config.hostLegacyPublicUrls,
    incidentDevices,
    patientDeviceAssociations,
    equipmentReservations,
  );
  const networkRouter = createNetworkRouter(queueAdapter, kmsService);
  const fhirRouter = createFhirRouter(queueAdapter, authManager);
  const ledgerRouter = createCredentialLedgerRouter(credentialLedgerAdapter, asyncResponseStore, tenantManager, config.networkMode);
  const webhooksRouter = createWebhooksRouter(queueAdapter);
  const authRouter = createAuthRouter(appAuthManager, tokenManager);
  const walletNamespace = createHash('sha256').update(hostCollectionName).digest('hex');
  const proofOfAge = options?.proofOfAge;
  const ageWalletManager = proofOfAge && new ProofOfAgeWalletIssuanceManager({
    docType: proofOfAge.doctype,
    repository: vaultRepository, kms: kmsService, replay: replayProtectionStore,
    verify: input => localClearingHouseVerifier.verifyIndividualWalletEligibility(input),
    readApprovedEvidence: proofOfAge.readApprovedEvidence, sign: proofOfAge.sign,
  });
  const reviewedWalletProfiles = reviewedWalletAuthority && createReviewedWalletAuthority(reviewedWalletAuthority, {
    cryptography: cryptographyService,
    sign: (employee, claims) => signTenantBackendAssertion(tenantManager, kmsService, employee.tenantVaultId, employee.tenantDid, claims),
  });
  const reviewedIdentity = reviewedWalletProfiles?.reviewedIdentity ?? options?.reviewedEmployerIdentity;
  const reviewedQualification = reviewedWalletProfiles?.reviewedQualification ?? options?.reviewedEmployerQualification;
  const authorizationCode = externalWalletCode && {
    ...externalWalletCode,
    verification: {
      ...externalWalletCode.verification,
      reserveProof: (reference: string, ttlSeconds: number) =>
        replayProtectionStore.reserveIfNotExists(`professional-wallet:${walletNamespace}:dpop:${reference}`, ttlSeconds),
    },
  };
  const professionalWalletManager = walletProfile && new ProfessionalWalletIssuanceManager({
    repository: vaultRepository, kms: kmsService, replay: replayProtectionStore,
    verify: input => localClearingHouseVerifier.verifyProfessionalWalletEligibility(input),
    reviewedIdentity, reviewedQualification, presentationVerifier, issuerSigner: walletIssuerSigner,
  });
  const professionalWalletRouter = walletProfile && professionalWalletManager ? createProfessionalWalletRouter({
    ...walletProfile, apiBase: config.apiBaseUrl, tenants: tenantManager,
    store: localWalletStore ? createMemoryWalletOfferStore() : createFirestoreWalletOfferStore(getGatewayFirestore(), walletNamespace),
    manager: professionalWalletManager,
    presentation: presentationVerifier && {
      start: professionalWalletManager.startPresentation.bind(professionalWalletManager),
      check: professionalWalletManager.checkPresentation.bind(professionalWalletManager),
    },
    reviewedIdentity,
    reviewedQualification,
    authorizationCode,
    proofOfAge: proofOfAge && ageWalletManager && {
      configurationId: proofOfAge.configurationId,
      doctype: proofOfAge.doctype,
      authorize: ageWalletManager.authorize.bind(ageWalletManager),
      issue: ageWalletManager.issue.bind(ageWalletManager),
    },
  }) : undefined;
  const subjectIndexMatchRouter = configureSubjectIndexMatchRouter(
    resolveSubjectIndexMatch, config.networkMode === 'network' ? 'network' : 'test-network',
  );
  if (subjectIndexMatchRouter) app.use('/', subjectIndexMatchRouter);
  const demoEmergencyPanels = configureDemoEmergencyPanelRouter({ repository: vaultRepository, kms: kmsService }, config.networkMode);
  if (demoEmergencyPanels) app.use('/', demoEmergencyPanels);
  app.use('/', createPersonalImagingStudyRouter({
    authenticate: authenticatePersonalImaging,
    manager: personalImaging,
  }));
  registerCoreRouters({
    app,
    discoveryRouter,
    authorityRouter,
    professionalWalletRouter,
    ledgerRouter,
    apiRouter,
    networkRouter,
    fhirRouter,
    webhooksRouter,
    authRouter,
  });

  // UHC reminders extension hook (kept modular and isolated from GW core services).
  registerUhcReminderExtension({
    app,
    config,
    taskService,
    vaultRepository,
    kmsService,
    tenantManager,
  });

  if (config.uhcTelephony?.verifyEnabled) {
    const phoneAdapter = buildPhoneVerificationAdapter(config);

    registerAddonRouters(app, [
      {
        mountPath: '/uhc/phone',
        router: createUhcPhoneRouter({
          phoneAdapter,
          isVerifyEnabled: config.uhcTelephony.verifyEnabled === true,
          defaultLocale: config.uhcTelephony.defaultLocale || 'en',
        }),
      },
    ]);
  }

  // --- Global Error Handling Middleware (MUST be the LAST middleware) ---
  app.use(createGlobalErrorHandler(logger));

  app.get('/swagger-spec.json', (req: express.Request, res: express.Response) => {
    const runtimeSwaggerSpec = loadSwaggerSpecFromDisk();
    res.setHeader('Cache-Control', 'no-store');
    if (runtimeSwaggerSpec.info.title === 'Swagger Spec Not Found') {
      res.json(runtimeSwaggerSpec);
      return;
    }

    const forwardedProto = req.headers['x-forwarded-proto'];
    const forwardedHost = req.headers['x-forwarded-host'];
    const protocol = (Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto)
      ?.split(',')[0]
      ?.trim() || req.protocol;
    const host = (Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost) || req.get('host');
    const baseUrl = host ? `${protocol}://${host}` : config.apiBaseUrl;

    res.json({
      ...runtimeSwaggerSpec,
      servers: [{
        url: baseUrl,
        description: `Server URL for ${config.nodeEnv} environment`,
      }],
    });
  });

  app.use(
    '/docs/openapi-profiles',
    express.static(path.resolve(process.cwd(), 'docs', 'openapi-profiles'), {
      setHeaders: (res) => {
        res.setHeader('Cache-Control', 'no-store');
      },
    }),
  );

  app.use(
    '/api-docs',
    swaggerUi.serve,
    swaggerUi.setup(undefined, createApiDocsSetupOptions('/swagger-spec.json', OPENAPI_PROFILE_DOCS) as any),
  );

  const metricsPortSetting = process.env.GW_METRICS_PORT?.trim();
  const metricsServer = options?.listen !== false && metricsPortSetting
    ? await (async () => {
        try {
          const port = Number(metricsPortSetting);
          const token = process.env.GW_METRICS_BEARER_TOKEN?.trim();
          if (!Number.isInteger(port) || port < 1 || port > 65535 || port === Number(config.port) || !token) {
            throw new Error('GW_METRICS_PORT requires a separate TCP port and GW_METRICS_BEARER_TOKEN.');
          }
          return await startQueueMetricsServer({ port, token, startup: queueStartup, queue: queueAdapter });
        } catch (error) {
          queueAdapter.stop();
          await queueAdapter.close?.();
          kmsService.destroy?.();
          throw error;
        }
      })()
    : undefined;

  const server =
    options?.listen === false
      ? undefined
      : createServer({ maxHeaderSize: config.maxHeaderSize }, app).listen(config.port, config.apiHostname, () => {
          console.log(`[GW-API] Listening on ${config.apiHostname}:${config.port}`);
        });

  const appointmentReminderWorker = server ? new AppointmentReminderWorker({
    listTenantVaultIds: async () => {
      const records = await vaultRepository.listContainersInSection(hostCollectionName, getEnvSectionId('tenants'));
      return records.filter(record => record.id !== 'host').map(record => record.id);
    },
    runDueForTenant: vaultId => appointmentReservations.runDueAppointmentReminders(vaultId),
    reportError: error => console.warn('[GW-API] Could not process appointment reminders', error),
    intervalMs: 30_000,
  }) : undefined;
  appointmentReminderWorker?.start();

  let shutdownPromise: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    if (shutdownPromise) return shutdownPromise;
    shutdownPromise = (async () => {
      try {
        await appointmentReminderWorker?.stop();
        if (metricsServer) {
          await new Promise<void>((resolve, reject) => {
            metricsServer.close(error => error ? reject(error) : resolve());
          });
        }
        queueAdapter.stop();
        await queueAdapter.close?.();
        await new Promise<void>((resolve, reject) => {
          if (!server) return resolve();
          server.close((error) => error ? reject(error) : resolve());
        });
      } finally {
        try {
          await replayProtectionStore.close?.();
        } finally {
          try {
            await closeVault?.();
          } finally {
            kmsService.destroy?.();
          }
        }
      }
    })();
    return shutdownPromise;
  };

  return {
    app, server, queueAdapter, tenantManager, vaultRepository, cryptographyService, blockchainAdapter,
    credentialLedgerAdapter, kmsService, appointmentReservations, resolveSubjectIndexMatch,
    recordPatientDeviceReading: patientDeviceAssociations?.recordDeviceReading, shutdown,
  };
}

export { startServer, resetServerConfig };
