import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import { verifyIcaIssuedCredential } from '../services/IcaActivationVerifier';
import { verifyHostOrganizationCredential } from '../services/verify-host-organization-credential';
import { scopePhysicalCollectionName } from '../config/storage-layout';
import { parseStatisticsCountryZones, PublicHealthStatisticsCollection } from '../services/PublicHealthStatisticsCollection';
import type { IServerConfig } from '../config';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { IStorageAdapter } from '../database/storage/IStorageAdapter';
import type { ILogger } from '../loggers/ILogger';
import { HostingManager } from '../managers/HostingManager';
import { IcaManager } from '../managers/IcaManager';
import { MessagingManager } from '../managers/MessagingManager';
import { EmployeeManager } from '../managers/EmployeeManager';
import { CredentialManager } from '../managers/CredentialManager';
import { BlockchainAdapterMem } from '../adapters/BlockchainAdapterMem';
import { BlockchainAdapterFabric } from '../adapters/BlockchainAdapterFabric';
import { BlockchainAdapterMulti } from '../adapters/BlockchainAdapterMulti';
import type { IBlockchainAdapter } from '../adapters/IBlockchainAdapter';
import { CredentialLedgerAdapterMem } from '../adapters/CredentialLedgerAdapterMem';
import { CredentialLedgerAdapterFabric } from '../adapters/CredentialLedgerAdapterFabric';
import { CredentialLedgerAdapterMulti } from '../adapters/CredentialLedgerAdapterMulti';
import {
  CredentialLedgerResolver,
  parseLedgerProviderMap,
  shouldUseFabricLedger,
} from '../adapters/credential-ledger-resolver';
import type { ICredentialLedgerAdapter } from '../adapters/ICredentialLedgerAdapter';
import { IndividualManager } from '../managers/IndividualManager';
import { FamilyManager } from '../managers/FamilyManager';
import { SubjectIndexAccessManager, type SubjectIndexResolutionRequest } from '../managers/SubjectIndexAccessManager';
import { SubjectIdentityManager, type RegisteredEhrPatientRequest } from '../managers/SubjectIdentityManager';
import { buildSubjectIdentifierAssetId } from 'sos-data-utils-ts/subject-identity';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import {
  authorizeSubjectIndexLaunch, configureSubjectIndexLaunchAuthorization,
  readSubjectIndexRecord, resolveSubjectIndexIdentifier,
} from '../utils/subject-index-launch-authorization';
import { buildSubjectIdentityLedgerPortFromEnv } from '../utils/subject-identity-ledger-port';
import { CompositionManager } from '../managers/CompositionManager';
import { TwinCompositionManager } from '../managers/TwinCompositionManager';
import { DocumentReferenceManager } from '../managers/DocumentReferenceManager';
import { CommunicationManager, type DeviceCollectionImport } from '../managers/CommunicationManager';
import { EmergencyPanelManager } from '../managers/EmergencyPanelManager';
import { EmergencyPanelDisclosureManager } from '../managers/EmergencyPanelDisclosureManager';
import { processEmergencyPanelCommunication } from '../managers/EmergencyPanelCommunication';
import type { ImagingStudyImportManager } from '../managers/ImagingStudyImportManager';
import { readPersonalImagingStudyRegistration, parsePersonalImagingStudyScope } from 'sos-data-utils-ts/personal-imaging-study-contract';
import { supportsPersonalImagingStudySector } from '../services/personal-imaging-study-authorization';
import { SubscriptionManager } from '../managers/SubscriptionManager';
import { DeviceRegistrationManager } from '../managers/DeviceRegistrationManager';
import { LicenseManager } from '../managers/LicenseManager';
import { AppAuthorizationManager } from '../managers/AppAuthorizationManager';
import { resolveTokenVerifierFromEnv } from '../auth/token-verifier-registry';
import { TokenManager } from '../managers/TokenManager';
import { IdentityTokenManager } from '../managers/IdentityTokenManager';
import { OpenIdAuthManager } from '../managers/OpenIdAuthManager';
import { MedicationStatementManager } from '../managers/MedicationStatementManager';
import { SchedulingManager } from '../managers/SchedulingManager';
import { SchedulingAppointmentReservation } from '../managers/SchedulingAppointmentReservation';
import { readRegisteredAppointmentNotices, requireAppointmentAttendanceAuthority, requireAppointmentCalendarSearchAuthority, requireAppointmentCentreReplyAuthority, requireAppointmentDonorReservationAuthority, requireAppointmentInboxAuthority, requireAppointmentReplyAuthority, requireAppointmentAvailabilityAuthority, requireAppointmentSchedulingAuthority, requirePublishedAppointmentDirectoryAuthority, requireRegisteredIndividualController, requireRegisteredTaskSearchAuthority, type AppointmentRecipientResolver } from '../utils/appointment-scheduling-authority';
import { CareCoordinationManager } from '../managers/CareCoordinationManager';
import { openEmergencyPanelEditorAuthority, openEmergencyPanelResponderAuthority, type EmergencyPanelPatientResolver } from '../utils/emergency-panel-responder-authority';
import { requirePublicNotificationPublisher } from '../utils/public-notification-authority';
import { createIcaPublicationReceiver, createIcaPublicationSourceSigner } from '../services/IcaPublicationReceiver';
import { createPublicNoticeEventReader } from '../services/PublicNoticeEventSource';
import { OrganizationPublicationOperations } from '../services/OrganizationPublicationOperations';
import { DirectoryManager } from '../managers/DirectoryManager';
import { HealthDcatManager } from '../managers/HealthDcatManager';
import { PublicOfferingCatalogManager } from '../managers/PublicOfferingCatalogManager';
import { ProvenanceManager } from '../managers/ProvenanceManager';
import { RelatedPersonManager } from '../managers/RelatedPersonManager';
import { ResearchStudyManager } from '../managers/ResearchStudyManager';
import { ResearchStudyConsentManager } from '../managers/ResearchStudyConsentManager';
import { GroupManager } from '../managers/GroupManager';
import { ConsentManager } from '../managers/ConsentManager';
import { DiscoveryService } from '../services/DiscoveryService';
import { ClearingHouseService, signTenantBackendAssertion } from '../services/ClearingHouseService';
import { configuredWorkforceTrust } from '../services/tenant-clearing-house-trust';
import { buildLocalClearingHouseVerifier } from './build-clearing-house-verifier';
import { buildActivationClearingHouse } from './build-activation-clearing-house';
import { resolveProfessionalHomeVault } from './resolve-professional-home-vault';
import { IcaCredentialStatusClient } from '../services/IcaCredentialStatusClient';
import { getTenantVaultIdFromIss } from '../utils/tenant';
import { randomUUID } from 'node:crypto';
import { isLocalDemoSecurityMode } from '../security/runtime-security-policy';
import { ReplayProtectionStoreFirestore } from '../adapters/replay-protection-store-firestore';
import { ReplayProtectionStoreMem, ReplayProtectionStoreNoop, ReplayProtectionStoreRedis, type IReplayProtectionStore } from '../adapters/replay-protection-store';

import type { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { buildUnidManagers } from '../extensions/unid/build-unid-managers';
import { composeHostDidWebId } from '../utils/did-backend';
import type { ITenantsManager } from '../managers/ITenantsManager';
import type { ITenantDidRegistryMutator } from '../managers/ITenantDidRegistryMutator';
import type { IHostingTenantRegistry } from '../managers/IHostingTenantRegistry';
import type { IDiscoveryTenantRegistry } from '../managers/IDiscoveryTenantRegistry';
import type { IApiTenantRegistry } from '../managers/IApiTenantRegistry';
import type { ILedgerTenantRegistry } from '../managers/ILedgerTenantRegistry';
import { buildBreakGlassAuthorizer } from '../security/break-glass';
import { createNotificationManagerFromEnv } from '../services/notifications/factory';

const isTestEnv = process.env.NODE_ENV === 'test' || process.env.JEST_WORKER_ID !== undefined;
/** Compose one process replay port; enrolled cloud networks require explicit durable custody. */
function composeReplayProtectionStore(network: IServerConfig['networkMode'], provided?: IReplayProtectionStore): IReplayProtectionStore {
  const durableNetwork = network === 'test-network' || network === 'network';
  const provider = String(process.env.REPLAY_PROTECTION_PROVIDER || (durableNetwork ? '' : 'mem')).trim().toLowerCase();
  const redisUrl = String(process.env.REDIS_URL || '').trim();
  if (durableNetwork && !['redis', 'firestore'].includes(provider)) {
    throw new Error('Network replay protection requires an explicit durable redis or firestore provider.');
  }
  if (provider === 'firestore') {
    if (!(provided instanceof ReplayProtectionStoreFirestore)) {
      throw new Error('Firestore replay requires the infrastructure-owned durable Firestore adapter.');
    }
    return provided;
  }
  if (provider === 'redis') {
    if (!redisUrl) throw new Error('Redis replay protection requires an explicit REDIS_URL.');
    const url = new URL(redisUrl);
    if (!['redis:', 'rediss:'].includes(url.protocol)) throw new Error('Replay Redis URL must use redis or rediss.');
    if (provided && durableNetwork && !(provided instanceof ReplayProtectionStoreRedis)) throw new Error('Network replay protection requires the configured durable Redis adapter.');
    return provided || new ReplayProtectionStoreRedis({ redisUrl, keyPrefix: process.env.REPLAY_REDIS_KEY_PREFIX || 'replay:jti' });
  }
  if (provider === 'none') {
    if (!isLocalDemoSecurityMode()) throw new Error('Disabled replay protection requires explicit local demo.');
    return provided || new ReplayProtectionStoreNoop();
  }
  if (provider !== 'mem') throw new Error('Unknown replay protection provider.');
  if (provided instanceof ReplayProtectionStoreNoop && !isLocalDemoSecurityMode()) throw new Error('Disabled replay protection requires explicit local demo.');
  return provided || new ReplayProtectionStoreMem();
}


/**
 * Aggregate capability contract required by the runtime manager wiring.
 *
 * @security
 * This keeps the bootstrap layer honest: it depends on the minimum set of
 * interfaces needed to assemble the application, instead of depending on the
 * concrete `TenantsCacheManager` implementation directly.
 *
 * The concrete implementation may still be `TenantsCacheManager`, but that
 * choice is made by the composition root, not by the manager registry type.
 */
type IManagerRuntimeTenantRegistry =
  ITenantsManager
  & ITenantDidRegistryMutator
  & IHostingTenantRegistry
  & IDiscoveryTenantRegistry
  & IApiTenantRegistry
  & ILedgerTenantRegistry;

/**
 * Builds the manager registry used by the worker/router runtime.
 *
 * Design intent:
 * - keep core managers always available
 * - keep optional capabilities pluggable behind configuration and service exposure
 */
export function buildManagers(options: {
  config: IServerConfig;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantManager: IManagerRuntimeTenantRegistry;
  hostCollectionName: string;
  storageAdapter: IStorageAdapter;
  logger: ILogger;
  cryptographyService: CryptographyService;
  replayProtectionStore?: IReplayProtectionStore;
  importDeviceCollection?: DeviceCollectionImport;
  personalImaging?: Pick<ImagingStudyImportManager, 'register'>;
  resolveEmergencyPatient: Parameters<typeof buildBreakGlassAuthorizer>[2];
  hasSummaryPatient?: (vaultId: string, subjectDid: string) => Promise<boolean>;
  resolveAppointmentRecipient?: AppointmentRecipientResolver;
  resolveEmergencyPanelPatient?: EmergencyPanelPatientResolver;
  resolveClinicalDevicePatient?: NonNullable<ConstructorParameters<typeof OpenIdAuthManager>[5]>['resolveClinicalDevicePatient'];
}) {
  const { config, vaultRepository, kmsService, tenantManager, storageAdapter, logger, cryptographyService } = options;
  const hostRuntime = {
    hostCollectionName: options.hostCollectionName,
    hostDid: composeHostDidWebId(config.apiBaseUrl, config.hostExternalDomain),
  };

  const credentialLedgerMem = new CredentialLedgerAdapterMem();
  const credentialLedgerFabric = new CredentialLedgerAdapterFabric();
  const ledgerProviderMap = parseLedgerProviderMap(process.env.LEDGER_PROVIDER_MAP);
  const ledgerDefaultProvider = process.env.LEDGER_PROVIDER_DEFAULT || 'mem';
  const ledgerProviders: Record<string, ICredentialLedgerAdapter> = {
    mem: credentialLedgerMem,
    fabric: credentialLedgerFabric,
    multi: new CredentialLedgerAdapterMulti([credentialLedgerMem, credentialLedgerFabric]),
  };
  const credentialLedgerAdapter = new CredentialLedgerResolver({
    defaultProvider: ledgerDefaultProvider,
    providerMap: ledgerProviderMap,
    providers: ledgerProviders,
  });

  const verifierProvider = credentialLedgerAdapter.resolveProviderName(config.networkMode);
  const verifierUsesFabric = config.networkMode !== 'test' && ['fabric', 'multi'].includes(verifierProvider);
  const replayProtectionStore = composeReplayProtectionStore(config.networkMode, options.replayProtectionStore);
  const localClearingHouseVerifier = buildLocalClearingHouseVerifier({
    network: config.networkMode, ledgerKind: verifierUsesFabric ? 'fabric' : 'memory',
    tenants: tenantManager, ledger: verifierUsesFabric ? credentialLedgerFabric : credentialLedgerMem,
    vaultRepository, kmsService, cryptography: cryptographyService,
    authorize: (request, identity) => openIdAuthManager.verifyCurrentConsentContext(request, identity),
  });
  const clearingHouseService = new ClearingHouseService({
    cryptography: cryptographyService, localVerifier: localClearingHouseVerifier,
    signClientAssertion: async ({ tenantDid, tenantVaultId, audience, requestHash }) => {
      const vaultId = tenantVaultId || (tenantDid === hostRuntime.hostDid ? 'host'
        : await tenantManager.findTenantVaultIdByDid?.(tenantDid) || getTenantVaultIdFromIss(tenantDid));
      const now = Math.floor(Date.now() / 1000);
      return signTenantBackendAssertion(tenantManager, kmsService, vaultId, tenantDid, {
        iss: tenantDid, sub: tenantDid, aud: audience, iat: now, exp: now + 60,
        jti: randomUUID(), request_hash: requestHash,
      });
    },
  });
  const activationIssuerTrust = (issuer: string) => {
    const entries = JSON.parse(process.env.CREDENTIAL_TRUSTED_ISSUERS_JSON || '{}');
    const entry = Object.prototype.hasOwnProperty.call(entries, issuer) ? entries[issuer] : undefined;
    if (entry?.status !== 'active' || !Array.isArray(entry.jwks?.keys) || !entry.jwks.keys.length
      || !(typeof entry.statusEndpointTemplate === 'string' && entry.statusEndpointTemplate.trim()
        || Array.isArray(entry.statusEndpointTemplates) && entry.statusEndpointTemplates.length > 0
          && entry.statusEndpointTemplates.length <= 16 && entry.statusEndpointTemplates.every((value: unknown) => typeof value === 'string' && value.trim()))
      || typeof entry.statusRequestType !== 'string' || !entry.statusRequestType.trim()) {
      throw new Error('Active ICA issuer keys, status endpoint and status request protocol must be configured.');
    }
    return entry;
  };
  const icaStatusClient = new IcaCredentialStatusClient({
    resolveEndpoint: issuer => { const trust = activationIssuerTrust(issuer); return trust.statusEndpointTemplates ?? trust.statusEndpointTemplate; },
    resolveRequestType: issuer => activationIssuerTrust(issuer).statusRequestType,
  });
  const icaCredentialTrust = {
    cryptography: cryptographyService,
    resolveIssuer: async (issuer: string) => activationIssuerTrust(issuer),
    checkCredentialStatus: (credential: Record<string, any>) => icaStatusClient.check(credential),
  };
  const activationClearingHouseService = buildActivationClearingHouse({
    hostDid: hostRuntime.hostDid,
    allowLegacyRepresentativeBootstrap: process.env.HOST_LEGACY_REPRESENTATIVE_CONTROLLER === 'true',
    ...icaCredentialTrust,
  });
  const verifyRecipientCredential = async (credential: { issuer: string }) => {
    if (credential.issuer !== hostRuntime.hostDid) {
      await verifyIcaIssuedCredential(credential, icaCredentialTrust);
      return true;
    }
    return verifyHostOrganizationCredential(credential, hostRuntime.hostDid,
      await kmsService.getPublicJwks('host'), cryptographyService);
  };

  const hostingManager = new HostingManager(
    vaultRepository,
    kmsService,
    tenantManager,
    storageAdapter,
    logger,
    config,
    hostRuntime,
    activationClearingHouseService,
    undefined,
    cryptographyService,
  );
  const icaManager = new IcaManager(vaultRepository, kmsService);
  const messagingManager = new MessagingManager(vaultRepository, kmsService);
  const employeeManager = new EmployeeManager(vaultRepository, kmsService, tenantManager, tenantManager, hostRuntime);
  const credentialManager = new CredentialManager(
    vaultRepository,
    kmsService,
    tenantManager,
    config.hostExternalDomain,
  );
  const statisticsCountryZones = parseStatisticsCountryZones(process.env.PUBLIC_HEALTH_STATISTICS_COUNTRY_ZONES_JSON);
  const demo = config.networkMode === 'test';
  const blockchainAdapterMem = new BlockchainAdapterMem(demo ? {
    repository: vaultRepository,
    collection: options.hostCollectionName,
    countryZones: statisticsCountryZones,
  } : undefined);
  const humanStatisticsCollection = demo ? '' : String(process.env.PUBLIC_HEALTH_STATISTICS_HUMAN_COLLECTION || '').trim();
  if (humanStatisticsCollection && !/^[A-Za-z0-9._-]+$/.test(humanStatisticsCollection)) {
    throw new Error('PUBLIC_HEALTH_STATISTICS_HUMAN_COLLECTION must be one collection name.');
  }
  const humanStatistics = humanStatisticsCollection ? new PublicHealthStatisticsCollection({
    repository: vaultRepository,
    collection: scopePhysicalCollectionName(humanStatisticsCollection),
    countryZones: statisticsCountryZones,
  }) : undefined;
  const blockchainAdapterFabric = shouldUseFabricLedger() ? new BlockchainAdapterFabric() : undefined;
  const blockchainAdapter: IBlockchainAdapter = blockchainAdapterFabric || humanStatistics
    ? new BlockchainAdapterMulti({
      discoveryAdapter: blockchainAdapterMem, writeAdapter: blockchainAdapterFabric, humanStatistics,
    })
    : blockchainAdapterMem;


  const individualManager = new IndividualManager(
    vaultRepository,
    kmsService,
    tenantManager,
    credentialManager,
    blockchainAdapter,
    config.namespace,
    hostRuntime,
  );

  const familyManager = new FamilyManager(
    vaultRepository,
    kmsService,
    tenantManager,
    storageAdapter,
    logger,
    config,
  );

  const compositionManager = new CompositionManager(vaultRepository, blockchainAdapter, tenantManager, kmsService, options.hasSummaryPatient);
  const twinCompositionManager = new TwinCompositionManager(vaultRepository, compositionManager);
  const documentReferenceManager = new DocumentReferenceManager(vaultRepository, blockchainAdapter, tenantManager);
  const resolveSubject = options.resolveAppointmentRecipient;
  const { taskService, taskManager } = buildUnidManagers({
    tenantManager,
    ...(resolveSubject && { authorizeRegisteredTaskSearch: (job, subjectReference) => requireRegisteredTaskSearchAuthority({
      job, subjectReference, resolveSubject, vaultRepository, kmsService, tenantManager,
    }) }),
  });
  const appointmentReservations = new SchedulingAppointmentReservation(vaultRepository, kmsService, tenantManager);
  const emergencyPanels = new EmergencyPanelManager(vaultRepository, kmsService);
  const emergencyDisclosure = new EmergencyPanelDisclosureManager(vaultRepository, kmsService, emergencyPanels);
  const emergencyAuthority = options.resolveEmergencyPanelPatient && {
    vaultRepository, kmsService, tenantManager, resolvePatient: options.resolveEmergencyPanelPatient,
  };
  const authorizeEmergencyResponder = emergencyAuthority && openEmergencyPanelResponderAuthority(emergencyAuthority);
  const authorizeEmergencyEditor = emergencyAuthority && openEmergencyPanelEditorAuthority(emergencyAuthority);
  const personalImaging = options.personalImaging;
  const communicationManager = new CommunicationManager({
    tenantsCacheManager: tenantManager,
    vaultRepository,
    kmsService,
    compositionManager,
    individualManager,
    taskManager,
    blockchainAdapter,
    importDeviceCollection: options.importDeviceCollection,
    ...(personalImaging && resolveSubject && {
      async processImagingRegistration(job, claims) {
        const forbiddenRegistration = () => new ManagerError('Current ImagingStudy controller authority is required.', IssueType.Forbidden);
        if (job.section !== 'individual' || job.format !== 'org.hl7.fhir.api' || job.action !== '_batch'
          || !supportsPersonalImagingStudySector(String(job.sector))) throw forbiddenRegistration();
        let registration: ReturnType<typeof readPersonalImagingStudyRegistration>;
        try { registration = readPersonalImagingStudyRegistration(claims); }
        catch { throw new ManagerError('Invalid ImagingStudy registration attachment.', IssueType.Invalid); }
        const { vaultId, subjectReference } = await requireRegisteredIndividualController({
          job, resolveSubject, vaultRepository, kmsService, tenantManager,
        });
        if (subjectReference !== registration.subjectDid
          || parsePersonalImagingStudyScope(job.content?.meta?.bearer?.jwt.payload?.scope) !== subjectReference) {
          throw forbiddenRegistration();
        }
        const collection = await tenantManager.getCollectionName(vaultId);
        if (!collection) throw forbiddenRegistration();
        return personalImaging.register({ collection, vaultId, subjectDid: subjectReference }, registration.studies);
      },
    }),
    ...(resolveSubject && { processEmergencyPanel: (job, claims) => processEmergencyPanelCommunication(
      job, claims, emergencyPanels, async (job, panelCode) => {
        if (job.sector !== DataspaceSectors.HealthCare) return undefined;
        const { vaultId, subjectReference } = await requireRegisteredIndividualController({
          job, resolveSubject, vaultRepository, kmsService, tenantManager,
        });
        const collectionName = await tenantManager.getCollectionName(vaultId);
        return collectionName ? { vaultId, collectionName, subject: subjectReference, panelCode } : undefined;
      }, emergencyDisclosure, authorizeEmergencyResponder, authorizeEmergencyEditor,
    ) }),
    readRegisteredEhrSummary: async (input, subject) => {
      const access = await resolveRegisteredEhrPatient(input);
      if (!access || access.patient.subjectReference !== subject) throw forbidden();
      const result = await subjectIndexAccess.readSummary({ ...access, summaryFormat: Format.FHIR_R4 });
      if (result.status !== 'matched') throw forbidden();
      if (!('summaryFormat' in result) || result.summaryFormat !== Format.FHIR_R4 || !result.summary) {
        throw new ManagerError('A native FHIR R4 IPS is unavailable for this patient.', IssueType.NotFound);
      }
      return result.summary;
    },
    ...(resolveSubject && { readAppointmentNotices: (job, subjectReference) => readRegisteredAppointmentNotices({
      job, subjectReference, resolveSubject, vaultRepository, kmsService, tenantManager, reservations: appointmentReservations,
    }) }),
  });
  const publicationSigner = createIcaPublicationSourceSigner(process.env,config.networkMode,{
    serviceDid:hostRuntime.hostDid, endpoint:new URL('/api/public-notifications/search',config.apiBaseUrl).href,
  },kmsService);
  const subscriptionManager = new SubscriptionManager({
    vaultRepository,
    kmsService,
    tenantsCacheManager: tenantManager,
    authorizePublicationReceiver: createIcaPublicationReceiver(process.env, config.networkMode),
    ...(publicationSigner ? {publicationSigning:{signer:publicationSigner,
      readPublication:createPublicNoticeEventReader(vaultRepository,kmsService,tenantManager)}} : {}),
  });
  const deviceRegistrationManager = new DeviceRegistrationManager(
    config.apiBaseUrl,
    vaultRepository,
    kmsService,
    tenantManager,
    config.hostLegacyPublicUrls,
  );
  const licenseManager = new LicenseManager(vaultRepository, kmsService, tenantManager);
  const tokenVerifier = resolveTokenVerifierFromEnv(isTestEnv);
  const appAuthManager = new AppAuthorizationManager(
    vaultRepository,
    tokenVerifier,
    kmsService,
    cryptographyService,
  );
  const tokenManager = new TokenManager(kmsService, tenantManager);
  const identityTokenManager = new IdentityTokenManager(appAuthManager, tokenManager);
  const openIdAuthManager = new OpenIdAuthManager(
    kmsService,
    tenantManager,
    vaultRepository,
    clearingHouseService,
    buildBreakGlassAuthorizer(blockchainAdapter, vaultRepository, options.resolveEmergencyPatient),
    { cryptography: cryptographyService, replayProtectionStore, apiBaseUrl: config.apiBaseUrl, legacyPublicUrls: config.hostLegacyPublicUrls,
      clinicalDeviceVerifier: localClearingHouseVerifier,
      resolveRemoteWorkforceVerifier: (tenantDid, clinicDid) => configuredWorkforceTrust(tenantDid, clinicDid) ? clearingHouseService : undefined,
      resolveClinicalDevicePatient: options.resolveClinicalDevicePatient,
      resolveClientRegistrationVault: (actorDid, requestedVaultId) => resolveProfessionalHomeVault(tenantManager, actorDid, requestedVaultId) },
  );
  const medicationStatementManager = new MedicationStatementManager(vaultRepository, tenantManager, blockchainAdapter);
  const appointmentManager = new SchedulingManager({
    resourceType: 'Appointment', repository: vaultRepository, kms: kmsService, tenantManager,
    protectAppointmentReservations: true,
    authorizeOrganizationAppointmentSearch: job => requireAppointmentCalendarSearchAuthority({ job, vaultRepository, kmsService, tenantManager }),
    ...(resolveSubject && { appointmentInbox: {
      reservations: appointmentReservations,
      authorize: job => requireAppointmentInboxAuthority({ job, resolveSubject, vaultRepository, kmsService, tenantManager }),
    }, appointmentReplies: {
      reservations: appointmentReservations,
      authorizeCentre: job => requireAppointmentCentreReplyAuthority({ job, vaultRepository, kmsService, tenantManager }),
      authorize: (job, request) => requireAppointmentReplyAuthority({
        job, organizationDid: request.organizationDid, resolveSubject, vaultRepository, kmsService, tenantManager,
      }),
    }, appointmentDonorReservations: {
      reservations: appointmentReservations,
      authorize: (job, { organizationDid, serviceReference }) => requireAppointmentDonorReservationAuthority({
        job, organizationDid, serviceReference, resolveSubject, vaultRepository, kmsService, tenantManager,
      }),
    }, appointmentAttendance: {
      reservations: appointmentReservations,
      authorize: (job, { organizationDid }) => requireAppointmentAttendanceAuthority({
        job, organizationDid, resolveSubject, vaultRepository, kmsService, tenantManager,
      }),
    }, appointmentAvailability: {
      reservations: appointmentReservations,
      authorize: (job, selection) => requireAppointmentAvailabilityAuthority({
        job, selection, resolveSubject, vaultRepository, kmsService, tenantManager,
      }),
    }, appointmentOffers: {
      reservations: appointmentReservations,
      authorize: (job, request) => requireAppointmentSchedulingAuthority({
        job, recipient: request.recipient, serviceReference: request.serviceReference, resolveSubject,
        vaultRepository, kmsService, tenantManager,
      }),
    } }),
  });
  const locationManager = new SchedulingManager({ resourceType: 'Location', repository: vaultRepository, kms: kmsService, tenantManager });
  const scheduleManager = new SchedulingManager({ resourceType: 'Schedule', repository: vaultRepository, kms: kmsService, tenantManager });
  const slotManager = new SchedulingManager({ resourceType: 'Slot', repository: vaultRepository, kms: kmsService, tenantManager, protectAppointmentReservations: true });
  const appointmentResponseManager = new SchedulingManager({ resourceType: 'AppointmentResponse', repository: vaultRepository, kms: kmsService, tenantManager, notificationManager: createNotificationManagerFromEnv() });
  const encounterManager = new CareCoordinationManager({ resourceType: 'Encounter', repository: vaultRepository, kms: kmsService, tenantManager });
  const serviceRequestManager = new CareCoordinationManager({ resourceType: 'ServiceRequest', repository: vaultRepository, kms: kmsService, tenantManager });
  const careTaskManager = new CareCoordinationManager({ resourceType: 'Task', repository: vaultRepository, kms: kmsService, tenantManager });
  const communicationRequestManager = new CareCoordinationManager({
    resourceType: 'CommunicationRequest', repository: vaultRepository, kms: kmsService, tenantManager,
    authorizePublicPublisher: job => requirePublicNotificationPublisher({ job, vaultRepository, kmsService, tenantManager }),
    organizationPublications: new OrganizationPublicationOperations({ vaultRepository, kmsService, tenantManager }),
  });
  const organizationDocumentReferenceManager = new CareCoordinationManager({ resourceType: 'DocumentReference', repository: vaultRepository, kms: kmsService, tenantManager });
  const healthcareServiceManager = new CareCoordinationManager({ resourceType: 'HealthcareService', repository: vaultRepository, kms: kmsService, tenantManager });
  const organizationDirectoryManager = new DirectoryManager({ resourceType: 'Organization', repository: vaultRepository, kms: kmsService, tenantManager });
  const readPublishedAppointmentDirectory = async (job: Parameters<typeof requirePublishedAppointmentDirectoryAuthority>[0]['job']) => {
    const authority = await requirePublishedAppointmentDirectoryAuthority({ job, vaultRepository, kmsService, tenantManager });
    const entries = await appointmentReservations.listPublishedBookingDirectory(authority, { offerCatalogOnly: true });
    return entries.flatMap(({ resource }) => resource.resourceType === job.resourceType && (resource.resourceType === 'Place' || resource.resourceType === 'Service')
      ? [resource] : []);
  };
  const placeManager = new DirectoryManager({ resourceType: 'Place', repository: vaultRepository, kms: kmsService, tenantManager, readPublishedAppointmentDirectory });
  const serviceManager = new DirectoryManager({ resourceType: 'Service', repository: vaultRepository, kms: kmsService, tenantManager, readPublishedAppointmentDirectory });
  const productManager = new DirectoryManager({ resourceType: 'Product', repository: vaultRepository, kms: kmsService, tenantManager });
  const catalogManager = new HealthDcatManager({ resourceType: 'Catalog', repository: vaultRepository, kms: kmsService, tenantManager });
  const publicOfferingCatalogManager = new PublicOfferingCatalogManager({ repository: vaultRepository, protection: kmsService, tenantManager });
  const datasetManager = new HealthDcatManager({ resourceType: 'Dataset', repository: vaultRepository, kms: kmsService, tenantManager });
  const catalogRecordManager = new HealthDcatManager({ resourceType: 'CatalogRecord', repository: vaultRepository, kms: kmsService, tenantManager });
  const distributionManager = new HealthDcatManager({ resourceType: 'Distribution', repository: vaultRepository, kms: kmsService, tenantManager });
  const dataServiceManager = new HealthDcatManager({ resourceType: 'DataService', repository: vaultRepository, kms: kmsService, tenantManager });
  const provenanceManager = new ProvenanceManager({ repository: vaultRepository, kms: kmsService, tenantManager });
  const relatedPersonManager = new RelatedPersonManager(vaultRepository, blockchainAdapter, tenantManager);
  const researchStudyManager = new ResearchStudyManager({ vaultRepository, kmsService, tenantManager });
  const researchStudyConsentManager = new ResearchStudyConsentManager({ vaultRepository, kmsService, tenantManager });
  const groupManager = new GroupManager({ vaultRepository, kmsService, tenantManager });
  const consentManager = new ConsentManager({ vaultRepository, blockchainAdapter, tenantsCacheManager: tenantManager });
  const subjectIdentityLedger = buildSubjectIdentityLedgerPortFromEnv(
    config.dbProvider === 'mem' && verifierProvider === 'mem' && isLocalDemoSecurityMode() ? 'memory' : 'fabric',
  );
  const subjectIndexAccess = new SubjectIndexAccessManager(vaultRepository, kmsService, tenantManager);
  const resolvePatient = options.resolveClinicalDevicePatient;
  const launchAuthorization = configureSubjectIndexLaunchAuthorization(config.networkMode === 'network' ? 'network' : 'test-network');
  const forbidden = () => new ManagerError('The registered EHR launch is not authorized for this patient.', IssueType.Forbidden);
  async function resolveRegisteredEhrPatient({ tenantVaultId, recipient, identifier, launch, transport }: RegisteredEhrPatientRequest) {
    if (!launchAuthorization || !resolvePatient || !recipient || await tenantManager.getTenantDid(tenantVaultId) !== recipient
      || !await tenantManager.isTenantOperational(tenantVaultId)) throw forbidden();
    const authority = await authorizeSubjectIndexLaunch(readSubjectIndexRecord(launch), launchAuthorization, transport);
    if (!authority) throw forbidden();
    const { index } = authority;
    const targetSector = index?.sector ?? authority.actor.sector;
    if ((index && index.providerDid !== recipient) || !tenantVaultId.startsWith(`${targetSector}_`)) throw forbidden();
    const namespacedIdentifier = resolveSubjectIndexIdentifier(identifier, authority.profile);
    if (!namespacedIdentifier) throw forbidden();
    const assetId = buildSubjectIdentifierAssetId(namespacedIdentifier);
    const card = await subjectIdentityManager.findCurrentIdentityCard(tenantVaultId, assetId, authority.purpose);
    if (!card) return undefined;
    const patient = await resolvePatient({ vaultId: tenantVaultId, subjectDid: card });
    if (!patient) return undefined;
    return {
      actor: authority.actor, purpose: authority.purpose, sections: authority.profile.sections, index,
      patient: { subjectReference: patient.reference, providerDid: recipient, tenantVaultId, sector: targetSector },
    };
  }

  const subjectIdentityManager: SubjectIdentityManager = new SubjectIdentityManager(
    vaultRepository,
    kmsService,
    tenantManager,
    subjectIdentityLedger,
    launchAuthorization && resolvePatient ? async input => {
      const access = await resolveRegisteredEhrPatient(input);
      if (!access) return undefined;
      const decision = await subjectIndexAccess.evaluate(access);
      if (decision.status !== 'matched') throw forbidden();
      return decision.subjectReference;
    } : undefined,
  );
  const resolveIndexProvider = subjectIdentityLedger?.resolveProvider;
  const resolveSubjectIndexMatch = resolveIndexProvider && resolvePatient
    ? (request: SubjectIndexResolutionRequest) => subjectIndexAccess.resolve(request, async assetId => {
        const provider = await resolveIndexProvider(assetId);
        if (!provider) return undefined;
        const { indexProviderDid: providerDid } = provider;
        const tenantVaultId = await tenantManager.findTenantVaultIdByDid?.(providerDid);
        if (!tenantVaultId || await tenantManager.getTenantDid(tenantVaultId) !== providerDid) {
          throw new Error('subject_index_provider_route_unavailable');
        }
        const { sector } = request.actor;
        if (!tenantVaultId.startsWith(`${sector}_`) || !await tenantManager.isTenantOperational(tenantVaultId)) {
          throw new Error('subject_index_provider_route_unavailable');
        }
        const card = await subjectIdentityManager.findCurrentIdentityCard(tenantVaultId, assetId, request.purpose);
        if (!card) return undefined;
        const patient = await resolvePatient({ vaultId: tenantVaultId, subjectDid: card });
        if (!patient) return undefined;
        return { subjectReference: patient.reference, providerDid, tenantVaultId, sector };
      })
    : undefined;

  const discoveryService = new DiscoveryService(tenantManager);

  return {
    hostingManager,
    icaManager,
    messagingManager,
    employeeManager,
    credentialManager,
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
    subjectIdentityManager,
    resolveSubjectIndexMatch,
    taskService,
    taskManager,
    discoveryService,
    verifyRecipientCredential,
    clearingHouseService,
    localClearingHouseVerifier,
    activationClearingHouseService,
    replayProtectionStore,
  };
}
