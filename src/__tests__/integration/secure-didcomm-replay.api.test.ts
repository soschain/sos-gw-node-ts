// Wearable linking: a registered controller submits one signed Communication, verifies the terminal receipt and reads the protected link. A mixed batch writes neither entry. Routine Communication still persists, a new transport for the same command keeps the first effective time, and another card cannot acquire a link.
// Wearable sharing: the signed controller opens sharing for the exact triage assignment, receives the operation receipt, and can revoke it. An assigned responder installation can see the regional sample while the grant is current. A foreign installation, unassigned incident, other card or replay cannot gain access. The sample stays outside routine observations.
// Wearable capture: the current controller submits one bounded signed Communication with one flat Observation. Verify the exact receipt and readback for the assigned responder through the canonical Observation route. Reject another card, device or patient, and deny publication after withdrawal. Keep the legacy producer covered during migration.
// Flow contract: 1) provision real local KMS keys and an encrypted current registered profile; 2) authenticate a genuinely signed fixture bearer; 3) decrypt a real KEM/AES envelope and verify its registered ML-DSA-44 or supported EC signature; 4) reject missing inner signatures or a missing signed operational jti before queue/store writes; 5) admit a valid jti once and deny replay. Plain bearer bootstrap and polling do not acquire a wallet nonce requirement. This is local route admission, not Fabric or clinical authorization evidence. Signed centre decisions and their polling receipts remain bound to the organization route. A donor reservation requires signed admission and polling with the original bearer and route. Replacement availability is protected on the original donor route. Marketplace discovery uses the same protected donor polling route. Attendance confirmation preserves the same registered submission and polling requirements.
// Scheduling: accept an encrypted registered donor reply envelope on the individual provider route and reject plaintext before queueing.
// Device delivery: 1) associate a device through the authenticated HTTP route; 2) sign and encrypt a collection to the Gateway; 3) verify its receipt and idempotent delivery; 4) close the assignment through HTTP; 5) deny a reading at closure and read the retained history; 6) withdraw a reading through a distinct exact-device grant and verify it stays hidden after a sender retries delivery.
// Emergency access: 7) record a clinic-owned reading and keep it protected from routine controller readback; 8) verify a signed read-only token with the current persisted emergency Consent and acknowledged controller notice; 9) deny another patient's request, mutation and readback after the emergency Consent expires.
// Clinic access: verify that an authorized member of the equipment owner can read the signed measurement with a clinical grant without patient consent, then close the assignment. The same grant cannot withdraw it and a different clinic cannot read it.
// Retained history: after closure discover the device from signed measurements under current clinic authority or audited patient-specific Break Glass. A different clinic, a revoked presenter and an expired emergency grant cannot discover it. Emergency discovery follows retained observations even after equipment leaves the catalogue.
// URL delivery: persist a signed manufacturer's collection link as a patient-scoped DocumentReference. Keep it as a locator and require the manufacturer to authorize any later read.
// Collection conflict: reject a signed batch containing a new reading followed by a conflicting replacement and leave the patient's indexed readings unchanged.
// Device capability: reject a collection from the registered sender if a measurement is outside the device's declared observation codes.
// Personal Vitals: exercise pulse and oxygen saturation on the same route and under the same authority checks as the existing device measurements.
// Active source discovery: discover an assigned device with declared observation codes before capture, under the patient and equipment owner's routine reading scope.
// Capability link: return the registered public FHIR description only for an active assignment in the caller's reading scope.
// Monitoring notices: the patient controller can read the two clinic monitoring events after assignment and closure. Retries keep one Communication per transition. Routine professionals and other patients cannot read these notices.
// Controller capture: a verified individual installation submits the exact patient collection and loses publishing authority when its protected licence is revoked.
import {afterEach,beforeEach,describe,expect,it,jest} from '@jest/globals';
import express from 'express';
import request from 'supertest';
import {decodeJwt,importJWK,jwtVerify,SignJWT} from 'jose';
import {randomUUID} from 'node:crypto';
import {CryptographyService,Content,type MlkemPrivateJwk} from 'antifraud-data-utils-ts/cryptography';
import {SchemaOrgOrganizationClaim} from 'antifraud-data-utils-ts/schema-org-claims';
import {buildOrganizationEmployeeDidWeb} from 'antifraud-data-utils-ts/organization-identity';
import {REPOSITORY_SAFE_EXAMPLES as e} from 'sos-data-utils-ts/repository-privacy';
import {DataspaceSectors} from 'sos-data-utils-ts/dataspace-sectors';
import {BundleTypes} from 'sos-data-utils-ts/bundle-contract';
import {DataCollectionIds} from 'sos-data-utils-ts/gateway-data-collections';
import {buildIncidentDeviceCapture,IncidentWearableCommunicationReference} from 'sos-data-utils-ts/incident-device-observation';
import type {ConfidentialStorageDoc} from 'sos-data-utils-ts/confidential-storage';
import {HealthcareCoreSections} from 'sos-data-utils-ts/healthcare-sections';
import {HealthcareActorRoleCodes,HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles';
import {createPatientDeviceAssociationClient} from 'sos-sdk-core-ts/patient-device-association-client';
import {buildIndividualDidWeb,buildIndividualMemberDidWeb,buildSecureIdValueIndividual,buildSecureIdValueMember} from 'sos-data-utils-ts/hosted-did';
import {SecureIdTypesIndividual} from 'sos-data-utils-ts/identity-identifiers';
import {HealthcareConsentPurposes,ResourceTypesFhirR4} from 'fhir-data-utils-ts';
import {CommunicationClaim,DeviceClaim,DocumentReferenceClaim,TaskClaim} from 'fhir-data-utils-ts/claims';
import {buildServiceRequestTriageTaskFlatEntry} from 'fhir-data-utils-ts/care-emergency-alert';
import {buildVitalSignObservation,ObservationClaim,projectVitalSignObservationR4,VitalSignCode} from 'fhir-data-utils-ts/vital-sign-observations';
import {AdapterCryptoSdkNode} from '../../gdc-backend-utils-node/adapters/node/crypto';
import {KmsService} from '../../services/KmsService';
import {TenantsCacheManager} from '../../managers/TenantsCacheManager';
import {VaultMemRepository} from '../../database/repositories/vault/vault.mem.repository';
import {AsyncResponseStoreMem} from '../../adapters/async-response-store.mem';
import {IncidentDeviceAuthorityMem} from '../../adapters/incident-device-authority-mem';
import {createRegionalIncidentDeviceRuntime} from '../../bootstrap/incident-device-runtime';
import {createRegionalWearableSharingTrust} from '../../bootstrap/incident-wearable-trust';
import {createIncidentDeviceSmartAuthentication} from '../../services/IncidentDeviceSmartAuthentication';
import {IncidentWearableLinkDirectory} from '../../services/IncidentWearableLinkDirectory';
import {ReplayProtectionStoreMem} from '../../adapters/replay-protection-store';
import {createApiRouter} from '../../routes/api';
import {getTenantVaultId} from '../../utils/tenant';
import {getEnvSectionId} from '../../utils/section-env';
import {buildDeterministicSignedJwt,deriveDeterministicEcJwkPair} from '../utils/deterministic-jwt-fixtures';
import {invokeExpress} from './helpers/invokeExpress';
import {createPatientDeviceAssociationMemoryRecords} from '../../adapters/patient-device-association-records';
import {QueueAdapterMem} from '../../adapters/queue-mem';
import {createPatientDeviceAssociationRuntime} from '../../bootstrap/patient-device-association-runtime';
import {createPatientDeviceAssociationSubjectResolver} from '../../bootstrap/patient-device-association-subject';
import {createPatientDeviceCommunicationImport} from '../../bootstrap/patient-device-communication-import';
import {CommunicationManager} from '../../managers/CommunicationManager';
import {careCoordinationTriageStorageSection} from '../../managers/CareCoordinationManager';
import {patientDeviceObservationSection,readPatientDeviceObservations} from '../../services/PatientDeviceObservationVault';
import {configurePatientDeviceAssociationCatalog} from '../../bootstrap/patient-device-association-catalog';
import {individualMemberAssurance,registeredIndividualControllerMethods} from '../../services/registered-individual-member-authority';
import {professionalAssurance} from '../../services/LedgerPresentationVerifier';
import {BreakGlassService,hasCurrentBreakGlassConsent} from '../../security/break-glass';
import {getIndividualSectionId} from '../../utils/individual-sections';
import {getClinicalCreatorBindingsSectionId} from '../../utils/clinical-creator-binding';
import {Worker} from '../../worker';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { initializeTenantServicesConfig } from '../../utils/services';
import { APPOINTMENT_ATTENDANCE_EXAMPLE, APPOINTMENT_AVAILABILITY_EXAMPLE, APPOINTMENT_DONOR_RESERVATION_EXAMPLE, APPOINTMENT_MARKETPLACE_EXAMPLE, APPOINTMENT_OFFER_EXAMPLE } from '../../shared/appointment-reservation-contract';
import {AnimalIndividualRegistration,GatewayClaim} from '../../shared/gateway-claim-contract';
import {LICENSE_USER_CLASS_INDIVIDUAL} from '../../constants/domain';
import {requireRegisteredIndividualController} from '../../utils/appointment-scheduling-authority';
// Synthetic measured values are asserted at the gateway boundary to detect metric confusion.
const temperature = { kind: 'temperature', code: VitalSignCode.temperature, value: 38, conflictingValue: 39 } as const;
const pulse = { kind: 'heart-rate', code: VitalSignCode.heartRate, value: 82, conflictingValue: 83 } as const;
const oxygen = { kind: 'oxygen-saturation', code: VitalSignCode.oxygenSaturation, value: 97, conflictingValue: 98 } as const;
const original=process.env;
const vaultId=getTenantVaultId(DataspaceSectors.HealthCare,e.tenantId);
const route=`/${e.tenantId}/cds-es/v1/health-care/digitaltwin/org.hl7.fhir.api/Composition/_search`;
let kms:KmsService,vault:VaultMemRepository,crypto:CryptographyService,app:express.Express,bearer:string,queue:any,store:AsyncResponseStoreMem,signature:any,signingKey:any,senderEncryptionKey:MlkemPrivateJwk;
const wallet=deriveDeterministicEcJwkPair({seed:e.resourceUuid,purpose:e.tenantId});
const legacyWallet=deriveDeterministicEcJwkPair({seed:e.resourceUuid,purpose:e.tenantId,alg:'ES256K'});
const clientId=e.demoOrganizationUuids.healthCare;
const auth = { async verifyBearerToken(value: string) {
  const key = await importJWK(wallet.publicJwk as any, 'ES384');
  const result = await jwtVerify(value, key, { issuer: e.didWeb, audience: e.httpsBaseUrl, algorithms: ['ES384'] });
  return { valid: true, payload: result.payload };
} };
beforeEach(async()=>{
 process.env={...original,NODE_ENV:'test',DEPLOYMENT_ENV:'local',NETWORK_MODE:'test',SECURITY_MODE:'strict',DIDCOMM_PLAIN:'true',JSON_LEGACY:'true'};
 crypto=new CryptographyService(new AdapterCryptoSdkNode());vault=new VaultMemRepository();let current:KmsService;
 const tenantCache=new TenantsCacheManager(vault,()=>current,e.tenantId);current=new KmsService(crypto,tenantCache);kms=current;await kms.init();await kms.provisionKeys(vaultId);
 const encryptionKey=await kms.getPublicEncryptionKey(vaultId);expect(encryptionKey).toBeDefined();signingKey=await kms.getPublicVerificationKey(vaultId,'ML-DSA-44','comm_sig');expect(signingKey).toBeDefined();
 const senderKem=await crypto.generateKeyPairMlKem();senderEncryptionKey={...senderKem.publicJWKey,dBytes:senderKem.secretKeyBytes};
 const profile={id:clientId,status:'active',sequence:0,content:{clientId,actorDid:e.didWeb,jwks:{keys:[signingKey,wallet.publicJwk,legacyWallet.publicJwk,senderKem.publicJWKey]}}};
 await vault.put(vaultId,[await kms.protectConfidentialData(profile as any,vaultId)],getEnvSectionId('device-profiles'));
 const services=[
  {id:'#digitaltwin:org.hl7.fhir.api',type:'ApiService',serviceEndpoint:'Composition',actions:['_search'],selector:{sector:'health-care',section:'digitaltwin',format:'org.hl7.fhir.api'}},
  {id:'#organization:org.hl7.fhir.api',type:'ApiService',serviceEndpoint:'Appointment',actions:['_reserve','_respond'],selector:{sector:'health-care',section:'organization',format:'org.hl7.fhir.api'}},
  ...initializeTenantServicesConfig(GatewaySector.HEALTH_CARE).filter(service =>
    service.selector?.section === 'individual' && service.selector?.format === 'org.hl7.fhir.api'),
 ];
 const tenants={tenantExists:async()=>true,getCollectionName:async()=>vaultId,getDidServiceConfig:async()=>services,getTenant:async()=>({status:'active',authorizationStatus:'active',didConfig:{service:services}})};
 const token=await buildDeterministicSignedJwt({seed:e.resourceUuid,purpose:e.tenantId,payload:{iss:e.didWeb,sub:e.didWeb,aud:e.httpsBaseUrl,exp:Math.floor(Date.now()/1000)+300}});bearer=token.compactToken;
 queue={addJob:jest.fn(async()=>{})};store=new AsyncResponseStoreMem();jest.spyOn(store,'set');signature=jest.spyOn(crypto,'verifyDetachedJws');
 app=express();app.use(express.json());app.use(express.urlencoded({extended:true}));app.use(createApiRouter(queue,tenants as any,kms,store,vault,crypto,e.httpsBaseUrl,auth as any,new ReplayProtectionStoreMem()));
});

it.each([
  { sector: DataspaceSectors.HealthCare, jurisdiction: 'es', kind: 'person', measurement: temperature, unsupported: pulse },
  { sector: DataspaceSectors.HealthCare, jurisdiction: 'es', kind: 'person', measurement: pulse, unsupported: temperature },
  { sector: DataspaceSectors.HealthCare, jurisdiction: 'es', kind: 'person', measurement: oxygen, unsupported: temperature },
  { sector: DataspaceSectors.AnimalCare, jurisdiction: 'ca-bc', kind: AnimalIndividualRegistration.SubjectKind,
    measurement: temperature, unsupported: pulse },
] as const)('reads signed $sector $measurement.kind device measurements through routine and emergency access', async ({
  sector, jurisdiction, kind, measurement, unsupported,
}) => {
  process.env.LEDGER_DATA_CHANNEL_DEFAULT = 'device-emergency-test';
  const format = 'org.hl7.fhir.api';
  const section = 'individual';
  const vaultId = getTenantVaultId(sector, e.tenantId);
  const providerDid = `${e.didWeb}:${sector}`;
  if (sector === DataspaceSectors.AnimalCare) await kms.provisionKeys(vaultId);
  const communicationKey = await kms.getPublicVerificationKey(vaultId, 'ML-DSA-44', 'comm_sig');
  const encryptionKey = await kms.getPublicEncryptionKey(vaultId);
  const communicationKid = communicationKey?.kid;
  if (!communicationKey || !communicationKid || !encryptionKey) throw new Error('Missing fixture Gateway keys');
  const publisher = await kms.protectConfidentialData({
    id: clientId, status: 'active', sequence: 0,
    content: { clientId, actorDid: e.didWeb, jwks: { keys: [communicationKey, senderEncryptionKeyPublic()] } },
  }, vaultId);
  await vault.put(vaultId, [publisher], getEnvSectionId('device-profiles'));
  const secureIdTypeIndividual = SecureIdTypesIndividual.Uuid;
  const subjectDid = buildIndividualDidWeb({ providerDidWeb: providerDid, secureIdTypeIndividual,
    secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual, privateIdValueIndividual: e.resourceUuid }),
  });
  const patientReference = `Patient/${e.resourceUuid}`;
  const deviceReference = `Device/${e.wearableUuid}`;
  const reference = `urn:uuid:${e.wearableUuid}`;
  const time = new Date(e.organizationScopedResources.slotStart);
  let clock = time;
  const controllerUpload = measurement === pulse;
  const protection = { kms, vaultId };
  const registeredPatient = await kms.protectConfidentialData({
    id: e.resourceUuid, status: 'active', sequence: 0, content: { claims: {
      [GatewayClaim.OrganizationDid]: subjectDid,
      ...(controllerUpload && { [SchemaOrgOrganizationClaim.SameAs]: e.subjectCardProviders.humanIndexDid }),
      ...(kind === AnimalIndividualRegistration.SubjectKind && { [SchemaOrgOrganizationClaim.AdditionalType]: kind }),
    } },
  }, vaultId);
  await vault.put(vaultId, [registeredPatient], getEnvSectionId(section));
  const resolvePatient = createPatientDeviceAssociationSubjectResolver({ repository: vault, kms,
    resolveProvider: async id => id === vaultId ? { collection: vaultId, issuer: providerDid } : undefined,
  });
  const controllerDid = `${providerDid}:controller`;
  const wearableScope = `organization/Composition.cu?${new URLSearchParams({
    subject: subjectDid, section: HealthcareCoreSections.VitalSigns.attributeValue,
  })}`;
  const uploadClientId = e.wearableUuid;
  const uploadLicenceId = e.organizationScopedResources.serviceUuid;
  const uploadActor = buildIndividualMemberDidWeb({
    individualDidWeb: subjectDid, roleType: HealthcareActorRoles.Controller.split('|')[0], roleValue: HealthcareActorRoleCodes.Controller,
    memberId: buildSecureIdValueMember({ secureIdTypeMember: SecureIdTypesIndividual.Phone, privateIdValueMember: e.phoneE164 }),
  });
  const uploadGrant = await (async () => {
    if (!controllerUpload) return '';
    await vault.put(vaultId, [await kms.protectConfidentialData({
      id: uploadClientId, status: 'active', sequence: 0,
      content: { clientId: uploadClientId, actorDid: uploadActor, profileDid: uploadActor, authorizedSubjectDid: subjectDid,
        authenticatedSubject: 'fixture-controller', authenticatedTelephone: e.phoneE164, licenseId: uploadLicenceId,
        jwks: { keys: [wallet.publicJwk, senderEncryptionKeyPublic()] } },
    }, vaultId)], getEnvSectionId('device-profiles'));
    const grant = await buildDeterministicSignedJwt({ seed: e.resourceUuid, purpose: e.tenantId, payload: {
      iss: providerDid, aud: providerDid, sub: uploadActor, client_id: uploadClientId, acr: individualMemberAssurance,
      amr: [...registeredIndividualControllerMethods], scope: wearableScope, exp: Math.floor(Date.now() / 1000) + 300,
    } });
    return grant.compactToken;
  })();
  const clinicalOrganization = `${providerDid}:organization:taxid:${e.demoOrganizationUuids.healthCare}`;
  const emergencyOrganization = `${providerDid}:organization:taxid:${e.demoOrganizationUuids.animalCare}`;
  const clinicalRole = kind === 'person' ? HealthcareActorRoles.NursingProfessional : HealthcareActorRoles.Veterinarian;
  const emergencyRole = kind === 'person' ? HealthcareActorRoles.Paramedic : HealthcareActorRoles.Veterinarian;
  const clinicianDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicalOrganization, role: clinicalRole,
    contactKind: 'phone', contact: e.phoneE164 });
  const responderDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: emergencyOrganization, role: emergencyRole,
    contactKind: 'phone', contact: e.firstContactPhoneE164 });
  let equipmentOwner: string | undefined;
  let registeredEquipment = true;
  let clinicWorkforceActive = true;
  const grantKey = await importJWK(wallet.publicJwk as any, 'ES384');
  const associationScope = `organization/Composition.cru?${new URLSearchParams({
    subject: subjectDid, section: HealthcareCoreSections.MedicalDevices.attributeValue,
  })}`;
  const observationScope = `organization/Observation.r?${new URLSearchParams({ subject: subjectDid, device: deviceReference })}`;
  const issueGrant = async (scope: string, authority: Record<string, unknown> = {
    sub: controllerDid, acr: individualMemberAssurance, amr: [...registeredIndividualControllerMethods],
  }) => (await buildDeterministicSignedJwt({
    seed: e.resourceUuid, purpose: e.tenantId,
    payload: {
      iss: providerDid, aud: providerDid, client_id: clientId, scope, ...authority,
      exp: Math.floor(Date.now() / 1000) + 300,
    },
  })).compactToken;
  const controllerGrant = await issueGrant(`${associationScope} ${observationScope}`);
  const associationGrant = await issueGrant(associationScope);
  const withdrawalGrant = await issueGrant(`${associationScope} ${observationScope.replace('Observation.r?', 'Observation.u?')}`);

  const observationCodes = measurement === temperature ? [temperature.code] : [pulse.code, oxygen.code];
  const catalog = configurePatientDeviceAssociationCatalog(JSON.stringify([{
    issuer: providerDid, reference, patientKinds: [kind], observationSenderDid: e.didWeb,
    observationCodes, ...(controllerUpload && { controllerObservationUpload: true }),
  }]))!;
  const capabilityUrl = 'https://manufacturer.example/monitoring/version-2.json';
  const services = [{
    id: `#${section}:${format}`, type: 'ApiService', serviceEndpoint: ResourceTypesFhirR4.Communication,
    actions: ['_batch', '_batch-response'], selector: { sector, section, format },
  }];
  const tenants = {
    tenantExists: async () => true, getTenantDid: async () => providerDid, getTenantJurisdiction: async () => jurisdiction,
    isTenantOperational: async () => true, findTenantVaultIdByDid: async () => vaultId,
    getDidDocument: async () => ({ id: providerDid }),
    getCollectionName: async () => vaultId, getDidServiceConfig: async () => services,
    getTenant: async () => ({ status: 'active', authorizationStatus: 'active', didConfig: { service: services } }),
  };
  const runtime = createPatientDeviceAssociationRuntime({
    recordsIn: (collection, section) => createPatientDeviceAssociationMemoryRecords(vault, collection, section),
    kms, clock: () => clock,
    resolveCollection: async id => id === vaultId ? vaultId : undefined,
    async resolvePatientReference(input) {
      const patient = await resolvePatient(input);
      return patient?.target.kind === input.kind ? patient.patientReference : undefined;
    },
    listDevices: async () => registeredEquipment ? [{
      reference, observationCodes, observationDefinitionUrl: capabilityUrl,
      ...(equipmentOwner && { ownerOrganizationDid: equipmentOwner }),
    }] : [],
    isObservationSender: catalog.isObservationSender,
    isControllerObservationDevice: catalog.isControllerObservationDevice,
    async resolveObservationController(job) {
      const authority = await requireRegisteredIndividualController({
        job, tenantManager: tenants, kmsService: kms, vaultRepository: vault,
        resolveSubject: async input => (await resolvePatient(input))?.target,
      });
      return authority.subjectReference;
    },
    authorization: {
      resolveTenant: async input => input.tenantId === e.tenantId && input.sector === sector && input.jurisdiction === jurisdiction
        ? { issuer: providerDid, vaultId } : undefined,
      verify: async token => (await jwtVerify(token, grantKey, { issuer: providerDid, audience: providerDid, algorithms: ['ES384'] })).payload,
      async verifyController(input) {
        if (input.actorDid !== controllerDid || input.clientId !== clientId) return undefined;
        return (await resolvePatient(input))?.target;
      },
      async verifyProfessional(input) {
        if (input.clientId !== clientId || (input.actorDid !== responderDid
          && (input.actorDid !== clinicianDid || !clinicWorkforceActive))) return undefined;
        return (await resolvePatient(input))?.target;
      },
      async verifyEmergency(input) {
        if (!await hasCurrentBreakGlassConsent(vault, input, clock.getTime())) return undefined;
        return (await resolvePatient(input))?.target;
      },
    },
  });
  const incidentClock = () => new Date(clock);
  const wearableLinks = new IncidentWearableLinkDirectory({ repository: vault, kms, clock: incidentClock });
  const incidentAuthority = new IncidentDeviceAuthorityMem(vault, {
    namespace: 'incident-link-receipt-fixture', kms, now: () => clock.getTime(), getCustodianAccessToken: async () => null,
  });
  const incidentRuntime = createRegionalIncidentDeviceRuntime({
    repository: vault, kms, clock: incidentClock,
    authority: incidentAuthority,
    sharing: createRegionalWearableSharingTrust({
      repository: vault, kms, replay: new ReplayProtectionStoreMem(),
      tenantCollection: async id => id === vaultId ? vaultId : undefined,
      tenantProviderDid: async id => id === vaultId ? providerDid : undefined,
    }),
  });
  const authenticateWearable = createIncidentDeviceSmartAuthentication({
    requireLedgerVerification: true,
    resolveTenant: async input => input.tenantId === e.tenantId && input.jurisdiction === jurisdiction && input.sector === sector
      ? { vaultId, issuer: providerDid } : undefined,
    verify: async (token, requestedVaultId) => {
      if (requestedVaultId !== vaultId) return {};
      return (await jwtVerify(token, grantKey, { issuer: providerDid, audience: providerDid, algorithms: ['ES384'] })).payload;
    },
  });
  const incidentDevices = { ...incidentRuntime, authenticate: authenticateWearable };
  const authorizeController = (job: Parameters<typeof requireRegisteredIndividualController>[0]['job']) =>
    requireRegisteredIndividualController({
      job, tenantManager: tenants, kmsService: kms, vaultRepository: vault,
      resolveSubject: async input => (await resolvePatient(input))?.target,
    });
  const incidentWearableCommands = {
    authenticate: authenticateWearable, link: incidentRuntime.link, capture: incidentRuntime.capture,
    share: incidentRuntime.share, withdraw: incidentRuntime.withdraw, authorizeController,
  };
  const communicationManager = new CommunicationManager({
    tenantsCacheManager: tenants as unknown as TenantsCacheManager, kmsService: kms, vaultRepository: vault,
    importDeviceCollection: createPatientDeviceCommunicationImport(runtime),
    ...(controllerUpload && { incidentWearableCommands }),
  });
  const responseStore = new AsyncResponseStoreMem();
  const worker = new Worker({
    communicationManager, tenantManager: tenants as unknown as TenantsCacheManager,
    hostingManager: { async process() { throw new Error('Unexpected hosting operation in device delivery'); } },
  }, e.httpsBaseUrl, kms);
  const transportQueue = new QueueAdapterMem(responseStore, worker);
  const server = express();
  server.use(express.urlencoded({ extended: true }));
  server.use(express.json());
  const registeredAuth = { async verifyBearerToken(value: string) {
    return uploadGrant && value === uploadGrant
      ? { valid: true, payload: (await jwtVerify(value, grantKey, { issuer: providerDid, audience: providerDid, algorithms: ['ES384'] })).payload }
      : auth.verifyBearerToken(value);
  } };
  server.use(createApiRouter(transportQueue, tenants as any, kms, responseStore, vault, crypto,
    e.httpsBaseUrl, registeredAuth as any, new ReplayProtectionStoreMem(),
    undefined, undefined, false, undefined, undefined, [], controllerUpload ? incidentDevices : undefined, runtime));
  const base = `/${e.tenantId}/cds-${jurisdiction}/v1/${sector}/${section}/${format}`;
  const endpoint = `${base}/Communication/_batch`;
  const associationEndpoint = `${base}/DeviceUseStatement/_association`;
  const observationEndpoint = `${base}/Observation/_patient-device`;
  const monitoringEndpoint = `${base}/Communication/_patient-device-monitoring`;
  const listSources = (grant: string, patient = subjectDid) =>
    request(server).get(observationEndpoint).set('Authorization', `Bearer ${grant}`).query({ subjectDid: patient, sources: 'true' });
  const observation = projectVitalSignObservationR4(buildVitalSignObservation({
    entryId: e.resourceUuid, kind: measurement.kind, measuredAt: time.toISOString(), status: 'final',
    subjectReference: patientReference, deviceReference, value: measurement.value,
  }));
  const collection = { resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.collection, entry: [{ resource: observation }] };
  const communicationBody = (attachment: typeof collection | URL) => ({ resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.batch, data: [{ resource: {
    resourceType: ResourceTypesFhirR4.Communication,
    meta: { claims: {
      [CommunicationClaim.Status]: 'completed', [CommunicationClaim.Subject]: subjectDid,
      [CommunicationClaim.Topic]: HealthcareCoreSections.MedicalDevices.attributeValue,
      [CommunicationClaim.ContentAttachmentType]: 'application/fhir+json',
      ...(attachment instanceof URL
        ? { [CommunicationClaim.ContentAttachmentUrl]: attachment.href }
        : { [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify(attachment)).toString('base64') }),
    } },
  } }] });

  try {
    const association = { subjectDid, associationId: e.resourceUuid, deviceReference: reference };
    expect((await listSources(controllerGrant).expect(200)).body.entry).toEqual([]);
    await request(server).put(associationEndpoint).set('Authorization', `Bearer ${associationGrant}`).send(association).expect(200);
    expect((await listSources(controllerGrant).expect(200)).body.entry).toMatchObject([{ resource: { id: e.wearableUuid } }]);
    const deliver = async (attachment: typeof collection | URL, status: string, asController = false) => {
      const thid = randomUUID();
      const payload = {
        iss: asController ? uploadActor : e.didWeb, aud: asController ? providerDid : e.httpsBaseUrl,
        thid, jti: randomUUID(), client_id: asController ? uploadClientId : clientId,
        type: 'application/didcomm-plain+json', body: communicationBody(attachment),
      };
      const signed = asController
        ? await new SignJWT(payload).setProtectedHeader({ kid: wallet.publicJwk.kid!, alg: 'ES384' })
          .sign(await importJWK(wallet.privateJwk as any, 'ES384'))
        : await kms.createCompactJws(payload, communicationKid, vaultId, 'comm_sig');
      const encrypted = await crypto.encryptJweToCompact(signed, {
        cty: 'JWS', skid: senderEncryptionKey.kid, jwk: senderEncryptionKeyPublic(),
      }, senderEncryptionKey, encryptionKey);
      await request(server).post(endpoint).set('Authorization', `Bearer ${asController ? uploadGrant : bearer}`)
        .type('form').send({ request: encrypted }).expect(202);
      await transportQueue.waitForEmptyQueue();
      const receipt = responseStore.get(thid);
      expect(receipt).toMatchObject({ status: 'COMPLETED', vaultId });
      const { decryptedBytes } = await crypto.decryptJwe(receipt!.result, senderEncryptionKey);
      const signedReply = Buffer.from(decryptedBytes).toString('utf8');
      await expect(crypto.verifyJws(signedReply, communicationKey)).resolves.toBe(true);
      expect(decodeJwt(signedReply).body).toMatchObject({ data: [{ response: { status } }] });
    };
    await deliver({ ...collection, entry: [{ resource: {
      ...observation, id: e.wearableUuid, subject: { reference: `Patient/${e.wearableUuid}` },
    } }] }, '403');
    const privateSection = getIndividualSectionId(subjectDid, 'attachments');
    await expect(vault.listContainersInSection(vaultId, privateSection)).resolves.toEqual([]);
    const collectionUrl = new URL(`https://manufacturer.example/collections/${e.organizationScopedResources.serviceUuid}`);
    await deliver(collectionUrl, '200');
    await deliver(collectionUrl, '200');
    const references = await vault.getContainersInSection<ConfidentialStorageDoc>(vaultId, getIndividualSectionId(subjectDid, 'document-references'));
    expect(references).toEqual([expect.objectContaining({ contentType: ResourceTypesFhirR4.DocumentReference, jwe: expect.anything() })]);
    const projected = await kms.unprotectConfidentialData<{ claims: Record<string, unknown> }>(references[0], vaultId);
    expect(projected.claims).toMatchObject({
      [DocumentReferenceClaim.Subject]: [subjectDid], [DocumentReferenceClaim.Location]: [collectionUrl.href],
    });
    expect(projected.claims).not.toHaveProperty(DocumentReferenceClaim.ContentData);
    await expect(vault.listContainersInSection(vaultId, privateSection)).resolves.toEqual([]);
    const linkedHistory = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
      .query({ subjectDid, deviceReference: reference }).expect(200);
    expect(linkedHistory.body.entry).toEqual([]);
    expect(linkedHistory.headers.link).toBe(`<${capabilityUrl}>; rel="describedby"`);
    const sdk = createPatientDeviceAssociationClient({ subjectDid, tenantId: e.tenantId, sector, jurisdiction }, async path => {
      const response = await request(server).get(path).set('Authorization', `Bearer ${controllerGrant}`);
      return Response.json(response.body, {
        status: response.status, headers: response.headers.link ? { Link: response.headers.link } : undefined,
      });
    });
    await expect(sdk.readObservationPage({ deviceReference: reference })).resolves.toMatchObject({
      observations: [], observationDefinitionUrl: capabilityUrl,
    });
    const unsupportedObservation = projectVitalSignObservationR4(buildVitalSignObservation({
      entryId: e.wearableUuid, kind: unsupported.kind, measuredAt: time.toISOString(), status: 'final',
      subjectReference: patientReference, deviceReference, value: unsupported.value,
    }));
    await deliver({ ...collection, entry: [...collection.entry, { resource: unsupportedObservation }] }, '403');
    const deniedHistory = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
      .query({ subjectDid, deviceReference: reference }).expect(200);
    expect(deniedHistory.body.entry).toEqual([]);
    if (controllerUpload) {
      await deliver(collection, '403', true);
      await vault.put(vaultId, [await kms.protectConfidentialData({
        id: uploadLicenceId, status: 'active', sequence: 1,
        content: { id: uploadLicenceId, status: 'active', userClass: LICENSE_USER_CLASS_INDIVIDUAL,
          exp: Math.floor(Date.now() / 1000) + 300, issuedToRole: HealthcareActorRoles.Controller, issuedToPhone: e.phoneE164,
          subjectId: e.resourceUuid, authorizedSubjectDid: subjectDid, deviceBindings: [{ clientId: uploadClientId, status: 'active' }] },
      }, vaultId)], getEnvSectionId('device-licenses'));
      const linkDeviceId = e.organizationScopedResources.departmentUuid;
      const linkScope = { tenantId: e.tenantId, jurisdiction, sector, subjectDid };
      const linkLabel = 'Registered Bluetooth monitor';
      const sessionKey = await importJWK(wallet.privateJwk as any, 'ES384');
      const communication = (claims: Record<string, string>) => ({
        type: 'Communication-v5.0.0',
        request: { method: 'POST', url: ResourceTypesFhirR4.Communication },
        resource: { resourceType: ResourceTypesFhirR4.Communication, meta: { claims } },
      });
      type WearableCommand =
        | { operation: 'link'; deviceId: string; label: string }
        | { operation: 'start'; deviceId: string; incidentId: string; requestId: string }
        | { operation: 'stop'; deviceId: string }
        | { operation: 'record'; deviceId: string; resource: ReturnType<typeof buildIncidentDeviceCapture>['resource'] };
      const wearableCommand = (operationId: string, selectedSubject: string, command: WearableCommand) => communication({
        [CommunicationClaim.Identifier]: operationId,
        [CommunicationClaim.Status]: 'completed',
        [CommunicationClaim.Subject]: selectedSubject,
        [CommunicationClaim.ContentReference]: IncidentWearableCommunicationReference,
        [CommunicationClaim.ContentAttachmentType]: 'application/json',
        [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify(command), 'utf8').toString('base64'),
      });
      const linkCommand = (operationId: string, selectedSubject: string) =>
        wearableCommand(operationId, selectedSubject, { operation: 'link', deviceId: linkDeviceId, label: linkLabel });
      const submitCommunications = async (...data: ReturnType<typeof communication>[]) => {
        const thid = randomUUID();
        const envelope = async (body?: Record<string, unknown>) => {
          const signed = await new SignJWT({
            iss: uploadActor, aud: providerDid, thid, client_id: uploadClientId,
            ...(body && { jti: randomUUID(), type: 'application/didcomm-plain+json', body }),
          }).setProtectedHeader({ kid: wallet.publicJwk.kid!, alg: 'ES384' }).sign(sessionKey);
          return crypto.encryptJweToCompact(signed, {
            cty: 'JWS', skid: senderEncryptionKey.kid, jwk: senderEncryptionKeyPublic(),
          }, senderEncryptionKey, encryptionKey);
        };
        await request(server).post(endpoint).set('Authorization', `Bearer ${uploadGrant}`)
          .type('form').send({ request: await envelope({
            resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.batch, data,
          }) }).expect(202);
        await transportQueue.waitForEmptyQueue();
        const polled = await request(server).post(`${endpoint}-response`).set('Authorization', `Bearer ${uploadGrant}`)
          .type('form').send({ request: await envelope() }).expect(200);
        const result = new URLSearchParams(polled.text).get('response');
        expect(result).toBeTruthy();
        const { decryptedBytes } = await crypto.decryptJwe(result!, senderEncryptionKey);
        const signedReply = Buffer.from(decryptedBytes).toString('utf8');
        await expect(crypto.verifyJws(signedReply, communicationKey)).resolves.toBe(true);
        const reply = decodeJwt(signedReply);
        expect(reply).toMatchObject({ thid, iss: providerDid, aud: uploadActor });
        return reply.body;
      };

      const channel = getIndividualSectionId(subjectDid, DataCollectionIds.communications);
      const noteId = randomUUID();
      const noteIdentifier = `urn:uuid:${noteId}`;
      const noteClaims = {
        [CommunicationClaim.Identifier]: noteIdentifier,
        [CommunicationClaim.Status]: 'completed',
        [CommunicationClaim.Subject]: subjectDid,
        [CommunicationClaim.NoteText]: 'Ordinary controller communication',
      };
      const note = communication(noteClaims);
      const operationId = randomUUID();
      const command = linkCommand(operationId, subjectDid);
      await expect(submitCommunications(note, command)).resolves.toMatchObject({ data: [{ response: { status: '400' } }] });
      await expect(wearableLinks.resolve(linkScope, linkDeviceId)).resolves.toBeUndefined();
      expect(await vault.get(vaultId, noteIdentifier, channel)).toBeFalsy();
      expect(await vault.get(vaultId, operationId, channel)).toBeFalsy();

      await expect(submitCommunications(note)).resolves.toMatchObject({
        data: [{ id: noteId, type: 'CommMsgExtended', response: { status: '200' } }],
      });
      const storedNote = await vault.get<ConfidentialStorageDoc>(vaultId, noteIdentifier, channel);
      expect(storedNote).toMatchObject({ jwe: expect.anything() });
      expect(storedNote?.content).toBeUndefined();
      await expect(kms.unprotectConfidentialData(storedNote!, vaultId)).resolves.toMatchObject({ claims: noteClaims });

      const linked = await submitCommunications(command);
      const effectiveFrom = clock.toISOString();
      await expect(wearableLinks.resolve(linkScope, linkDeviceId)).resolves.toMatchObject({
        deviceReference: `urn:uuid:${linkDeviceId}`, target: { kind: 'person', reference: subjectDid }, effectiveFrom,
      });
      expect(linked).toMatchObject({ data: [{ id: operationId, response: { status: '200' } }] });
      expect(await vault.get(vaultId, operationId, channel)).toBeFalsy();
      const initialClock = clock;
      clock = new Date(clock.getTime() + 1_000);
      try {
        await expect(submitCommunications(command)).resolves.toEqual(linked);
        await expect(wearableLinks.resolve(linkScope, linkDeviceId)).resolves.toMatchObject({ effectiveFrom });
      } finally {
        clock = initialClock;
      }
      const otherSubjectDid = `${subjectDid}-foreign`;
      const denied = await submitCommunications(linkCommand(randomUUID(), otherSubjectDid));
      expect(denied).toMatchObject({ data: [{ response: { status: '403' } }] });
      await expect(wearableLinks.resolve({ ...linkScope, subjectDid: otherSubjectDid }, linkDeviceId)).resolves.toBeUndefined();

      const incidentId = 'fixture-wearable-incident';
      const unassignedIncidentId = 'fixture-incident-unassigned';
      const assignmentId = e.organizationScopedResources.departmentUuid;
      const responderInstallation = e.demoOrganizationUuids.animalCare;
      const storeTriageTask = async (entryId: string, ownerId: string) => {
        const task = buildServiceRequestTriageTaskFlatEntry({
          identifier: `urn:uuid:${ownerId}`, entryId, serviceRequestReference: 'ServiceRequest/synthetic-wearable-incident',
          subjectReference: patientReference, requesterReference: patientReference,
          ownerReference: `PractitionerRole/${ownerId}`, authoredAt: clock.toISOString(),
        });
        const claims = Object.fromEntries(Object.entries({ ...task.claims, [TaskClaim.Status]: 'accepted' })
          .map(([name, value]) => [name, [value]]));
        await vault.put(vaultId, [await kms.protectConfidentialData({
          id: entryId, status: 'active', sequence: 0, content: { claims },
        }, vaultId)], careCoordinationTriageStorageSection);
      };
      await storeTriageTask(incidentId, assignmentId);
      await storeTriageTask(unassignedIncidentId, e.organizationScopedResources.serviceUuid);
      await vault.put(vaultId, [{
        id: assignmentId, kind: 'professional', authorIdentifier: `urn:uuid:${assignmentId}`,
        actorDids: [responderDid], dcrClientIds: [responderInstallation],
      }], getClinicalCreatorBindingsSectionId());
      const readScope = { ...linkScope, incidentId, responderDid };
      const responderGrant = (installationId: string) => issueGrant(
        `organization/Composition.r?${new URLSearchParams({ subject: subjectDid, section: HealthcareCoreSections.VitalSigns.attributeValue })}`,
        {
          sub: responderDid, client_id: installationId, acr: professionalAssurance,
          ledger_verified: true, emergency: true, break_glass_incident_id: incidentId,
        },
      );
      const professionalBearer = await responderGrant(responderInstallation);
      const readIncident = (grant = professionalBearer) => request(server).get(observationEndpoint)
        .set('Authorization', `Bearer ${grant}`).query({ subjectDid, incidentId });
      await readIncident().expect(403);
      await expect(incidentAuthority.resolveAuthorization(readScope)).resolves.toBeUndefined();

      const startId = randomUUID();
      const start: WearableCommand = { operation: 'start', deviceId: linkDeviceId, incidentId, requestId: randomUUID() };
      await expect(submitCommunications(wearableCommand(startId, subjectDid, start))).resolves.toMatchObject({
        data: [{ id: startId, response: { status: '200' } }],
      });
      const activeSharing = await incidentAuthority.resolveAuthorization(readScope);
      expect(activeSharing).toMatchObject({ sourceId: 'regional-vault', access: { patientId: e.resourceUuid, deviceId: linkDeviceId } });
      await readIncident().expect(204);

      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, start))).resolves.toMatchObject({
        data: [{ response: { status: '409' } }],
      });
      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, {
        ...start, incidentId: unassignedIncidentId, requestId: randomUUID(),
      }))).resolves.toMatchObject({ data: [{ response: { status: '403' } }] });
      await expect(submitCommunications(wearableCommand(randomUUID(), otherSubjectDid, {
        ...start, requestId: randomUUID(),
      }))).resolves.toMatchObject({ data: [{ response: { status: '403' } }] });
      await expect(incidentAuthority.resolveAuthorization(readScope)).resolves.toMatchObject({ revision: activeSharing!.revision });

      const incidentCapture = buildIncidentDeviceCapture({
        subjectDid, patientId: e.resourceUuid, deviceId: linkDeviceId, readingId: 'fixture-incident-pulse',
        measuredAt: clock.toISOString(), heartRate: pulse.value,
      });
      const sendIncidentCapture = () => request(server).post(`${base}/Observation/_incident-capture`)
        .set('Authorization', `Bearer ${uploadGrant}`).send(incidentCapture);
      await sendIncidentCapture().expect(204);
      expect((await readIncident().expect(200)).body).toMatchObject({
        sourceId: 'regional-vault', resource: { id: incidentCapture.resource.id, meta: { claims: {
          [ObservationClaim.ValueQuantityNumber]: String(pulse.value),
        } } },
      });
      clock = new Date(clock.getTime() + 1_000);
      const captureSigned = (readingId: string, heartRate: number = pulse.value) => buildIncidentDeviceCapture({
        subjectDid, patientId: e.resourceUuid, deviceId: linkDeviceId, readingId,
        measuredAt: clock.toISOString(), heartRate,
      }).resource;
      const recorded = captureSigned('fixture-signed-incident-pulse', pulse.value + 1);
      const record = { operation: 'record', deviceId: linkDeviceId, resource: recorded } as const;
      const recordId = randomUUID();
      await expect(submitCommunications(wearableCommand(recordId, subjectDid, record))).resolves.toEqual({
        resourceType: ResourceTypesFhirR4.Bundle, type: 'batch-response', total: 1,
        data: [{ type: ResourceTypesFhirR4.Communication, id: recordId, response: { status: '200' } }],
      });
      await readIncident().expect(200, { sourceId: 'regional-vault', resource: recorded });
      expect(await vault.get(vaultId, recordId, channel)).toBeFalsy();
      await expect(submitCommunications(wearableCommand(randomUUID(), otherSubjectDid, record))).resolves.toMatchObject({
        data: [{ response: { status: '403' } }],
      });
      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, {
        ...record, deviceId: e.wearableUuid,
      }))).resolves.toMatchObject({ data: [{ response: { status: '403' } }] });
      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, {
        ...record, resource: { ...recorded, meta: { claims: {
          ...recorded.meta.claims, [ObservationClaim.Subject]: `Patient/${e.wearableUuid}`,
        } } },
      }))).resolves.toMatchObject({ data: [{ response: { status: '400' } }] });
      const oversized = { ...recorded, note: 'x'.repeat(2048) };
      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, {
        ...record, resource: oversized,
      }))).resolves.toMatchObject({ data: [{ response: { status: '400' } }] });
      await readIncident().expect(200, { sourceId: 'regional-vault', resource: recorded });
      await readIncident(await responderGrant('foreign-responder-installation')).expect(403);
      await expect(vault.listContainersInSection(vaultId, getIndividualSectionId(subjectDid, patientDeviceObservationSection)))
        .resolves.toEqual([]);

      const stopId = randomUUID();
      await expect(submitCommunications(wearableCommand(stopId, subjectDid, {
        operation: 'stop', deviceId: linkDeviceId,
      }))).resolves.toMatchObject({ data: [{ id: stopId, response: { status: '200' } }] });
      await expect(incidentAuthority.resolveAuthorization(readScope)).resolves.toBeUndefined();
      await readIncident().expect(403);
      await sendIncidentCapture().expect(403);
      await expect(submitCommunications(wearableCommand(randomUUID(), subjectDid, {
        ...record, resource: captureSigned('fixture-incident-capture-after-withdrawal'),
      }))).resolves.toMatchObject({ data: [{ response: { status: '403' } }] });
      clock = initialClock;

      await deliver(collection, '200', true);
      const controllerReadback = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
        .query({ subjectDid, deviceReference: reference }).expect(200);
      expect(controllerReadback.body.entry).toMatchObject([{ resource: { meta: { claims: {
        [ObservationClaim.Code]: pulse.code, [ObservationClaim.ValueQuantityNumber]: String(pulse.value),
      } } } }]);
      await vault.put(vaultId, [{ id: uploadLicenceId, sequence: 2, status: 'inactive' }], getEnvSectionId('device-licenses'));
      await deliver(collection, '403', true);
    }
    await deliver(collection, '200');
    await deliver(collection, '200');
    const conflictingObservation = projectVitalSignObservationR4(buildVitalSignObservation({
      entryId: e.resourceUuid, kind: measurement.kind, measuredAt: time.toISOString(), status: 'final',
      subjectReference: patientReference, deviceReference, value: measurement.conflictingValue,
    }));
    await deliver({ ...collection, entry: [
      { resource: { ...observation, id: e.wearableUuid } },
      { resource: conflictingObservation },
    ] }, '409');
    clock = new Date(e.organizationScopedResources.slotEnd);
    await request(server).delete(associationEndpoint).set('Authorization', `Bearer ${associationGrant}`).send(association).expect(200);
    const activeDevices = await request(server).get(associationEndpoint).set('Authorization', `Bearer ${associationGrant}`)
      .query({ subjectDid }).expect(200);
    expect(activeDevices.body.entry).toEqual([]);
    await deliver({ ...collection, entry: [{ resource: {
      ...observation, id: e.wearableUuid, effectiveDateTime: clock.toISOString(),
    } }] }, '403');
    const observationQuery = { subjectDid, deviceReference: reference };
    await request(server).get(observationEndpoint).set('Authorization', `Bearer ${associationGrant}`)
      .query(observationQuery).expect(403);
    const history = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
      .query(observationQuery).expect(200);
    expect(history.headers.link).toBeUndefined();
    expect(history.body).toMatchObject({ type: 'searchset', entry: [{ resource: {
      meta: { versionId: '0', claims: { [ObservationClaim.Identifier]: e.resourceUuid } },
    } }] });
    expect(history.body.entry).toHaveLength(1);
    const records = createPatientDeviceAssociationMemoryRecords(vault, vaultId, getIndividualSectionId(subjectDid, patientDeviceObservationSection));
    const page = await readPatientDeviceObservations(records, protection, patientReference, deviceReference);
    expect(page.observations).toHaveLength(1);
    expect(page.observations[0].meta.claims).toMatchObject({
      [ObservationClaim.Subject]: patientReference, [ObservationClaim.Device]: deviceReference,
      [ObservationClaim.Status]: 'final', [ObservationClaim.Code]: measurement.code, [ObservationClaim.ValueQuantityNumber]: String(measurement.value),
    });
    const sourceAttachments = await vault.listContainersInSection(vaultId, privateSection);
    expect(sourceAttachments).toEqual([expect.objectContaining({ jwe: expect.anything() })]);
    expect(sourceAttachments[0]).not.toHaveProperty('content');
    const withdrawal = { ...observationQuery, operationId: randomUUID(), reason: 'incorrect-patient',
      observations: [{ id: history.body.entry[0].resource.id, revision: Number(history.body.entry[0].resource.meta.versionId) }] };
    await request(server).delete(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`).send(withdrawal).expect(403);
    const withdrawn = await request(server).delete(observationEndpoint).set('Authorization', `Bearer ${withdrawalGrant}`).send(withdrawal).expect(200);
    expect(withdrawn.body.observations).toEqual([{
      id: withdrawal.observations[0].id, previousRevision: 0, status: 'entered-in-error',
    }]);
    await deliver(collection, '200');
    const correctedHistory = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
      .query(observationQuery).expect(200);
    expect(correctedHistory.body.entry).toEqual([]);
    const monitoring = (grant: string, patient = subjectDid) => request(server).get(monitoringEndpoint)
      .set('Authorization', `Bearer ${grant}`).query({ subjectDid: patient });
    expect((await monitoring(controllerGrant).expect(200)).body.entry).toEqual([]);

    equipmentOwner = clinicalOrganization;
    const clinicalAuthority = {
      sub: clinicianDid, acr: professionalAssurance, ledger_verified: true, vp_token: 'fixture-workforce-proof',
      purpose: HealthcareConsentPurposes.Treatment,
    };
    const clinicalScope = (action: 'c' | 'r' | 'u') =>
      `organization/${ResourceTypesFhirR4.DeviceUseStatement}.${action}?${new URLSearchParams({ subject: subjectDid })}`;
    const professionalGrant = await issueGrant(clinicalScope('c'), clinicalAuthority);
    const clinicalReadGrant = await issueGrant(clinicalScope('r'), clinicalAuthority);
    const foreignClinicGrant = await issueGrant(clinicalScope('r'), { ...clinicalAuthority, sub: responderDid });
    const clinicalAssignment = { ...association, associationId: e.organizationScopedResources.serviceUuid };
    await request(server).put(associationEndpoint).set('Authorization', `Bearer ${professionalGrant}`)
      .send(clinicalAssignment).expect(200);
    expect((await listSources(clinicalReadGrant).expect(200)).body.entry).toMatchObject([{ resource: { id: e.wearableUuid } }]);
    expect((await listSources(controllerGrant).expect(200)).body.entry).toEqual([]);
    expect((await listSources(foreignClinicGrant).expect(200)).body.entry).toEqual([]);
    await request(server).put(associationEndpoint).set('Authorization', `Bearer ${professionalGrant}`)
      .send(clinicalAssignment).expect(200);
    const started = (await monitoring(controllerGrant).expect(200)).body.entry;
    expect(started).toEqual([{ resource: {
      resourceType: ResourceTypesFhirR4.Communication, id: expect.any(String),
      meta: { claims: {
        [CommunicationClaim.Identifier]: expect.any(String), [CommunicationClaim.Status]: 'completed',
        [CommunicationClaim.Subject]: subjectDid, [CommunicationClaim.Sender]: clinicalOrganization,
        [CommunicationClaim.Topic]: HealthcareCoreSections.MedicalDevices.attributeValue,
        [CommunicationClaim.Sent]: clock.toISOString(),
        [CommunicationClaim.About]: `DeviceUseStatement/${clinicalAssignment.associationId},${deviceReference}`,
        [CommunicationClaim.ContentString]: 'Clinical monitoring started.',
      } },
    } }]);
    await monitoring(clinicalReadGrant).expect(403);
    await monitoring(controllerGrant, `${subjectDid}-different`).expect(403);
    await deliver({ ...collection, entry: [{ resource: {
      ...observation, id: e.organizationScopedResources.scheduleUuid, effectiveDateTime: clock.toISOString(),
    } }] }, '200');
    await request(server).get(observationEndpoint).set('Authorization', `Bearer ${controllerGrant}`)
      .query(observationQuery).expect(403);

    const clinicHistory = () => request(server).get(observationEndpoint).set('Authorization', `Bearer ${clinicalReadGrant}`)
      .query(observationQuery);
    const clinicPage = await clinicHistory().expect(200);
    expect(clinicPage.headers.link).toBe(`<${capabilityUrl}>; rel="describedby"`);
    const clinicReading = clinicPage.body.entry;
    expect(clinicReading).toMatchObject([{ resource: { meta: { claims: {
      [ObservationClaim.Identifier]: e.organizationScopedResources.scheduleUuid, [ObservationClaim.Device]: deviceReference,
      [ObservationClaim.Subject]: patientReference, [ObservationClaim.Code]: measurement.code, [ObservationClaim.ValueQuantityNumber]: String(measurement.value),
    } } } }]);
    const foreignHistory = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${foreignClinicGrant}`)
      .query(observationQuery).expect(200);
    expect(foreignHistory.body.entry).toEqual([]);
    await request(server).delete(observationEndpoint).set('Authorization', `Bearer ${clinicalReadGrant}`).send({
      ...withdrawal, observations: [{ id: clinicReading[0].resource.id, revision: 0 }],
    }).expect(403);
    clinicWorkforceActive = false;
    await clinicHistory().expect(403);
    clinicWorkforceActive = true;
    const clinicalRemovalGrant = await issueGrant(clinicalScope('u'), clinicalAuthority);
    clock = new Date(clock.getTime() + 1_000);
    await request(server).delete(associationEndpoint).set('Authorization', `Bearer ${clinicalRemovalGrant}`)
      .send(clinicalAssignment).expect(200);
    await request(server).delete(associationEndpoint).set('Authorization', `Bearer ${clinicalRemovalGrant}`)
      .send(clinicalAssignment).expect(200);
    const events = (await monitoring(controllerGrant).expect(200)).body.entry;
    expect(events).toHaveLength(2);
    expect(events).toContainEqual(started[0]);
    expect(events).toContainEqual({ resource: {
      ...started[0].resource, id: expect.not.stringMatching(started[0].resource.id),
      meta: { claims: { ...started[0].resource.meta.claims, [CommunicationClaim.Identifier]: expect.any(String),
        [CommunicationClaim.Sent]: clock.toISOString(), [CommunicationClaim.ContentString]: 'Clinical monitoring ended.' } },
    } });
    expect((await clinicHistory().expect(200)).body.entry).toEqual(clinicReading);
    equipmentOwner = emergencyOrganization;
    const sources = await listSources(clinicalReadGrant).expect(200);
    expect(sources.body.entry).toEqual([{ resource: { resourceType: ResourceTypesFhirR4.Device, id: e.wearableUuid,
      meta: { claims: { [DeviceClaim.Identifier]: reference } } } }]);
    expect((await listSources(foreignClinicGrant).expect(200)).body.entry).toEqual([]);
    expect((await listSources(controllerGrant).expect(200)).body.entry).toEqual([]);
    await listSources(clinicalReadGrant, `${subjectDid}-other`).expect(403);
    await request(server).get(observationEndpoint).set('Authorization', `Bearer ${clinicalReadGrant}`)
      .query({ ...observationQuery, sources: 'true' }).expect(400);
    clinicWorkforceActive = false;
    await listSources(clinicalReadGrant).expect(403);

    const acknowledgeControllerNotice = jest.fn(async () => ({ notificationId: e.resourceUuid }));
    const emergencyService = new BreakGlassService({ async discoverDidsByHashes() { return []; },
      registerArtifactBundle: jest.fn(async () => ({ accepted: 1, txId: 'local-audit-fixture' })),
    }, vault, { notify: acknowledgeControllerNotice }, () => clock, {
      async resolveHostedPatient(input) {
        const patient = await resolvePatient(input);
        return patient?.target.kind === 'person' ? 'human' : patient?.target.kind;
      },
    });
    const emergencyRequest = { incidentId: e.resourceUuid, subjectKind: kind === 'person' ? 'human' : 'animal',
      reasonCode: kind === 'person' ? 'life-threatening' : 'animal-emergency',
      justification: 'Immediate access to monitor readings is needed for emergency treatment.',
    } as const;
    const emergencyScope = `organization/Composition.rs?${new URLSearchParams({ subject: subjectDid, section: '*' })}`;
    const emergency = await emergencyService.authorize({ tenantId: e.tenantId, jurisdiction, routeSector: sector,
      actorDid: responderDid, actorOrganizationDid: emergencyOrganization, requestingClientId: clientId, tokenAudience: providerDid,
      professionalRole: emergencyRole, subjectDid, requestedScope: emergencyScope, request: emergencyRequest,
      professionalCredentialVerified: true, ledgerVerified: true, requestedLifetimeSeconds: 900,
    });
    expect(acknowledgeControllerNotice).toHaveBeenCalledTimes(1);
    const emergencyGrant = await issueGrant(emergencyScope, {
      sub: responderDid, acr: professionalAssurance, ledger_verified: true, emergency: true,
      break_glass_incident_id: emergencyRequest.incidentId, break_glass_authorization_id: emergency.authorizationId,
      emergency_consent_id: emergency.emergencyConsentId,
    });
    registeredEquipment = false;
    expect((await listSources(emergencyGrant).expect(200)).body.entry).toEqual(sources.body.entry);
    await listSources(emergencyGrant, `${subjectDid}-unrelated`).expect(403);
    const restrictedGrant = await issueGrant(
      `${emergencyScope} organization/Observation.r?${new URLSearchParams({ subject: subjectDid, device: `Device/${e.resourceUuid}` })}`,
      {
        sub: responderDid, acr: professionalAssurance, ledger_verified: true, emergency: true,
        break_glass_incident_id: emergencyRequest.incidentId, break_glass_authorization_id: emergency.authorizationId,
        emergency_consent_id: emergency.emergencyConsentId,
      },
    );
    await listSources(restrictedGrant).expect(403);
    const emergencyRead = await request(server).get(observationEndpoint).set('Authorization', `Bearer ${emergencyGrant}`)
      .query(observationQuery).expect(200);
    expect(emergencyRead.body.entry).toMatchObject([{ resource: { meta: { claims: {
      [ObservationClaim.Identifier]: e.organizationScopedResources.scheduleUuid, [ObservationClaim.Device]: deviceReference,
      [ObservationClaim.Subject]: patientReference, [ObservationClaim.Code]: measurement.code, [ObservationClaim.ValueQuantityNumber]: String(measurement.value),
    } } } }]);
    await request(server).get(observationEndpoint).set('Authorization', `Bearer ${emergencyGrant}`)
      .query({ ...observationQuery, subjectDid: `${subjectDid}-unrelated` }).expect(403);
    await request(server).delete(observationEndpoint).set('Authorization', `Bearer ${emergencyGrant}`).send(withdrawal).expect(403);
    clock = new Date(emergency.consentExpiresAt);
    await listSources(emergencyGrant).expect(403);
    await request(server).get(observationEndpoint).set('Authorization', `Bearer ${emergencyGrant}`)
      .query(observationQuery).expect(403);
  } finally {
    transportQueue.stop();
  }
});
afterEach(()=>{kms?.destroy();vault?.clear();process.env=original;jest.restoreAllMocks();});
async function envelope(jti?:string,tamper=false,algorithm:'ML-DSA-44'|'ES384'|'ES256K'='ML-DSA-44',body:unknown={data:[]}){
 const payload={iss:e.didWeb,aud:e.httpsBaseUrl,thid:e.resourceUuid,...(jti!==undefined?{jti}:{}),client_id:clientId,type:'application/didcomm-plain+json',body};
 const signed=algorithm==='ML-DSA-44'?await kms.createCompactJws(payload,signingKey.kid,vaultId,'comm_sig'):(await buildDeterministicSignedJwt({seed:e.resourceUuid,purpose:e.tenantId,payload,alg:algorithm})).compactToken;const parts=signed.split('.');
 const compact=tamper?[parts[0],Content.objectToRawBase64UrlSafe({...payload,aud:e.tenantId}),parts[2]].join('.'):signed;
 return crypto.encryptJweToCompact(compact,{cty:'JWS',skid:senderEncryptionKey.kid,jwk:senderEncryptionKeyPublic()},senderEncryptionKey,await kms.getPublicEncryptionKey(vaultId) as any);
}
function senderEncryptionKeyPublic(){const {dBytes:_private,...publicKey}=senderEncryptionKey;return publicKey;}
async function unsignedEnvelope(){
 const payload={iss:e.didWeb,aud:e.httpsBaseUrl,jti:e.resourceUuid,thid:e.resourceUuid,client_id:clientId,type:'application/didcomm-plain+json',body:{data:[]}};
 return crypto.encryptJweToCompact(payload,{skid:senderEncryptionKey.kid,jwk:senderEncryptionKeyPublic()},senderEncryptionKey,await kms.getPublicEncryptionKey(vaultId) as any);
}
async function submit(request:string){return invokeExpress(app,{method:'POST',url:route,headers:{'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`},body:{request}});}
it('authenticates the encrypted appointment reservation and queues only its signed selection', async()=>{
 const reservationRoute=`/${e.tenantId}/cds-es/v1/health-care/organization/org.hl7.fhir.api/Appointment/_reserve`;
 const response=await invokeExpress(app,{method:'POST',url:reservationRoute,
   headers:{'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`},
   body:{request:await envelope(e.resourceUuid,false,'ML-DSA-44',APPOINTMENT_OFFER_EXAMPLE)},
 });
 expect(response.status).toBe(202);
 expect(response.headers.location).toContain('Appointment/_reserve-response');
 expect(signature).toHaveBeenCalled();
 expect(queue.addJob).toHaveBeenCalledTimes(1);
 expect(queue.addJob.mock.calls[0][1]).toMatchObject({action:'_reserve',content:{body:APPOINTMENT_OFFER_EXAMPLE},
   authenticatedTransport:{kind:'registered-didcomm',actorDid:e.didWeb,signedClientId:clientId,signingKeyId:signingKey.kid}});
});

it('queues an encrypted appointment reply on its registered individual provider route and rejects plaintext', async () => {
 const replyRoute=`/${e.tenantId}/cds-es/v1/health-care/individual/org.hl7.fhir.api/Appointment/_respond`;
 const plain=await invokeExpress(app,{method:'POST',url:replyRoute,
   headers:{'content-type':'application/json',authorization:`Bearer ${bearer}`},
   body:{thid:e.resourceUuid,iss:e.didWeb,body:{response:'accepted'}},
 });
 expect(plain.status).toBe(403);
 expect(queue.addJob).not.toHaveBeenCalled();
 const reply={appointmentId:e.resourceUuid,organizationDid:e.didWeb,slotReference:'Slot/plasma-one',expectedRevision:1,response:'accepted'};
 const signed=await invokeExpress(app,{method:'POST',url:replyRoute,
   headers:{'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`},
   body:{request:await envelope(e.resourceUuid,false,'ML-DSA-44',reply)},
 });
 expect(signed.status).toBe(202);
 expect(signed.headers.location).toContain('Appointment/_respond-response');
 expect(queue.addJob.mock.calls[0][1]).toMatchObject({section:'individual',action:'_respond',content:{body:reply},
   authenticatedTransport:{kind:'registered-didcomm',actorDid:e.didWeb,signedClientId:clientId}});
});

it('binds appointment reply polling to the original bearer and route', async () => {
 const replyRoute=`/${e.tenantId}/cds-es/v1/health-care/individual/org.hl7.fhir.api/Appointment/_respond`;
 const reply={appointmentId:e.resourceUuid,organizationDid:e.didWeb,slotReference:'Slot/plasma-one',expectedRevision:1,response:'accepted'};
 const form={request:await envelope(e.resourceUuid,false,'ML-DSA-44',reply)};
 const headers={'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`};
 const submitted=await invokeExpress(app,{method:'POST',url:replyRoute,headers,body:form});
 expect(submitted.status).toBe(202);
 const poll={method:'POST',url:`${replyRoute}-response`,headers,body:form};
 const wrongSession=await invokeExpress(app,{...poll,headers:{...headers,authorization:'Bearer another-session'}});
 expect(wrongSession.status).toBe(404);
 const wrongAction=await invokeExpress(app,{...poll,url:replyRoute.replace('_respond','_search-response')});
 expect(wrongAction.status).toBe(404);
 const plainPoll=await invokeExpress(app,{...poll,headers:{...headers,'content-type':'application/json'},body:{thid:e.resourceUuid}});
 expect(plainPoll.status).toBe(403);
 const ownPoll=await invokeExpress(app,poll);
 expect(ownPoll.status).toBe(202);
 expect(JSON.parse(ownPoll.text)).toMatchObject({thid:e.resourceUuid,status:'PENDING'});
});

it.each([
 ['reservation', '_reserve', APPOINTMENT_DONOR_RESERVATION_EXAMPLE],
 ['replacement availability', '_availability', APPOINTMENT_AVAILABILITY_EXAMPLE],
 ['marketplace availability', '_availability', APPOINTMENT_MARKETPLACE_EXAMPLE],
 ['attendance confirmation', '_confirm-attendance', APPOINTMENT_ATTENDANCE_EXAMPLE],
])('queues registered donor %s and protects the result on its original route', async (_label, action, selection) => {
 const route=`/${e.tenantId}/cds-es/v1/health-care/individual/org.hl7.fhir.api/Appointment/${action}`;
 const headers={'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`};
 const form={request:await envelope(e.resourceUuid,false,'ML-DSA-44',selection)};
 const plain=await invokeExpress(app,{method:'POST',url:route,
   headers:{...headers,'content-type':'application/json'},body:{thid:e.resourceUuid,body:selection}});
 expect(plain.status).toBe(403);
 const submitted=await invokeExpress(app,{method:'POST',url:route,headers,body:form});
 expect(submitted.status).toBe(202);
 expect(queue.addJob.mock.calls[0][1]).toMatchObject({section:'individual',action,content:{body:selection},
   authenticatedTransport:{kind:'registered-didcomm',actorDid:e.didWeb,signedClientId:clientId}});
 const poll={method:'POST',url:`${route}-response`,headers,body:form};
 expect((await invokeExpress(app,{...poll,headers:{...headers,authorization:'Bearer another-session'}})).status).toBe(404);
 expect((await invokeExpress(app,{...poll,url:poll.url.replace('/individual/','/organization/')})).status).toBe(404);
 expect((await invokeExpress(app,poll)).status).toBe(202);
});

it.each(['accepted', 'cancelled', 'arrived', 'fulfilled'])(
 'queues the centre decision %s as signed DIDComm and binds its polling receipt to the submitting route', async response => {
 const replyRoute=`/${e.tenantId}/cds-es/v1/health-care/organization/org.hl7.fhir.api/Appointment/_respond`;
 const reply={appointmentId:e.resourceUuid,slotReference:'Slot/plasma-one',expectedRevision:2,response};
 const headers={'content-type':'application/x-www-form-urlencoded',authorization:`Bearer ${bearer}`};
 const form={request:await envelope(e.resourceUuid,false,'ML-DSA-44',reply)};
 const plain=await invokeExpress(app,{method:'POST',url:replyRoute,
   headers:{...headers,'content-type':'application/json'},body:{thid:e.resourceUuid,body:reply}});
 expect(plain.status).toBe(403);
 const submitted=await invokeExpress(app,{method:'POST',url:replyRoute,headers,body:form});
 expect(submitted.status).toBe(202);
 expect(queue.addJob.mock.calls[0][1]).toMatchObject({section:'organization',action:'_respond',content:{body:reply}});
 const own=await invokeExpress(app,{method:'POST',url:`${replyRoute}-response`,headers,body:form});
 expect(own.status).toBe(202);
 const alias=await invokeExpress(app,{method:'POST',url:replyRoute.replace('_respond','_reserve-response'),headers,body:form});
 expect(alias.status).toBe(404);
});

describe('signed operational nonce admission',()=>{
 it('rejects an otherwise valid registered signed request with no authenticated message identifier',async()=>{
  const response=await submit(await envelope());expect(response.status).toBe(400);expect(signature).toHaveBeenCalled();expect(queue.addJob).not.toHaveBeenCalled();expect(store.set).not.toHaveBeenCalled();
 });
 it('rejects an empty operational jti instead of skipping durable replay admission',async()=>{
  const response=await submit(await envelope('  '));expect(response.status).toBe(400);expect(signature).toHaveBeenCalled();expect(queue.addJob).not.toHaveBeenCalled();expect(store.set).not.toHaveBeenCalled();
 });
 it('admits a valid signed jti once and rejects the exact replay before a second queue write',async()=>{
  const packed=await envelope(e.resourceUuid);expect((await submit(packed)).status).toBe(202);expect((await submit(packed)).status).toBe(409);expect(queue.addJob).toHaveBeenCalledTimes(1);expect(store.set).toHaveBeenCalledTimes(1);
 });
 it.each(['ES384','ES256K'] as const)('admits an actual encrypted request signed by its current registered %s key',async algorithm=>{
  expect((await submit(await envelope(e.resourceUuid,false,algorithm))).status).toBe(202);expect(queue.addJob).toHaveBeenCalledTimes(1);expect(store.set).toHaveBeenCalledTimes(1);expect(signature).not.toHaveBeenCalled();
 });
 it.each(['ES384','ES256K'] as const)('rejects modified business bytes under an otherwise registered %s key',async algorithm=>{
  expect((await submit(await envelope(e.resourceUuid,true,algorithm))).status).toBe(401);expect(queue.addJob).not.toHaveBeenCalled();expect(store.set).not.toHaveBeenCalled();
 });
 it('rejects a genuinely encrypted business envelope without an inner signature before admission',async()=>{
  expect((await submit(await unsignedEnvelope())).status).toBe(401);expect(signature).not.toHaveBeenCalled();expect(queue.addJob).not.toHaveBeenCalled();expect(store.set).not.toHaveBeenCalled();
 });
 it('retains unsigned encrypted demonstrations only in the explicit local Demo profile',async()=>{
  process.env.SECURITY_MODE='demo';expect((await submit(await unsignedEnvelope())).status).toBe(202);expect(signature).not.toHaveBeenCalled();expect(queue.addJob).toHaveBeenCalledTimes(1);
 });
 it('still rejects a substituted signed payload before replay or persistence',async()=>{
  expect((await submit(await envelope(e.resourceUuid,true))).status).toBe(401);expect(queue.addJob).not.toHaveBeenCalled();expect(store.set).not.toHaveBeenCalled();
 });
 it('keeps existing plain bearer requests outside the signed operational nonce requirement',async()=>{
  process.env.SECURITY_MODE='compat';const response=await invokeExpress(app,{method:'POST',url:route,headers:{'content-type':'application/json',authorization:`Bearer ${bearer}`},body:{thid:e.resourceUuid,body:{data:[]}}});expect(response.status).toBe(202);expect(queue.addJob).toHaveBeenCalledTimes(1);
 });
 it('permits the missing-nonce demonstration profile only when it is explicitly local',async()=>{
  process.env.SECURITY_MODE='demo';expect((await submit(await envelope())).status).toBe(202);expect(queue.addJob).toHaveBeenCalledTimes(1);
 });
});
