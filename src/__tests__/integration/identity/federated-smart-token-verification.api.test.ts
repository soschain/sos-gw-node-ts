// Flow contract: an EHR registered with one custodian authenticates its verification request, receives only a signed RFC 9701 result, and never submits this OAuth exchange through the generic DIDComm job route.
// Over four local HTTP origins, the manufacturer routes two indexes' SMART grants to the issuing index. A remote emergency read also requires the clinic's current workforce receipt.
// The equipment owner refuses new reservations for a retired unit and accepts a signed release only for the index holding the reservation.
// A real owner HTTP connection can close after a signed mutation commits. The patient index recovers with the same assignment ID and preserves ownership on retry.
// Human and veterinary patient routes run on separate origins. Each verifies its own signed grant and persists only its own assignment.
// The manufacturer accepts a routine remote professional read only while the exact device consent and clinic registration are current.
// The manufacturer fixture returns only captures in the exact authorized patient, device and assignment window after verifying the signed receipt.
// The patient index verifies a caregiver's signed presentation against the current registered device, licence and consent before releasing readings.

import express from 'express';
import { createHash, randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { importJWK, jwtVerify } from 'jose';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { createApiRouter } from '../../../routes/api';
import { createPatientDeviceAssociationRouter } from '../../../routes/patient-device-association';
import { invokeExpress } from '../helpers/invokeExpress';
import { FederatedSmartVerificationManager } from '../../../managers/FederatedSmartVerificationManager';
import { OpenIdAuthManager } from '../../../managers/OpenIdAuthManager';
import { TenantPresentationVerificationManager } from '../../../managers/TenantPresentationVerificationManager';
import { EquipmentReservationManager } from '../../../managers/EquipmentReservationManager';
import { configurePatientDeviceAssociationCatalog } from '../../../bootstrap/patient-device-association-catalog';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory, type EquipmentAssignmentRecord,
  type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { ClearingHouseService } from '../../../services/ClearingHouseService';
import { createPatientDeviceAssociationCommands } from '../../../services/PatientDeviceAssociationCommands';
import { createPatientDeviceAssociationAuthorization } from '../../../services/PatientDeviceAssociationAuthorization';
import { createPatientDeviceAssociationClient } from 'sos-sdk-core-ts/patient-device-association-client';
import { buildDeterministicSignedJwt } from '../../utils/deterministic-jwt-fixtures';
import { canonicalRequestDigest, verifyPinnedJwt } from 'antifraud-data-utils-ts/clearing-house';
import { buildOrganizationEmployeeDidWeb, buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { EQUIPMENT_RESERVATION_REQUEST_EXAMPLE as reservation } from '../../../api-examples/patient-device-association.examples';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { buildVitalSignObservation, projectVitalSignObservationR4 } from 'fhir-data-utils-ts/vital-sign-observations';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { LedgerPresentationVerifier, professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { individualMemberAssurance } from '../../../services/registered-individual-member-authority';
import { DemoMemberConsentRoleClaims } from 'sos-data-utils-ts/demo-member-lifecycle';
import { buildIndividualMemberDidWeb, buildSecureIdValueMember } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { getIndividualMemberIdentityVC } from 'sos-data-utils-ts/individual-smart';
import { buildLocalClearingHouseVerifier } from '../../../bootstrap/build-clearing-house-verifier';
import { CredentialLedgerAdapterMem } from '../../../adapters/CredentialLedgerAdapterMem';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';
import { KmsService } from '../../../services/KmsService';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { LICENSE_USER_CLASS_INDIVIDUAL } from '../../../constants/domain';
import { getEnvSectionId } from '../../../utils/section-env';
import { emergencyConsentStorageId } from 'sos-sdk-node-ts/emergency-access';
import { getTenantVaultId } from '../../../utils/tenant';
import { getIndividualSectionId } from '../../../utils/individual-sections';
import { JobStatus, type JobRequest } from 'sos-data-utils-ts/confidential-job';
import { SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD } from 'sos-data-utils-ts/portal-demo-fixtures';
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract';
import { parseDelegatedDeviceReadScope } from '../../../services/clinical-device-assignment-scope';

async function listenLoopback(app: ReturnType<typeof express>) {
  const server = createServer(app);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return { server, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

const indexedPatient = (issuer: string) => `${issuer}:individual:multibase:${buildStableActorIdentifier({
  contactKind: 'phone', contact: example.firstContactPhoneE164,
}).slice('urn:multibase:'.length)}`;

describe('federated SMART token verification API', () => {
  it('verifies human and animal grants through the issuing index from one custodian', async () => {
    const oldEnvironment = process.env;
    process.env = { ...oldEnvironment, NODE_ENV: 'test', CLEARING_HOUSE_MODE: 'remote' };
    const now = Math.floor(Date.now() / 1000);
    const clock = jest.spyOn(Date, 'now').mockReturnValue(now * 1000);
    const custodian = 'did:web:custodian.example:manufacturer:cds-ES:v1:health-care';
    const human = 'did:web:human.example:index:cds-ES:v1:health-care';
    const animal = 'did:web:animal.example:index:cds-CA-BC:v1:animal-care';
    const unconfigured = 'did:web:unconfigured.example:index:cds-ES:v1:health-care';
    const clinic = 'did:web:clinic.example:clinic:cds-ES:v1:animal-care';
    const role = HealthcareActorRoles.Veterinarian;
    const printedCard = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card => card.subjectKind === 'animal')!.uhcId;
    const remoteActor = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinic, role, contactKind: 'phone', contact: example.phoneE164 });
    const caregiverRole = DemoMemberConsentRoleClaims.Caregiver;
    const [caregiverRoleSystem, caregiverRoleCode] = caregiverRole.split('|');
    const caregiverEmail = example.firstContactEmail;
    const caregiverActor = buildIndividualMemberDidWeb({ individualDidWeb: indexedPatient(animal),
      memberId: buildSecureIdValueMember({ secureIdTypeMember: SecureIdTypesIndividual.Email, privateIdValueMember: caregiverEmail }),
      roleType: caregiverRoleSystem, roleValue: caregiverRoleCode });
    const caregiverConsentId = `urn:uuid:${example.resourceUuid}`;
    const caregiverClientId = example.organizationScopedResources.placeUuid;
    const ehr = example.wearableUuid;
    const sign = (issuer: string, payload: Record<string, unknown>, header?: Record<string, unknown>) =>
      buildDeterministicSignedJwt({ seed: issuer, purpose: 'federated-introspection-fixture', payload, header });
    const keys = async (issuer: string) => ({ keys: [(await sign(issuer, {})).publicJwk] });
    const caregiverPresentation = (await sign(caregiverClientId, { iss: caregiverClientId, aud: animal, iat: now, exp: now + 120,
      jti: randomUUID(), acr: individualMemberAssurance, vp: { holder: caregiverClientId, verifiableCredential: [
        getIndividualMemberIdentityVC({ actorDid: caregiverActor, subjectDid: indexedPatient(animal), relationship: caregiverRole,
          email: caregiverEmail }),
      ] } })).compactToken;
    const digest = (value: string) => createHash('sha256').update(value).digest('hex');
    const servers: Server[] = [];
    const queue = { addJob: jest.fn() } as any;
    const animalVaultId = getTenantVaultId('animal-care', 'index');
    const memberVault = new VaultMemRepository();
    const cryptography = new CryptographyService(new AdapterCryptoSdkNode());
    const memberKms: KmsService = new KmsService(cryptography,
      new TenantsCacheManager(memberVault, () => memberKms, animalVaultId));
    const memberLicenceId = example.organizationScopedResources.serviceUuid;
    const accountSubject = example.resourceUuid;
    async function storeMemberRecord(id: string, section: string, status: string, content: Record<string, unknown>) {
      const record = await memberKms.protectConfidentialData({ id, status, sequence: 0, content } as any, animalVaultId);
      await memberVault.put(animalVaultId, [record], getEnvSectionId(section));
    }
    async function setCaregiverDeviceActive(active: boolean) {
      await storeMemberRecord(caregiverClientId, 'device-profiles', active ? 'active' : 'inactive', {
        clientId: caregiverClientId, jwks: await keys(caregiverClientId), actorDid: caregiverActor,
        authorizedSubjectDid: indexedPatient(animal), licenseId: memberLicenceId, authenticatedSubject: `firebase:${accountSubject}`,
      });
    }
    async function start(app: ReturnType<typeof express>) {
      const { server, origin } = await listenLoopback(app);
      servers.push(server);
      return origin;
    }
    const tenants = (did: string, jurisdiction: string) => ({
      tenantExists: async () => true, isTenantOperational: async () => true,
      getTenantJurisdiction: async () => jurisdiction, getDidDocument: async () => ({ id: did }),
    });
    const requests: Array<{ issuer: string; holder?: string; incident?: string; assurance: string }> = [];
    let animalConsentActive = true;
    let caregiverConsentActive = true;
    let clinicWorkforceActive = true;
    const checkWorkforce = jest.fn(async (input: { actorDid: string; clientId: string; clientAssertion?: string }) => {
      if (!clinicWorkforceActive || input.actorDid !== remoteActor) throw new Error('Workforce is inactive.');
      if (input.clientAssertion) {
        const [key] = (await keys(input.clientId)).keys;
        await verifyPinnedJwt(input.clientAssertion, { keys: [key] }, input.clientId, now, { audience: example.httpsBaseUrl });
      }
      return { actorDid: input.actorDid, clientId: input.clientId, role, expiresAt: now + 30 };
    });
    const signClientAssertion = async ({ tenantDid, audience, requestHash }: { tenantDid: string; audience: string; requestHash: string }) =>
      (await sign(tenantDid, { iss: tenantDid, sub: tenantDid, aud: audience, request_hash: requestHash,
        iat: now, exp: now + 60, jti: randomUUID() })).compactToken;
    try {
      await memberKms.init();
      await memberKms.provisionKeys(animalVaultId);
      await setCaregiverDeviceActive(true);
      await storeMemberRecord(memberLicenceId, 'device-licenses', 'active', {
        id: memberLicenceId, status: 'active', userClass: LICENSE_USER_CLASS_INDIVIDUAL, exp: now + 600,
        subjectId: accountSubject, authorizedSubjectDid: indexedPatient(animal), issuedToRole: caregiverRole,
        issuedToEmail: caregiverEmail, deviceBindings: [{ clientId: caregiverClientId, status: 'active' }],
      });
      const clinicApp = express();
      const clinicOrigin = await start(clinicApp);
      clinicApp.use(express.json());
      const clinicVerifier = new TenantPresentationVerificationManager({
        tenants: tenants(clinic, 'ES') as any, replay: new ReplayProtectionStoreMem(), now: () => now,
        resolveRequester: async (_recipient, requester) => {
          if (requester !== animal) throw new Error('Untrusted index.');
          return { jwks: await keys(animal), capabilities: ['verifier'], smartTokenAudience: example.httpsBaseUrl };
        },
        verifier: { verifyVpToken: jest.fn() }, verifyWorkforce: checkWorkforce,
        signResult: async (_vault, payload) => (await sign(clinic, payload)).compactToken,
      });
      clinicApp.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, clinicOrigin,
        undefined, undefined, undefined, undefined, false, undefined, clinicVerifier));
      const indexClearingHouse = new ClearingHouseService({ now: () => now, allowLocalTestEndpoint: true, signClientAssertion,
        resolveWorkforceTrust: async (tenantDid, clinicDid) => {
          if (tenantDid !== animal || clinicDid !== clinic) throw new Error('Untrusted clinic.');
          return { homeTenantReference: animal, issuer: clinic, audience: animal, jwks: await keys(clinic),
            sourceTenant: { tenantReference: clinic, endpoint: `${clinicOrigin}/clinic/cds-ES/v1/animal-care/identity/openid/presentation/_verify`,
              capabilities: ['verifier'] }, trustedFederatedTenantReferences: [clinic] };
        },
      });
      async function indexSource(issuer: string, jurisdiction: string, sector: string) {
        const tenantId = issuer.split(':')[3];
        const vaultId = getTenantVaultId(sector, tenantId);
        const patient = indexedPatient(issuer);
        const tokenScope = buildScopeSmartCompositionAccess({ subjectDid: patient, sections: ['*'] });
        const consentId = example.wearableUuid;
        const routineConsentId = `urn:uuid:${example.organizationScopedResources.serviceUuid}`;
        const routineScopeFor = (subject: string) => `${buildScopeSmartCompositionAccess({ subjectDid: subject, sections: [HealthcareCoreSections.MedicalDevices.attributeValue] })} organization/Observation.r?${new URLSearchParams({ subject, device: `Device/${example.wearableUuid}` })}`;
        const routineScope = routineScopeFor(patient);
        const incidentId = example.resourceUuid;
        const storageId = emergencyConsentStorageId(tenantId, sector, remoteActor, patient, incidentId);
        const consent = {
          [ClaimConsent.identifier]: `urn:uuid:${consentId}`, [ClaimConsent.status]: ConsentStatuses.Active,
          [ClaimConsent.decision]: ConsentDecisions.Permit, [ClaimConsent.subject]: patient, [ClaimConsent.actorIdentifier]: remoteActor,
          [ClaimConsent.eventBasedOn]: `urn:sha256:${digest(incidentId)}`, [ClaimConsent.purpose]: HealthcareConsentPurposes.EmergencyTreatment,
          [ClaimConsent.action]: tokenScope, [ClaimConsent.periodStart]: new Date((now - 20) * 1000).toISOString(),
          [ClaimConsent.periodEnd]: new Date((now + 90) * 1000).toISOString(), notificationIdHash: digest(example.wearableUuid),
        };
        const indexAuth = new OpenIdAuthManager({
          getPublicVerificationKey: async () => (await keys(issuer)).keys[0],
          createCompactJws: async (payload: Record<string, unknown>) => (await sign(issuer, payload, { typ: 'JWT' })).compactToken,
          unprotectConfidentialData: memberKms.unprotectConfidentialData.bind(memberKms),
        } as any, { ...tenants(issuer, jurisdiction), findTenantVaultIdByDid: async (did: string) => did === issuer ? vaultId : undefined } as any, {
          async get(vault: string, id: string, section?: string) {
            if (section === getEnvSectionId('device-profiles')) return memberVault.get(vault, id, section);
            return animalConsentActive && vault === vaultId && id === storageId ? consent : undefined;
          },
          async getContainersInSection(storedVault: string, section: string) {
            if (issuer !== animal || storedVault !== vaultId) return [];
            if (section === getEnvSectionId('device-licenses')) return memberVault.getContainersInSection(storedVault, section);
            if (section === getIndividualSectionId(patient, 'rules')) return [{
              [ClaimConsent.identifier]: caregiverConsentId, [ClaimConsent.status]: caregiverConsentActive ? ConsentStatuses.Active : ConsentStatuses.Inactive,
              [ClaimConsent.decision]: ConsentDecisions.Permit, [ClaimConsent.subject]: patient,
              [ClaimConsent.actorIdentifier]: caregiverActor, [ClaimConsent.actorRole]: caregiverRole,
              [ClaimConsent.purpose]: HealthcareConsentPurposes.Treatment, [ClaimConsent.action]: routineScope,
            }];
            if (animalConsentActive && section === getIndividualSectionId(printedCard, 'rules')) return [{
              [ClaimConsent.identifier]: routineConsentId, [ClaimConsent.status]: ConsentStatuses.Active,
              [ClaimConsent.decision]: ConsentDecisions.Permit, [ClaimConsent.subject]: printedCard,
              [ClaimConsent.actorIdentifier]: remoteActor, [ClaimConsent.actorRole]: role,
              [ClaimConsent.purpose]: HealthcareConsentPurposes.Treatment, [ClaimConsent.action]: routineScopeFor(printedCard),
            }];
            return [];
          },
        } as any, { verifyVpToken: request => memberVerifier.verifyVpToken(request) }, undefined, {
          resolveRemoteWorkforceVerifier: () => indexClearingHouse,
          resolveClinicalDevicePatient: async ({ subjectDid }) => [patient, printedCard].includes(subjectDid) && issuer === animal
            ? { kind: 'animal', reference: patient, cardAliases: [printedCard] } : undefined,
        });
        const registeredHolderKeys = jest.fn(async () => ({ keys: [] }));
        const currentIndexVerifier = new LedgerPresentationVerifier({
          network: 'test', ledgerKind: 'memory', ledger: {} as any, resolveHolderKeys: registeredHolderKeys,
          resolveIssuerKeys: registeredHolderKeys, assertActiveKey: jest.fn(),
          authorize: (request, identity) => indexAuth.verifyCurrentConsentContext(request, identity),
        });
        const memberVerifier = buildLocalClearingHouseVerifier({ network: 'test', ledgerKind: 'memory',
          ledger: new CredentialLedgerAdapterMem(), vaultRepository: memberVault, kmsService: memberKms, cryptography,
          tenants: { ...tenants(issuer, jurisdiction), findTenantVaultIdByDid: async (did: string) => did === issuer ? vaultId : undefined } as any,
          authorize: (request, identity) => indexAuth.verifyCurrentConsentContext(request, identity),
        });
        const verifier = new TenantPresentationVerificationManager({
          tenants: tenants(issuer, jurisdiction) as any, replay: new ReplayProtectionStoreMem(), now: () => now,
          resolveRequester: async (_recipient, requester) => {
            if (requester !== custodian) throw new Error('Untrusted custodian.');
            return { jwks: await keys(custodian), capabilities: ['verifier'] };
          },
          verifier: { async verifyVpToken(request) {
            requests.push({ issuer, holder: request.authenticatedClientId,
              incident: request.emergencyGrant?.incidentId, assurance: request.acrValues[0] });
            if (request.tokenIssuer !== issuer) {
              throw new Error('This index cannot establish current consent.');
            }
            if (request.tokenSubject === remoteActor) {
              if (request.workforceClinic !== clinic || !request.authenticatedClientId) {
                throw new Error('Current remote workforce proof is required.');
              }
              const result = await currentIndexVerifier.verifyVpToken(request);
              expect(registeredHolderKeys).not.toHaveBeenCalled();
              return result;
            }
            if (request.tokenSubject === caregiverActor) {
              return memberVerifier.verifyVpToken(request);
            } else if (issuer === animal && !animalConsentActive) {
              throw new Error('This index cannot establish current consent.');
            }
            return { acr: request.acrValues[0], amr: ['openid4vp'], vpHash: digest(request.vpToken), ledgerVerified: true };
          } },
          signResult: async (_vault, payload) => (await sign(issuer, payload)).compactToken,
        });
        const app = express();
        const origin = await start(app);
        app.use(express.json());
        app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, origin,
          undefined, undefined, undefined, undefined, false, undefined, verifier));
        async function issueRoutineRead(input: { actor: string; clientId: string; audience: string; scope: string; acr: string; presentation: string }) {
          const { actor, clientId, audience, scope, acr, presentation } = input;
          const assertion = await sign(clientId, { iss: clientId, sub: clientId, aud: audience,
            iat: now, exp: now + 60, jti: randomUUID() });
          const response = await indexAuth.process({
            id: example.resourceUuid, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
            tenantId, sector, jurisdiction, section: 'identity', format: 'openid', resourceType: 'smart', action: 'token',
            content: { thid: example.resourceUuid, iss: actor, aud: issuer, body: {
              sub: actor, scope, purpose: HealthcareConsentPurposes.Treatment, acr_values: acr,
              vp_token: presentation, client_id: clientId, client_assertion: assertion.compactToken, client_assertion_type: 'private_key_jwt',
            } },
          } as JobRequest);
          const { access_token: token, scope: issuedScope, subject, expires_in: expiresIn } = response.body;
          expect(issuedScope).toBe(routineScope);
          expect(subject).toBe(patient);
          expect(expiresIn).toBeGreaterThan(0);
          return token;
        }
        return { trust: { homeTenantReference: custodian, issuer, audience: custodian, jwks: await keys(issuer),
          sourceTenant: { tenantReference: issuer, endpoint: `${origin}/${tenantId}/cds-${jurisdiction}/v1/${sector}/identity/openid/presentation/_verify`,
            capabilities: ['verifier'] }, trustedFederatedTenantReferences: [issuer] },
          issueRoutineRead: () => issueRoutineRead({ actor: remoteActor, clientId: example.organizationScopedResources.scheduleUuid,
            audience: example.httpsBaseUrl, scope: routineScopeFor(printedCard), acr: professionalAssurance, presentation: example.resourceUuid }),
          issueCaregiverRead: () => issueRoutineRead({ actor: caregiverActor, clientId: caregiverClientId,
            audience: issuer, scope: routineScope, acr: individualMemberAssurance, presentation: caregiverPresentation }),
        };
      }
      const { trust: humanTrust } = await indexSource(human, 'ES', 'health-care');
      const { trust: animalTrust, issueRoutineRead, issueCaregiverRead } = await indexSource(animal, 'CA-BC', 'animal-care');
      process.env.CLEARING_HOUSE_TENANTS_JSON = JSON.stringify({ [custodian]: {
        ...humanTrust, indexSources: { [human]: humanTrust, [animal]: animalTrust },
      } });
      const clearingHouseService = new ClearingHouseService({ now: () => now, allowLocalTestEndpoint: true, signClientAssertion });
      const custodianKeys = await keys(custodian);
      const manager = new FederatedSmartVerificationManager({
        tenantsManager: tenants(custodian, 'ES') as any, clearingHouseService, now: () => now,
        replayProtectionStore: new ReplayProtectionStoreMem(),
        vaultRepository: { get: async () => ({ status: 'active' }) } as any,
        kmsService: {
          unprotectConfidentialData: async () => ({ clientId: ehr, jwks: await keys(ehr) }),
          getPublicVerificationKey: async () => custodianKeys.keys[0],
          createCompactJws: async (payload: Record<string, unknown>, _kid: string, _vault: string, _purpose: string,
            header: Record<string, unknown>) => (await sign(custodian, payload, header)).compactToken,
        } as any,
        trustedIndexProviderIssuers: () => new Set([human, animal, unconfigured]),
        resolveIssuerDidDocument: async issuer => {
          const [publicKeyJwk] = (await keys(issuer)).keys;
          const id = String(publicKeyJwk.kid);
          return { id: issuer, verificationMethod: [{ id, type: 'JsonWebKey2020', controller: issuer, publicKeyJwk }], assertionMethod: [id] } as any;
        },
      });
      const app = express();
      app.use(express.urlencoded({ extended: false }));
      app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, example.httpsBaseUrl,
        undefined, undefined, undefined, manager));
      const manufacturerOrigin = await start(app);
      const endpoint = `${manufacturerOrigin}/manufacturer/cds-ES/v1/health-care/identity/openid/smart/token/_verify`;
      const verificationKey = await importJWK(custodianKeys.keys[0], 'ES384');
      async function grant(issuer: string, acr: string, emergency = false, workforceClinic?: string, device?: string, expiresAt = now + 60) {
        const subject = indexedPatient(issuer);
        const scope = buildScopeSmartCompositionAccess({ subjectDid: subject,
          sections: emergency ? ['*'] : [device ? HealthcareCoreSections.MedicalDevices.attributeValue : HealthcareCoreSections.VitalSigns.attributeValue] })
          + (device ? ` organization/Observation.r?${new URLSearchParams({ subject, device: `Device/${device}` })}` : '');
        const present = example.resourceUuid;
        const { compactToken: token } = await sign(issuer, { iss: issuer, aud: issuer,
          sub: workforceClinic ? remoteActor : `${issuer}:actor:${example.wearableUuid}`, acr, scope,
          client_id: example.organizationScopedResources.scheduleUuid, vp_token: present, vp_hash: digest(present),
          ledger_verified: true, iat: now, exp: expiresAt, jti: randomUUID(),
          purpose: emergency ? HealthcareConsentPurposes.EmergencyTreatment : HealthcareConsentPurposes.Treatment,
          ...(emergency ? { emergency: true, emergency_consent_id: example.wearableUuid,
            break_glass_incident_id: example.resourceUuid, break_glass_authorization_id: example.organizationScopedResources.serviceUuid }
            : { consent_ids: [`urn:uuid:${example.organizationScopedResources.serviceUuid}`] }),
          ...(workforceClinic && { workforce_clinic: workforceClinic }),
        });
        return { token, scope };
      }
      async function verifyAtCustodian(token: string) {
        const clientAssertion = (await sign(ehr, { iss: ehr, sub: ehr, aud: endpoint, iat: now, exp: now + 60,
          jti: randomUUID() })).compactToken;
        const response = await fetch(endpoint, { method: 'POST', body: new URLSearchParams({
          token, token_type_hint: 'access_token', client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: clientAssertion,
        }) });
        if (!response.ok) throw new Error(`Custodian verification returned HTTP ${response.status}.`);
        const { payload } = await jwtVerify(await response.text(), verificationKey, {
          issuer: custodian, audience: ehr, typ: 'token-introspection+jwt', algorithms: ['ES384'],
          requiredClaims: ['iat', 'exp'], currentDate: new Date(now * 1000),
        });
        return payload.token_introspection as Record<string, unknown>;
      }
      async function introspect(issuer: string, acr: string, emergency = false, workforceClinic?: string, device?: string, issuedToken?: string) {
        const { token: fixture, scope } = await grant(issuer, acr, emergency, workforceClinic, device);
        const token = issuedToken ?? fixture;
        const result = await verifyAtCustodian(token);
        if (result.active) expect(result).toMatchObject({ iss: issuer, scope, token_hash: digest(token), exp: now + (issuedToken ? 30 : 60) });
        return result;
      }
      expect((await introspect(human, professionalAssurance)).active).toBe(true);
      expect((await introspect(animal, individualMemberAssurance)).active).toBe(true);
      expect(await introspect(animal, professionalAssurance, true)).toMatchObject({ active: true, break_glass_incident_id: example.resourceUuid });
      expect(requests).toEqual([
        { issuer: human, holder: example.organizationScopedResources.scheduleUuid, assurance: professionalAssurance },
        { issuer: animal, holder: example.organizationScopedResources.scheduleUuid, assurance: individualMemberAssurance },
        { issuer: animal, holder: example.organizationScopedResources.scheduleUuid, assurance: professionalAssurance, incident: example.resourceUuid },
      ]);
      expect(await introspect(unconfigured, professionalAssurance)).toEqual({ active: false });
      expect(requests).toHaveLength(3);
      expect(await introspect(animal, professionalAssurance, true, clinic)).toMatchObject({ active: true });
      expect(checkWorkforce).toHaveBeenCalledWith(expect.objectContaining({
        actorDid: remoteActor, presentationAudience: animal, clientId: example.organizationScopedResources.scheduleUuid,
      }));
      expect(checkWorkforce.mock.calls[0][0]).not.toHaveProperty('subjectDid');
      expect(await introspect(animal, professionalAssurance, false, clinic)).toEqual({ active: false });
      const issuedRoutineToken = await issueRoutineRead();
      const readRoutineGrant = () => introspect(animal, professionalAssurance, false, clinic, example.wearableUuid, issuedRoutineToken);
      expect(await readRoutineGrant()).toMatchObject({ active: true });
      expect(await introspect(animal, professionalAssurance, false, clinic, example.resourceUuid)).toEqual({ active: false });
      const rechecks = checkWorkforce.mock.calls.length;
      clinicWorkforceActive = false;
      expect(await introspect(animal, professionalAssurance, true, clinic)).toEqual({ active: false });
      expect(await readRoutineGrant()).toEqual({ active: false });
      expect(checkWorkforce).toHaveBeenCalledTimes(rechecks + 2);
      clinicWorkforceActive = true;
      animalConsentActive = false;
      expect(await introspect(animal, professionalAssurance, true)).toEqual({ active: false });
      expect(await introspect(animal, professionalAssurance, true, clinic)).toEqual({ active: false });
      expect(await readRoutineGrant()).toEqual({ active: false });
      expect(checkWorkforce).toHaveBeenCalledTimes(rechecks + 2);
      expect((await introspect(human, professionalAssurance)).active).toBe(true);

      animalConsentActive = true;
      const collectionPath = '/fixture/monitoring/collections';
      const ownerRecord = { issuer: animal, subjectDid: indexedPatient(animal), deviceId: example.wearableUuid };
      const collections = new Map<string, { issuer: string; subjectDid: string; deviceId: string }>([
        [example.resourceUuid, ownerRecord],
        [example.organizationScopedResources.scheduleUuid, { ...ownerRecord, subjectDid: `${ownerRecord.subjectDid}-other` }],
        [example.organizationScopedResources.serviceUuid, { ...ownerRecord, deviceId: example.organizationScopedResources.placeUuid }],
      ]);
      const assignedAt = now - 20;
      const closedAt = now;
      const captures = [
        { id: example.organizationScopedResources.scheduleUuid, measuredAt: assignedAt - 1 },
        { id: example.resourceUuid, measuredAt: now - 5 },
        { id: example.organizationScopedResources.serviceUuid, measuredAt: closedAt },
      ];
      app.get(`${collectionPath}/:id`, async (request, response) => {
        const token = /^Bearer (\S+)$/iu.exec(request.get('authorization') ?? '')?.[1];
        if (!token) return response.sendStatus(401);
        const collection = collections.get(request.params.id);
        if (!collection) return response.sendStatus(403);
        try {
          // This example consumes the existing manufacturer's data source. It has no write or storage API.
          const receipt = await verifyAtCustodian(token);
          if (receipt.active !== true || receipt.iss !== collection.issuer || receipt.aud !== collection.issuer
            || receipt.token_hash !== digest(token) || typeof receipt.exp !== 'number' || receipt.exp <= now) {
            return response.sendStatus(403);
          }
          const routine = parseDelegatedDeviceReadScope(receipt.scope);
          const deviceReference = `urn:uuid:${collection.deviceId}`;
          const allowed = receipt.emergency === true
            ? receipt.purpose === HealthcareConsentPurposes.EmergencyTreatment
              && typeof receipt.break_glass_incident_id === 'string'
              && receipt.scope === buildScopeSmartCompositionAccess({ subjectDid: collection.subjectDid, sections: ['*'] })
            : receipt.purpose === HealthcareConsentPurposes.Treatment
              && routine?.subject === collection.subjectDid && routine.deviceReference === deviceReference;
          if (!allowed) return response.sendStatus(403);
          const entry = captures.filter(({ measuredAt }) => measuredAt >= assignedAt && measuredAt < closedAt)
            .map(({ id, measuredAt }) => ({ resource: projectVitalSignObservationR4(buildVitalSignObservation({
              entryId: id, kind: 'temperature', value: 38, status: 'final', measuredAt: new Date(measuredAt * 1000).toISOString(),
              subjectReference: `Patient/${request.params.id}`, deviceReference: `Device/${collection.deviceId}`,
            })) }));
          return response.set('Cache-Control', 'no-store').type('application/fhir+json')
            .json({ resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.collection, entry });
        } catch {
          return response.sendStatus(503);
        }
      });
      const doctor = await issueRoutineRead();
      const caregiver = await issueCaregiverRead();
      const responder = (await grant(animal, professionalAssurance, true, clinic)).token;
      const expired = (await grant(animal, professionalAssurance, true, clinic, undefined, now - 1)).token;
      const readMeasurements = (token: string, id: string = example.resourceUuid) => fetch(`${manufacturerOrigin}${collectionPath}/${id}`, {
        headers: { authorization: `Bearer ${token}` }, redirect: 'error', signal: AbortSignal.timeout(5000),
      });
      for (const token of [doctor, caregiver, responder]) {
        const delivered = await readMeasurements(token);
        expect(delivered.status).toBe(200);
        const body = await delivered.json();
        expect(body).toMatchObject({ resourceType: 'Bundle', type: 'collection',
          entry: [{ resource: { resourceType: 'Observation', id: example.resourceUuid } }] });
        expect(body.entry).toHaveLength(1);
      }
      expect((await readMeasurements(doctor, example.organizationScopedResources.scheduleUuid)).status).toBe(403);
      expect((await readMeasurements(doctor, example.organizationScopedResources.serviceUuid)).status).toBe(403);
      expect((await readMeasurements(expired)).status).toBe(403);
      expect((await readMeasurements('')).status).toBe(401);
      clinicWorkforceActive = false;
      expect((await readMeasurements(doctor)).status).toBe(403);
      expect((await readMeasurements(responder)).status).toBe(403);
      clinicWorkforceActive = true;
      animalConsentActive = false;
      for (const token of [doctor, responder]) expect((await readMeasurements(token)).status).toBe(403);
      const caregiverAfterClinicWithdrawal = await readMeasurements(caregiver);
      expect(caregiverAfterClinicWithdrawal.status).toBe(200);
      await caregiverAfterClinicWithdrawal.arrayBuffer();
      await setCaregiverDeviceActive(false);
      await expect(issueCaregiverRead()).rejects.toThrow(/registration.*inactive/i);
      expect((await readMeasurements(caregiver)).status).toBe(403);
      await setCaregiverDeviceActive(true);
      const caregiverAfterReactivation = await readMeasurements(caregiver);
      expect(caregiverAfterReactivation.status).toBe(200);
      await caregiverAfterReactivation.arrayBuffer();
      caregiverConsentActive = false;
      await expect(issueCaregiverRead()).rejects.toThrow(/consent/i);
      expect((await readMeasurements(caregiver)).status).toBe(403);
      expect(queue.addJob).not.toHaveBeenCalled();
    } finally {
      clock.mockRestore();
      process.env = oldEnvironment;
      await Promise.all(servers.map(server => new Promise<void>(resolve => server.close(() => resolve()))));
      memberKms.destroy();
      memberVault.clear();
    }
  });

  it('serializes two signed index requests at the equipment owner and only releases the winning reservation', async () => {
    const owner = 'did:web:owner.example:clinic:cds-ES:v1:health-care';
    const path = '/clinic/cds-ES/v1/health-care/organization/org.hl7.fhir.api/DeviceUseStatement/_equipment-reservation';
    const human = reservation.tenant_did;
    const animal = example.subjectCardProviders.animalIndexDid;
    const now = Math.floor(Date.now() / 1000);
    let sequence = 0;
    const signFor = (did: string, payload: Record<string, unknown>) => buildDeterministicSignedJwt({ seed: did, purpose: 'equipment-reservation', payload });
    const signResult = async (_vault: string, payload: Record<string, unknown>) => (await signFor(owner, payload)).compactToken;
    const verifier = new TenantPresentationVerificationManager({
      tenants: { tenantExists: async () => true, isTenantOperational: async () => true, getTenantJurisdiction: async () => 'ES',
        getDidDocument: async () => ({ id: owner }) } as any,
      verifier: { verifyVpToken: jest.fn() }, replay: new ReplayProtectionStoreMem(), now: () => now,
      resolveRequester: async (_receiver, requester) => ({ capabilities: ['verifier'], jwks: { keys: [(await signFor(requester, {})).publicJwk] } }),
      signResult,
    });
    let records: readonly EquipmentAssignmentRecord[] = [];
    const catalog = (retired: boolean) => configurePatientDeviceAssociationCatalog(JSON.stringify([{
      issuer: human, additionalIndexProviderDids: [animal], reference: reservation.deviceReference,
      patientKinds: ['person', 'animal'], ownerOrganizationDid: owner, retired,
    }]))!;
    let inventory = catalog(false);
    const equipment = new EquipmentReservationManager({
      authenticate: input => verifier.authenticateBackendRequest(input), signResult,
      allowsReservation: (...input) => inventory.allowsEquipmentReservation(...input),
      resolveDirectory: async () => new EquipmentAssignmentDirectory({ read: async () => records,
        transact: async (_reference, update) => { records = update(records); } }),
    });
    const queue = { addJob: jest.fn() } as any;
    const app = express();
    app.use(express.json());
    let dropReply = '';
    const droppedReplies: string[] = [];
    const mutationFields: string[][] = [];
    app.use((req, res, next) => {
      const send = res.send;
      res.send = function (body) {
        if (res.statusCode === 200 && dropReply && req.body?.operation === dropReply) {
          droppedReplies.push(dropReply);
          mutationFields.push(Object.keys(req.body).sort());
          dropReply = '';
          res.destroy();
          return res;
        }
        return send.call(res, body);
      };
      next();
    });
    const { server, origin } = await listenLoopback(app);
    const indexServers: Server[] = [];
    const endpoint = `${origin}${path}`;
    try {
      app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, origin,
        undefined, undefined, undefined, undefined, false, undefined, verifier, [], undefined, undefined, equipment));
      const call = async (did: string, operation: string, associationId?: string, alterBody = false, audience = endpoint) => {
        const body = { nonce: reservation.nonce, tenant_did: did, operation, deviceReference: reservation.deviceReference,
          ...(associationId && { associationId }) };
        const assertion = await signFor(did, { iss: did, sub: did, aud: audience, iat: now, exp: now + 60,
          jti: `${example.resourceUuid}-${++sequence}`, request_hash: canonicalRequestDigest(body) });
        const response = await fetch(endpoint, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
          headers: { 'content-type': 'application/json', authorization: `Bearer ${assertion.compactToken}` },
          body: JSON.stringify(alterBody ? { ...body, nonce: 'changed' } : body) });
        return { status: response.status, text: await response.text() };
      };
      expect((await call(human, 'status', undefined, false, `https://owner.example${path}`)).status).toBe(403);
      const assignments = [{ did: human, id: reservation.associationId }, { did: animal, id: example.organizationScopedResources.scheduleUuid }];
      const results = await Promise.all(assignments.map(({ did, id }) => call(did, 'reserve', id)));
      expect(results.map(result => result.status).sort()).toEqual([200, 409]);
      const winner = results.findIndex(result => result.status === 200);
      const { did, id } = assignments[winner];
      const receipt = await verifyPinnedJwt(results[winner].text, { keys: [(await signFor(owner, {})).publicJwk] }, owner, now, { audience: did });
      expect(receipt).toMatchObject({ operation: 'reserve', associationId: id, deviceReference: reservation.deviceReference });
      expect((await call(did, 'reserve', id)).status).toBe(200);
      const ownerKey = { keys: [(await signFor(owner, {})).publicJwk] };
      const reserved = async () => (await verifyPinnedJwt((await call(did, 'status')).text, ownerKey, owner, now, { audience: did })).reserved;
      await expect(reserved()).resolves.toBe(true);
      expect((await call(assignments[1 - winner].did, 'release', id)).status).toBe(403);
      expect((await call(did, 'release', id, true)).status).toBe(403);
      expect((await call('did:web:unlisted.example', 'status')).status).toBe(403);
      expect((await call(did, 'release', id)).status).toBe(200);
      await expect(reserved()).resolves.toBe(false);
      expect((await call(did, 'release', id)).status).toBe(200);
      expect((await call(did, 'reserve', id)).status).toBe(409);
      const other = assignments[1 - winner];
      expect((await call(other.did, 'reserve', other.id)).status).toBe(200);
      expect((await call(other.did, 'release', other.id)).status).toBe(200);

      dropReply = 'reserve';
      const clearingHouse = new ClearingHouseService({ now: () => now, allowLocalTestEndpoint: true,
        resolveEquipmentTrust: (indexDid, ownerDid) => ownerDid === owner && (indexDid === human || indexDid === animal)
          ? { homeTenantReference: indexDid, issuer: owner, audience: indexDid, jwks: ownerKey,
            sourceTenant: { tenantReference: owner, endpoint, capabilities: ['verifier'] }, trustedFederatedTenantReferences: [owner] } : undefined,
        signClientAssertion: async ({ tenantDid, audience, requestHash }) => (await signFor(tenantDid, {
          iss: tenantDid, sub: tenantDid, aud: audience, iat: now, exp: now + 60, jti: `${example.resourceUuid}-${++sequence}`, request_hash: requestHash,
        })).compactToken,
      });
      async function startPatientIndex(issuer: string) {
        const veterinary = issuer === animal;
        const target = { kind: veterinary ? 'animal' : 'person', reference: indexedPatient(issuer) } as const;
        const sector = veterinary ? 'animal-care' : 'health-care';
        const jurisdiction = veterinary ? 'CA-BC' : 'ES';
        const tenantId = example.tenantId;
        const role = veterinary ? HealthcareActorRoles.Veterinarian : HealthcareActorRoles.MedicalDoctors;
        const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: owner, role, contactKind: 'phone', contact: example.phoneE164 });
        const authority = clearingHouse.equipmentReservations({ tenantDid: issuer, tenantVaultId: tenantId, ownerDid: owner });
        const signingKey = { keys: [(await signFor(issuer, {})).publicJwk] };
        let links: readonly PatientDeviceAssociation[] = [];
        let workforceActive = true;
        const directory = new PatientDeviceAssociationDirectory({
          read: async () => links, findActive: async () => links,
          transact: async (_reference, update) => { const change = update(links); links = change.state; return change.result; },
        });
        const authorize = createPatientDeviceAssociationAuthorization({
          resolveTenant: async route => route.tenantId === tenantId && route.sector === sector && route.jurisdiction === jurisdiction
            ? { issuer, vaultId: tenantId } : undefined,
          verify: bearer => verifyPinnedJwt(bearer, signingKey, issuer, now, { audience: issuer }),
          verifyController: async () => undefined,
          verifyProfessional: async () => undefined,
          verifyRemoteProfessional: async evidence => workforceActive && evidence.actorDid === actorDid && evidence.subjectDid === target.reference
            && evidence.clinicDid === owner ? { target, role } : undefined,
        });
        const commands = createPatientDeviceAssociationCommands({ authorize, selectDirectory: async () => directory,
          listDevices: async () => inventory.listDevices({ issuer, target }),
          resolveEquipmentReservations: async ownerDid => ownerDid === owner ? authority : undefined });
        const app = express();
        app.use(express.json(), createPatientDeviceAssociationRouter(commands));
        const { server, origin } = await listenLoopback(app);
        indexServers.push(server);
        const client = createPatientDeviceAssociationClient({ tenantId, sector, jurisdiction, subjectDid: target.reference },
          async (path, { method, body }) => {
            const permission = method === 'PUT' || path.includes('available=true') ? 'c' : method === 'DELETE' ? 'u' : 'r';
            const { compactToken } = await signFor(issuer, {
              iss: issuer, sub: actorDid, aud: issuer, iat: now, exp: now + 120, jti: randomUUID(),
              client_id: example.wearableUuid,
              scope: `organization/DeviceUseStatement.${permission}?${new URLSearchParams({ subject: target.reference })}`,
              acr: professionalAssurance, workforce_clinic: owner, vp_token: example.resourceUuid,
              ledger_verified: true, purpose: HealthcareConsentPurposes.Treatment,
            });
            return fetch(`${origin}${path}`, { method, redirect: 'error', signal: AbortSignal.timeout(5000),
              headers: { 'content-type': 'application/json', authorization: `Bearer ${compactToken}` },
              ...(body && { body: JSON.stringify(body) }) });
          });
        return { client, origin, authority, currentLinks: () => links, setWorkforceActive: (active: boolean) => { workforceActive = active; } };
      }
      const winnerIndex = await startPatientIndex(did);
      const nextIndex = await startPatientIndex(other.did);
      expect(new Set([winnerIndex.origin, nextIndex.origin, origin]).size).toBe(3);
      const intent = { associationId: example.organizationScopedResources.serviceUuid, deviceReference: reservation.deviceReference };
      const nextIntent = { ...intent, associationId: example.wearableUuid };
      await expect(winnerIndex.client.associate(intent)).rejects.toMatchObject({ status: 503 });
      expect(winnerIndex.currentLinks()).toEqual([]);
      await expect(winnerIndex.authority.isReserved(intent.deviceReference)).resolves.toBe(true);
      await expect(nextIndex.client.associate(nextIntent)).rejects.toMatchObject({ status: 409 });
      await expect(winnerIndex.client.associate(intent)).resolves.toMatchObject({ associationId: intent.associationId });
      expect(winnerIndex.currentLinks()).toHaveLength(1);
      await expect(nextIndex.client.list()).resolves.toEqual([]);
      winnerIndex.setWorkforceActive(false);
      await expect(winnerIndex.client.disassociate(intent)).rejects.toMatchObject({ status: 403 });
      await expect(winnerIndex.authority.isReserved(intent.deviceReference)).resolves.toBe(true);
      winnerIndex.setWorkforceActive(true);
      inventory = catalog(true);
      await expect(winnerIndex.client.list()).resolves.toHaveLength(1);
      await expect(winnerIndex.client.listAvailable()).resolves.toEqual([]);
      expect((await call(other.did, 'release', intent.associationId)).status).toBe(403);
      dropReply = 'release';
      await expect(winnerIndex.client.disassociate(intent)).rejects.toMatchObject({ status: 503 });
      expect(winnerIndex.currentLinks()[0].effectiveUntil).toBeDefined();
      expect((await call(other.did, 'reserve', example.wearableUuid)).status).toBe(403);
      await expect(winnerIndex.client.disassociate(intent)).resolves.toMatchObject({ associationId: intent.associationId, status: 'stopped' });
      await expect(winnerIndex.authority.isReserved(intent.deviceReference)).resolves.toBe(false);
      inventory = catalog(false);
      await expect(nextIndex.client.associate(nextIntent)).resolves.toMatchObject({ associationId: nextIntent.associationId, status: 'active' });
      await expect(winnerIndex.client.disassociate(intent)).resolves.toMatchObject({ associationId: intent.associationId });
      expect(records.at(-1)).toEqual({ indexDid: other.did, associationId: example.wearableUuid });
      await expect(winnerIndex.client.list()).resolves.toEqual([]);
      await expect(nextIndex.client.list()).resolves.toMatchObject([{ associationId: nextIntent.associationId }]);
      expect(droppedReplies).toEqual(['reserve', 'release']);
      const reservationFields = ['associationId', 'deviceReference', 'nonce', 'operation', 'tenant_did'];
      expect(mutationFields).toEqual([reservationFields, reservationFields]);
    } finally {
      await Promise.all([server, ...indexServers].map(listener => new Promise<void>(resolve => listener.close(() => resolve()))));
    }
    expect(queue.addJob).not.toHaveBeenCalled();
  });

  it('passes the routed jurisdiction and signed request to the tenant presentation verifier', async () => {
    const verify = jest.fn().mockResolvedValue('header.payload.signature');
    const verifier = { verify } as unknown as TenantPresentationVerificationManager;
    const queue = { addJob: jest.fn() } as any;
    const app = express();
    app.use(express.json());
    app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, 'https://custodian.example',
      undefined, undefined, undefined, undefined, false, undefined, verifier));
    const url = '/hospital/cds-CA-BC/v1/health-care/identity/openid/presentation/_verify';
    const body = { nonce: 'signed-request-nonce' };
    const response = await invokeExpress(app, { method: 'POST', url, body,
      headers: { host: 'custodian.example', 'content-type': 'application/json', authorization: 'Bearer backend.assertion.signature' } });
    expect(response.status).toBe(200);
    expect(verify).toHaveBeenCalledWith(expect.objectContaining({ tenantId: 'hospital', jurisdiction: 'CA-BC',
      sector: 'health-care', assertion: 'backend.assertion.signature', body }));
    expect(queue.addJob).not.toHaveBeenCalled();
  });

  it('passes the standard form fields to the custodian verifier and returns its signed JWT', async () => {
    const compactResponse = 'header.payload.signature';
    const verifier = {
      verify: jest.fn().mockResolvedValue({ active: true, compactResponse }),
    } as unknown as jest.Mocked<FederatedSmartVerificationManager>;
    const queueAdapter = { addJob: jest.fn() } as any;
    const tenantRegistry = {
      tenantExists: jest.fn(),
      findTenantVaultIdByIdentifierValue: jest.fn(),
    } as any;
    const app = express();
    app.use(express.urlencoded({ extended: true }));
    app.use(createApiRouter(
      queueAdapter,
      tenantRegistry,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      'https://custodian.example',
      undefined,
      undefined,
      undefined,
      verifier,
    ));

    const url = '/hospital/cds-ES/v1/health-care/identity/openid/smart/token/_verify';
    const response = await invokeExpress(app, {
      method: 'POST',
      url,
      headers: {
        host: 'custodian.example',
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/token-introspection+jwt',
      },
      body: {
        token: 'foreign.index.token',
        token_type_hint: 'access_token',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: 'ehr.client.assertion',
      },
    });

    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/token-introspection+jwt');
    expect(response.text).toBe(compactResponse);
    expect(verifier.verify).toHaveBeenCalledWith({
      tenantId: 'hospital',
      jurisdiction: 'ES',
      sector: 'health-care',
      token: 'foreign.index.token',
      tokenTypeHint: 'access_token',
      clientAssertionType: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      clientAssertion: 'ehr.client.assertion',
      requestUrl: `http://custodian.example${url}`,
    });
    expect(queueAdapter.addJob).not.toHaveBeenCalled();
  });
});
