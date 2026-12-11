// Flow contract: clinical assignment tokens require the current employee, organization and active patient of the appropriate care kind. Delegated observations require the exact device and current consent, including for registered caregivers. Remote Break Glass requires a current clinic receipt and a separate active incident consent.
import { createHash } from 'node:crypto';
import { buildOrganizationEmployeeDidWeb, buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { JobStatus, type JobRequest } from 'sos-data-utils-ts/confidential-job';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { DemoMemberConsentRoleClaims } from 'sos-data-utils-ts/demo-member-lifecycle';
import { buildIndividualMemberDidWeb } from 'sos-data-utils-ts/hosted-did';
import { buildUnsignedProfessionalIdentityVpJwt } from 'sos-data-utils-ts/professional-smart';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD } from 'sos-data-utils-ts/portal-demo-fixtures';
import { professionalAssurance, type VerifiedPresentationIdentity } from '../../../services/LedgerPresentationVerifier';
import { OpenIdAuthManager } from '../../../managers/OpenIdAuthManager';
import { getTenantVaultId } from '../../../utils/tenant';
import { getIndividualSectionId } from '../../../utils/individual-sections';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { emergencyConsentStorageId } from 'sos-sdk-node-ts/emergency-access';
import { individualMemberAssurance } from '../../../services/registered-individual-member-authority';

const subject = example.subjectCardProviders.humanIndexDid;
const section = HealthcareCoreSections.MedicalDevices.attributeValue;
const consentId = example.organizationScopedResources.serviceUuid;
const identity: VerifiedPresentationIdentity = {
  actorDid: `${example.didWeb}:employee:${example.resourceUuid}`,
  acr: professionalAssurance,
  role: HealthcareActorRoles.MedicalDoctors,
};
const purpose = HealthcareConsentPurposes.Treatment;
const scope = (action: string) => `organization/Composition.${action}?${new URLSearchParams({ subject, section })}`;

it.each(['health-care', 'animal-care'])('rechecks the current incident consent at the %s index', async sector => {
  const issuer = `did:web:example.invalid:${example.tenantId}:cds-CA-BC:v1:${sector}`;
  const vaultId = getTenantVaultId(sector, example.tenantId);
  const clinicDid = `did:web:clinic.example:clinic:cds-ES:v1:${sector}`;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicDid, role: identity.role!,
    contactKind: 'phone', contact: example.phoneE164 });
  const patient = `${issuer}:individual:multibase:${buildStableActorIdentifier({ contactKind: 'phone', contact: example.phoneE164 }).slice('urn:multibase:'.length)}`;
  const tokenScope = buildScopeSmartCompositionAccess({ subjectDid: patient, sections: ['*'] });
  const incidentId = example.resourceUuid;
  const record = {
    [ClaimConsent.identifier]: `urn:uuid:${consentId}`, [ClaimConsent.status]: ConsentStatuses.Active,
    [ClaimConsent.decision]: ConsentDecisions.Permit, [ClaimConsent.subject]: patient,
    [ClaimConsent.actorIdentifier]: actorDid, [ClaimConsent.eventBasedOn]: `urn:sha256:${createHash('sha256').update(incidentId).digest('hex')}`,
    [ClaimConsent.purpose]: HealthcareConsentPurposes.EmergencyTreatment, [ClaimConsent.action]: tokenScope,
    [ClaimConsent.periodStart]: new Date(Date.now() - 60_000).toISOString(), [ClaimConsent.periodEnd]: new Date(Date.now() + 60_000).toISOString(),
    notificationIdHash: createHash('sha256').update(example.wearableUuid).digest('hex'),
  };
  const storageId = emergencyConsentStorageId(example.tenantId, sector, actorDid, patient, incidentId);
  const get = jest.fn(async (vault: string, id: string) => vault === vaultId && id === storageId ? record : undefined);
  const recheckRegisteredWorkforce = jest.fn().mockResolvedValue({ role: identity.role, expiresAt: Math.floor(Date.now() / 1000) + 30 });
  const manager = new OpenIdAuthManager({} as any, {
    tenantExists: async () => true, isTenantOperational: async () => true, getDidDocument: async () => ({ id: issuer }),
  } as any, { get } as any, {} as any, undefined, {
    resolveRemoteWorkforceVerifier: (_index, clinic) => clinic === clinicDid
      ? { verifyRegisteredWorkforce: jest.fn(), recheckRegisteredWorkforce } : undefined,
    resolveClinicalDevicePatient: async ({ subjectDid }) => subjectDid === patient
      ? { reference: patient, kind: sector === 'health-care' ? 'person' : 'animal' } : undefined,
  });
  const input = { tokenIssuer: issuer, tokenSubject: actorDid, tokenScope, tokenPurpose: HealthcareConsentPurposes.EmergencyTreatment,
    authenticatedClientId: example.wearableUuid, vpToken: 'fixture-vp', acrValues: [professionalAssurance],
    emergencyGrant: { incidentId, consentId } };
  const responder = { ...identity, actorDid, employeeId: example.wearableUuid };
  await expect(manager.verifyCurrentConsentContext(input, responder)).resolves.toBeUndefined();
  await expect(manager.verifyCurrentConsentContext({ ...input, emergencyGrant: { incidentId: example.wearableUuid, consentId } }, responder))
    .rejects.toThrow(/emergency/i);
  await expect(manager.verifyCurrentConsentContext({ ...input, tokenScope: tokenScope.replace('.rs?', '.u?') }, responder)).rejects.toThrow(/emergency/i);
  await expect(manager.verifyCurrentConsentContext(input, { ...responder, actorDid: issuer })).rejects.toThrow(/emergency/i);
  const remote = { ...input, tenantDid: issuer, tenantVaultId: vaultId, workforceClinic: clinicDid };
  await expect(manager.verifyCurrentConsentContext(remote)).resolves.toBeUndefined();
  expect(recheckRegisteredWorkforce).toHaveBeenCalledWith({
    tenantDid: issuer, tenantVaultId: vaultId, clinicDid, actorDid, clientId: example.wearableUuid, presentation: input.vpToken,
  });
  recheckRegisteredWorkforce.mockResolvedValueOnce({ role: HealthcareActorRoles.MedicalSecretary, expiresAt: Math.floor(Date.now() / 1000) + 30 });
  await expect(manager.verifyCurrentConsentContext(remote)).rejects.toThrow(/workforce/i);
  await expect(manager.verifyCurrentConsentContext({ ...remote, workforceClinic: issuer })).rejects.toThrow(/workforce/i);
  await expect(manager.verifyCurrentConsentContext({ ...remote, tenantDid: clinicDid })).rejects.toThrow(/workforce/i);
  expect(recheckRegisteredWorkforce).toHaveBeenCalledTimes(2);
  record[ClaimConsent.periodEnd] = new Date(Date.now() - 1_000).toISOString();
  await expect(manager.verifyCurrentConsentContext(input, responder)).rejects.toThrow(/emergency/i);
  await expect(manager.verifyCurrentConsentContext(remote)).rejects.toThrow(/emergency/i);
  expect(recheckRegisteredWorkforce).toHaveBeenCalledTimes(2);
});

it('rechecks clinical assignment for a verified employee of an active organization without a patient grant', async () => {
  const organization = `${example.didWeb}:cds-CA-BC:v1:health-care`;
  const providerVault = getTenantVaultId('health-care', example.tenantId);
  const role = HealthcareActorRoles.NursingProfessional;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: organization, role, contactKind: 'phone', contact: example.phoneE164 });
  const clientId = example.resourceUuid;
  const holder = { actorDid, acr: professionalAssurance, role, employeeId: example.resourceUuid };
  const boundSubject = `${example.didWeb}:individual:multibase:${buildStableActorIdentifier({ contactKind: 'phone', contact: example.firstContactPhoneE164 }).slice('urn:multibase:'.length)}`;
  const tokenScope = `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: boundSubject })}`;
  const cardDid = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card => card.subjectKind === 'human')!.uhcId;
  const cardScope = `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: cardDid })}`;
  let organizationActive = true;
  let patientKind: 'person' | 'animal' | undefined = 'person';
  const patientResolver = {
    resolveClinicalDevicePatient: async ({ vaultId, subjectDid }: { vaultId: string; subjectDid: string }) =>
      vaultId === providerVault && (subjectDid === boundSubject || subjectDid === cardDid) && patientKind
        ? { kind: patientKind, reference: boundSubject } : undefined,
  };
  const createCompactJws = jest.fn().mockResolvedValue(example.organizationScopedResources.serviceUuid);
  const manager: OpenIdAuthManager = new OpenIdAuthManager({
    getPublicVerificationKey: async () => ({ kid: clientId }), createCompactJws,
  } as any, {
    findTenantVaultIdByDid: async (did: string) => did === organization ? 'workforce-vault' : providerVault,
    tenantExists: async () => true,
    isTenantOperational: async (vault: string) => vault === providerVault || organizationActive,
    getDidDocument: async (vault: string) => ({ id: vault === providerVault ? example.didWeb : organization }),
    getTenantJurisdiction: async () => 'CA-BC',
  } as any, {} as any, {} as any, undefined, {
    ...patientResolver,
    clinicalDeviceVerifier: {
    async verifyVpToken(request) {
      await manager.verifyCurrentConsentContext(request, holder);
      return { acr: professionalAssurance, ledgerVerified: true, vpHash: createHash('sha256').update(request.vpToken).digest('hex') };
    },
  } });
  const request = { tokenScope, tokenSubject: actorDid, tokenIssuer: example.didWeb, authenticatedClientId: clientId,
    tokenPurpose: purpose, vpToken: '', acrValues: [professionalAssurance] };
  await expect(manager.verifyCurrentConsentContext(request, holder)).resolves.toBeUndefined();
  const verifyClient = jest.spyOn(manager as any, 'validateClientAssertion').mockResolvedValue({ clientId });
  const assignmentJob = {
    id: clientId, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
    tenantId: example.tenantId, sector: 'health-care', jurisdiction: 'CA-BC', section: 'identity', format: 'openid',
    resourceType: 'smart', action: 'token', content: { thid: clientId, iss: actorDid, aud: example.didWeb,
      body: { sub: actorDid, scope: tokenScope, purpose, acr_values: professionalAssurance, vp_token: 'fixture-vp' } },
  } as JobRequest;
  await expect(manager.process(assignmentJob)).resolves.toMatchObject({ body: { scope: tokenScope, subject: boundSubject } });
  expect(createCompactJws.mock.calls[0][0]).toMatchObject({ scope: tokenScope, consent_ids: undefined, client_id: clientId });
  const cardJob = { ...assignmentJob, content: { ...assignmentJob.content, body: {
    ...(assignmentJob.content!.body as object), scope: cardScope,
  } } } as JobRequest;
  await expect(manager.process(cardJob)).resolves.toMatchObject({ body: { scope: tokenScope, subject: boundSubject } });
  expect(createCompactJws.mock.calls[1][0]).toMatchObject({ scope: tokenScope });
  await expect(manager.verifyCurrentConsentContext(request, { ...holder, employeeId: undefined })).rejects.toThrow(/clinical device/u);
  await expect(manager.verifyCurrentConsentContext(request, { ...holder, role: HealthcareActorRoles.MedicalSecretary })).rejects.toThrow(/clinical device/u);
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: `${tokenScope} ${scope('r')}` }, holder)).rejects.toThrow(/clinical device/u);
  patientKind = 'animal';
  await expect(manager.verifyCurrentConsentContext(request, holder)).rejects.toThrow(/active patient/u);
  patientKind = undefined;
  await expect(manager.verifyCurrentConsentContext(request, holder)).rejects.toThrow(/active patient/u);
  await expect(manager.process(assignmentJob)).rejects.toThrow(/active patient/u);
  await expect(manager.process(cardJob)).rejects.toThrow(/active patient/u);
  expect(createCompactJws).toHaveBeenCalledTimes(2);
  verifyClient.mockRestore();
  patientKind = 'person';
  organizationActive = false;
  await expect(manager.verifyCurrentConsentContext(request, holder)).rejects.toThrow(/clinical device/u);
});

it.each([
  { sector: 'health-care', kind: 'person', role: HealthcareActorRoles.NursingProfessional },
  { sector: 'animal-care', kind: 'animal', role: HealthcareActorRoles.Veterinarian },
] as const)('issues a patient-bound $sector assignment grant from the trusted clinic receipt', async ({ sector, kind, role }) => {
  const clinicDid = `did:web:clinic.example:clinic:cds-ES:v1:${sector}`;
  const issuer = `did:web:index.example:${example.tenantId}:cds-CA-BC:v1:${sector}`;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicDid, role, contactKind: 'phone', contact: example.phoneE164 });
  const clientId = example.wearableUuid;
  const vpToken = buildUnsignedProfessionalIdentityVpJwt({ clientId, actorDid, role });
  const patient = `${issuer}:individual:multibase:${buildStableActorIdentifier({ contactKind: 'phone', contact: example.phoneE164 }).slice('urn:multibase:'.length)}`;
  const tokenScope = `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: patient })}`;
  const expiresAt = Math.floor(Date.now() / 1000) + 30;
  const verifyRegisteredWorkforce = jest.fn().mockResolvedValue({ role, expiresAt });
  const createCompactJws = jest.fn().mockResolvedValue(example.organizationScopedResources.serviceUuid);
  let patientActive = true;
  let indexActive = true;
  const manager = new OpenIdAuthManager({ getPublicVerificationKey: async () => ({ kid: clientId }), createCompactJws } as any, {
    tenantExists: async () => true, isTenantOperational: async () => indexActive, getDidDocument: async () => ({ id: issuer }),
    getTenantJurisdiction: async () => 'CA-BC', findTenantVaultIdByDid: async () => undefined,
  } as any, {} as any, {} as any, undefined, {
    resolveRemoteWorkforceVerifier: () => ({ verifyRegisteredWorkforce, recheckRegisteredWorkforce: jest.fn() }),
    resolveClinicalDevicePatient: async ({ subjectDid }) => patientActive && subjectDid === patient ? { reference: patient, kind } : undefined,
  });
  const body = { sub: actorDid, scope: tokenScope, purpose, acr_values: professionalAssurance, vp_token: vpToken,
    client_id: clientId, client_assertion: 'original.signed.assertion', client_assertion_type: 'private_key_jwt' };
  const issue = (overrides: Partial<typeof body> = {}) => manager.process({
    id: example.resourceUuid, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
    tenantId: example.tenantId, sector, jurisdiction: 'CA-BC', section: 'identity', format: 'openid', resourceType: 'smart', action: 'token',
    content: { thid: clientId, iss: actorDid, aud: issuer, body: { ...body, ...overrides } },
  } as JobRequest);
  await expect(issue()).resolves.toMatchObject({ body: { scope: tokenScope, subject: patient } });
  expect(createCompactJws).toHaveBeenCalledWith(expect.objectContaining({ iss: issuer, sub: actorDid, client_id: clientId,
    scope: tokenScope, exp: expiresAt, workforce_clinic: clinicDid, ledger_verified: true, consent_ids: undefined }),
    expect.any(String), expect.any(String), 'comm_sig', { typ: 'JWT' });
  expect(verifyRegisteredWorkforce).toHaveBeenCalledWith(expect.objectContaining({ tenantDid: issuer, clinicDid, actorDid,
    clientId, clientAssertion: body.client_assertion, presentation: vpToken }));
  patientActive = false;
  await expect(issue()).rejects.toThrow(/active patient/i);
  patientActive = true;
  indexActive = false;
  await expect(issue()).rejects.toThrow(/index.*inactive/i);
  indexActive = true;
  await expect(issue({ purpose: HealthcareConsentPurposes.Research as typeof purpose })).rejects.toThrow(/treatment/i);
  expect(verifyRegisteredWorkforce).toHaveBeenCalledTimes(1);
  verifyRegisteredWorkforce.mockResolvedValueOnce({ role: HealthcareActorRoles.MedicalSecretary, expiresAt });
  await expect(issue()).rejects.toThrow(/workforce role/i);
  expect(createCompactJws).toHaveBeenCalledTimes(1);
});

it.each([
  { sector: 'health-care', kind: 'person', subjectKind: 'human', reasonCode: 'life-threatening', role: HealthcareActorRoles.Paramedic },
  { sector: 'animal-care', kind: 'animal', subjectKind: 'animal', reasonCode: 'animal-emergency', role: HealthcareActorRoles.Veterinarian },
] as const)('issues an audited $sector Break Glass grant to an active responder at a trusted remote clinic', async ({
  sector, kind, subjectKind, reasonCode, role,
}) => {
  const clinicDid = `did:web:clinic.example:clinic:cds-ES:v1:${sector}`;
  const issuer = `did:web:index.example:${example.tenantId}:cds-CA-BC:v1:${sector}`;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicDid, role, contactKind: 'phone', contact: example.phoneE164 });
  const clientId = example.wearableUuid;
  const vpToken = buildUnsignedProfessionalIdentityVpJwt({ clientId, actorDid, role });
  const patient = `${issuer}:individual:multibase:${buildStableActorIdentifier({ contactKind: 'phone', contact: example.firstContactPhoneE164 }).slice('urn:multibase:'.length)}`;
  const tokenScope = buildScopeSmartCompositionAccess({ subjectDid: patient, sections: ['*'] });
  const incidentId = example.resourceUuid;
  const expiresAt = Math.floor(Date.now() / 1000) + 30;
  const consentExpiresAt = new Date((expiresAt + 60) * 1000).toISOString();
  const verifyRegisteredWorkforce = jest.fn().mockResolvedValue({ role, expiresAt });
  const authorize = jest.fn().mockResolvedValue({ authorizationId: example.organizationScopedResources.serviceUuid,
    emergencyConsentId: consentId, expiresAt: consentExpiresAt, consentExpiresAt, lifetimeSeconds: 90 });
  const createCompactJws = jest.fn().mockResolvedValue('signed.index.access-token');
  const manager = new OpenIdAuthManager({ getPublicVerificationKey: async () => ({ kid: clientId }), createCompactJws } as any, {
    tenantExists: async () => true, isTenantOperational: async () => true, getDidDocument: async () => ({ id: issuer }),
    getTenantJurisdiction: async () => 'CA-BC', findTenantVaultIdByDid: async () => undefined,
  } as any, { get: async () => undefined, getContainersInSection: async () => [] } as any, {} as any, { authorize }, {
    resolveRemoteWorkforceVerifier: () => ({ verifyRegisteredWorkforce, recheckRegisteredWorkforce: jest.fn() }),
    resolveClinicalDevicePatient: async ({ subjectDid }) => subjectDid === patient ? { reference: patient, kind } : undefined,
  });
  const body = { sub: actorDid, scope: tokenScope, purpose: HealthcareConsentPurposes.EmergencyTreatment,
    acr_values: professionalAssurance, vp_token: vpToken, client_id: clientId,
    client_assertion: 'original.signed.assertion', client_assertion_type: 'private_key_jwt',
    break_glass: { incidentId, subjectKind, reasonCode, justification: 'Immediate access to the patient monitoring record is required.' },
  };
  const issue = () => manager.process({
    id: example.resourceUuid, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
    tenantId: example.tenantId, sector, jurisdiction: 'CA-BC', section: 'identity', format: 'openid', resourceType: 'smart', action: 'token',
    content: { thid: clientId, iss: actorDid, aud: issuer, body },
  } as JobRequest);
  await expect(issue()).resolves.toMatchObject({ body: { scope: tokenScope, subject: patient } });
  expect(authorize).toHaveBeenCalledWith(expect.objectContaining({ subjectDid: patient, tokenAudience: issuer,
    actorDid, actorOrganizationDid: clinicDid, requestingClientId: clientId, professionalRole: role }));
  expect(createCompactJws).toHaveBeenCalledWith(expect.objectContaining({ iss: issuer, sub: actorDid, client_id: clientId,
    scope: tokenScope, exp: expiresAt, workforce_clinic: clinicDid, ledger_verified: true, emergency: true }),
    expect.any(String), expect.any(String), 'comm_sig', { typ: 'JWT' });
  verifyRegisteredWorkforce.mockRejectedValueOnce(new Error('Inactive responder'));
  await expect(issue()).rejects.toThrow(/clinic.*workforce/u);
  expect(authorize).toHaveBeenCalledTimes(1);
});

it('rechecks write Consent and the current rule identity for clinical devices', async () => {
  const rule: Record<string, string | undefined> = {
    [ClaimConsent.status]: ConsentStatuses.Active,
    [ClaimConsent.decision]: ConsentDecisions.Permit,
    [ClaimConsent.identifier]: consentId,
    [ClaimConsent.subject]: subject,
    [ClaimConsent.actorIdentifier]: identity.actorDid,
    [ClaimConsent.actorRole]: identity.role,
    [ClaimConsent.purpose]: purpose,
    [ClaimConsent.action]: scope('cru'),
  };
  const manager = new OpenIdAuthManager({} as any, {
    findTenantVaultIdByDid: async () => example.tenantId,
    tenantExists: async () => true,
    isTenantOperational: async () => true,
    getDidDocument: async () => ({ id: example.didWeb }),
  } as any, { getContainersInSection: async () => [rule] } as any, {} as any);
  const request = {
    vpToken: '', acrValues: [professionalAssurance], tokenIssuer: example.didWeb,
    tokenSubject: identity.actorDid, tokenPurpose: purpose, consentIdentifiers: [consentId],
  };
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: scope('c') }, identity)).resolves.toBeUndefined();
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: scope('u') }, identity)).resolves.toBeUndefined();

  rule[ClaimConsent.action] = scope('r');
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: scope('u') }, identity)).rejects.toThrow(/current consent/i);
  rule[ClaimConsent.action] = scope('cru');
  rule[ClaimConsent.identifier] = example.organizationScopedResources.scheduleUuid;
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: scope('c') }, identity)).rejects.toThrow(/current consent/i);
});

it('revalidates a professional device reading grant and its separate correction permission', async () => {
  const device = `Device/${example.wearableUuid}`;
  const anotherDevice = `Device/${example.resourceUuid}`;
  const observation = (verb: string, reference: string) =>
    `organization/Observation.${verb}?${new URLSearchParams({ subject, device: reference })}`;
  const rule: Record<string, string | undefined> = {
    [ClaimConsent.status]: ConsentStatuses.Active,
    [ClaimConsent.decision]: ConsentDecisions.Permit,
    [ClaimConsent.identifier]: consentId,
    [ClaimConsent.subject]: subject,
    [ClaimConsent.actorIdentifier]: identity.actorDid,
    [ClaimConsent.actorRole]: identity.role,
    [ClaimConsent.purpose]: purpose,
    [ClaimConsent.action]: `${scope('r')} ${observation('ru', device)}`,
  };
  const manager = new OpenIdAuthManager({} as any, {
    findTenantVaultIdByDid: async () => example.tenantId,
    tenantExists: async () => true,
    isTenantOperational: async () => true,
    getDidDocument: async () => ({ id: example.didWeb }),
  } as any, { getContainersInSection: async () => [rule] } as any, {} as any);
  const request = {
    vpToken: '', acrValues: [professionalAssurance], tokenIssuer: example.didWeb,
    tokenSubject: identity.actorDid, tokenPurpose: purpose, consentIdentifiers: [consentId],
  };
  const verify = (verb: string, reference: string) => manager.verifyCurrentConsentContext({
    ...request, tokenScope: `${scope('r')} ${observation(verb, reference)}`,
  }, identity);

  await expect(verify('r', device)).resolves.toBeUndefined();
  await expect(verify('u', device)).resolves.toBeUndefined();
  await expect(verify('r', anotherDevice)).rejects.toThrow(/current consent/i);
  rule[ClaimConsent.action] = `${scope('r')} ${observation('r', device)}`;
  await expect(verify('r', device)).resolves.toBeUndefined();
  await expect(verify('u', device)).rejects.toThrow(/current consent/i);
  rule[ClaimConsent.status] = ConsentStatuses.Inactive;
  await expect(verify('r', device)).rejects.toThrow(/current consent/i);
});

it.each(['health-care', 'animal-care'])('rechecks the stored permission for an exact caregiver device read in %s', async sector => {
  const issuer = `did:web:example.invalid:${example.tenantId}:cds-CA-BC:v1:${sector}`;
  const patient = `${issuer}:individual:multibase:${buildStableActorIdentifier({
    contactKind: 'phone', contact: example.firstContactPhoneE164,
  }).slice('urn:multibase:'.length)}`;
  const role = DemoMemberConsentRoleClaims.Caregiver;
  const actorDid = buildIndividualMemberDidWeb({ individualDidWeb: patient, role });
  const caregiver = { actorDid, acr: individualMemberAssurance, subjectDid: patient, role };
  const composition = buildScopeSmartCompositionAccess({ subjectDid: patient, sections: [section] });
  const observations = (device: string, verb = 'r') =>
    `organization/Observation.${verb}?${new URLSearchParams({ subject: patient, device: `Device/${device}` })}`;
  const tokenScope = `${composition} ${observations(example.wearableUuid)}`;
  const rule = {
    [ClaimConsent.status]: ConsentStatuses.Active as string,
    [ClaimConsent.decision]: ConsentDecisions.Permit,
    [ClaimConsent.identifier]: consentId,
    [ClaimConsent.subject]: patient,
    [ClaimConsent.actorIdentifier]: actorDid,
    [ClaimConsent.actorRole]: role,
    [ClaimConsent.purpose]: purpose,
    [ClaimConsent.action]: tokenScope,
  };
  const manager = new OpenIdAuthManager({} as any, {
    tenantExists: async () => true, isTenantOperational: async () => true, getDidDocument: async () => ({ id: issuer }),
  } as any, {
    getContainersInSection: async (_vault: string, key: string) => key === getIndividualSectionId(patient, 'rules') ? [rule] : [],
  } as any, {} as any);
  const request = { vpToken: example.resourceUuid, acrValues: [individualMemberAssurance], tokenIssuer: issuer,
    tokenSubject: actorDid, tokenPurpose: purpose, consentIdentifiers: [consentId], tokenScope };
  await expect(manager.verifyCurrentConsentContext(request, caregiver)).resolves.toBeUndefined();
  await expect(manager.verifyCurrentConsentContext(request, { ...caregiver, subjectDid: example.didWeb })).rejects.toThrow(/another individual/i);
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: `${composition} ${observations(example.resourceUuid)}` }, caregiver))
    .rejects.toThrow(/current consent/i);
  await expect(manager.verifyCurrentConsentContext({ ...request, tokenScope: `${composition} ${observations(example.wearableUuid, 'u')}` }, caregiver))
    .rejects.toThrow(/current consent/i);
  rule[ClaimConsent.status] = ConsentStatuses.Inactive;
  await expect(manager.verifyCurrentConsentContext(request, caregiver)).rejects.toThrow(/current consent/i);
});

it.each([
  ['health-care', 'person', HealthcareActorRoles.MedicalDoctors],
  ['animal-care', 'animal', HealthcareActorRoles.Veterinarian],
] as const)('issues a %s routine device read only with signed workforce and active controller consent', async (sector, kind, role) => {
  const jurisdiction = 'CA-BC';
  const issuer = `did:web:example.invalid:${example.tenantId}:cds-${jurisdiction}:v1:${sector}`;
  const vaultId = getTenantVaultId(sector, example.tenantId);
  const clinicDid = `did:web:clinic.example:clinic:cds-ES:v1:${sector}`;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicDid, role, contactKind: 'phone', contact: example.phoneE164 });
  const patient = `${issuer}:individual:multibase:${buildStableActorIdentifier({ contactKind: 'phone', contact: example.firstContactPhoneE164 }).slice('urn:multibase:'.length)}`;
  const card = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(entry => entry.subjectKind === (kind === 'person' ? 'human' : 'animal'))!.uhcId;
  const readScope = (subject: string) => `${buildScopeSmartCompositionAccess({ subjectDid: subject, sections: [section] })} organization/Observation.r?${new URLSearchParams({
    subject, device: `Device/${example.wearableUuid}`,
  })}`;
  const tokenScope = readScope(patient);
  const rule: Record<string, string> = {
    [ClaimConsent.status]: ConsentStatuses.Active, [ClaimConsent.decision]: ConsentDecisions.Permit,
    [ClaimConsent.identifier]: consentId, [ClaimConsent.subject]: card, [ClaimConsent.actorIdentifier]: `tel:${example.phoneE164}`,
    [ClaimConsent.actorRole]: role, [ClaimConsent.purpose]: purpose, [ClaimConsent.action]: readScope(card),
  };
  const clientId = example.resourceUuid;
  const vpToken = buildUnsignedProfessionalIdentityVpJwt({ clientId, actorDid, role });
  const expiresAt = Math.floor(Date.now() / 1000) + 30;
  const verifyRegisteredWorkforce = jest.fn().mockResolvedValue({ role, expiresAt });
  const recheckRegisteredWorkforce = jest.fn().mockResolvedValue({ role, expiresAt });
  const createCompactJws = jest.fn().mockResolvedValue('signed-token');
  let cardBelongsToPatient = true;
  const manager = new OpenIdAuthManager({
    getPublicVerificationKey: async () => ({ kid: example.wearableUuid }), createCompactJws,
  } as any, {
    tenantExists: async () => true, isTenantOperational: async () => true, getTenantJurisdiction: async () => jurisdiction,
    getDidDocument: async () => ({ id: issuer }), findTenantVaultIdByDid: async (did: string) => did === issuer ? vaultId : undefined,
  } as any, { getContainersInSection: async (_vault: string, storedSection: string) =>
    storedSection === getIndividualSectionId(card, 'rules') ? [rule] : [],
  } as any, {} as any, undefined, {
    resolveRemoteWorkforceVerifier: (_indexDid, ownerDid) => ownerDid === clinicDid
      ? { verifyRegisteredWorkforce, recheckRegisteredWorkforce } : undefined,
    resolveClinicalDevicePatient: async ({ subjectDid }) => subjectDid === patient || (subjectDid === card && cardBelongsToPatient)
      ? { reference: patient, kind, cardAliases: [card] } : undefined,
  });
  const issue = (scope = tokenScope) => manager.process({
    id: example.resourceUuid, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
    tenantId: example.tenantId, sector, jurisdiction, section: 'identity', format: 'openid', resourceType: 'smart', action: 'token',
    content: { thid: clientId, iss: actorDid, aud: issuer, body: { sub: actorDid, scope, purpose,
      acr_values: professionalAssurance, vp_token: vpToken, client_id: clientId,
      client_assertion: 'original.signed.assertion', client_assertion_type: 'private_key_jwt' } },
  } as JobRequest);
  await expect(issue()).resolves.toMatchObject({ body: { subject: patient, scope: tokenScope } });
  expect(verifyRegisteredWorkforce).toHaveBeenCalledWith(expect.objectContaining({ clinicDid, actorDid, clientId, presentation: vpToken }));
  expect(createCompactJws).toHaveBeenCalledWith(expect.objectContaining({ workforce_clinic: clinicDid, consent_ids: [consentId], exp: expiresAt,
    scope: tokenScope, client_id: clientId, sub: actorDid, iss: issuer }), expect.anything(), vaultId, 'comm_sig', { typ: 'JWT' });
  await expect(issue(readScope(card))).resolves.toMatchObject({ body: { subject: patient, scope: tokenScope } });
  expect(createCompactJws).toHaveBeenLastCalledWith(expect.objectContaining({ scope: tokenScope, consent_ids: [consentId] }),
    expect.anything(), vaultId, 'comm_sig', { typ: 'JWT' });
  const recheck = () => manager.verifyCurrentConsentContext({
    tenantDid: issuer, tenantVaultId: vaultId, tokenIssuer: issuer, tokenSubject: actorDid, tokenScope, tokenPurpose: purpose,
    vpToken, authenticatedClientId: clientId, acrValues: [professionalAssurance], consentIdentifiers: [consentId], workforceClinic: clinicDid,
  });
  await expect(recheck()).resolves.toBeUndefined();
  cardBelongsToPatient = false;
  await expect(recheck()).rejects.toThrow(/consent/i);
  cardBelongsToPatient = true;
  await expect(issue(tokenScope.replace(example.wearableUuid, example.resourceUuid))).rejects.toThrow(/consent/i);
  rule[ClaimConsent.status] = ConsentStatuses.Inactive;
  await expect(issue()).rejects.toThrow(/consent/i);
  await expect(recheck()).rejects.toThrow(/consent/i);
  rule[ClaimConsent.status] = ConsentStatuses.Active;
  verifyRegisteredWorkforce.mockRejectedValueOnce(new Error('Workforce registration revoked'));
  await expect(issue()).rejects.toThrow(/workforce/i);
  expect(createCompactJws).toHaveBeenCalledTimes(2);
});

it.each([
  { contactKind: 'phone', contact: example.phoneE164, other: example.secondContactPhoneE164, sector: 'health-care', role: HealthcareActorRoles.MedicalDoctors },
  { contactKind: 'email', contact: example.individualEmail, other: example.firstContactEmail, sector: 'animal-care', role: HealthcareActorRoles.Veterinarian },
] as const)('issues and revalidates a device grant for an identified $sector $contactKind recipient', async ({ contactKind, contact, other, sector, role }) => {
  const jurisdiction = 'CA-BC';
  const providerDid = `${example.didWeb}:cds-${jurisdiction}:v1:${sector}`;
  const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: providerDid, role, contactKind, contact });
  const currentIdentity: VerifiedPresentationIdentity = { actorDid, acr: professionalAssurance, role };
  const patient = buildStableActorIdentifier({ contactKind: 'phone', contact: example.firstContactPhoneE164 });
  const subject = `${providerDid}:individual:multibase:${patient.slice('urn:multibase:'.length)}`;
  const device = `Device/${example.wearableUuid}`;
  const section = HealthcareCoreSections.MedicalDevices.attributeValue;
  const root = (verb: string) => `organization/Composition.${verb}?${new URLSearchParams({ subject, section })}`;
  const readings = (verb: string) => `organization/Observation.${verb}?${new URLSearchParams({ subject, device })}`;
  const contactValue = (value: string) => contactKind === 'phone' ? `tel:${value}` : value;
  const rule = {
    [ClaimConsent.status]: ConsentStatuses.Active, [ClaimConsent.decision]: ConsentDecisions.Permit,
    [ClaimConsent.identifier]: consentId, [ClaimConsent.subject]: subject, [ClaimConsent.purpose]: purpose,
    [ClaimConsent.actorIdentifier]: contactValue(contact), [ClaimConsent.actorRole]: role,
    [ClaimConsent.action]: `${root('cru')} ${readings('ru')}`,
  };
  const vpToken = buildUnsignedProfessionalIdentityVpJwt({ clientId: actorDid, actorDid, role });
  const createCompactJws = jest.fn().mockResolvedValue(example.organizationScopedResources.serviceUuid);
  const manager = new OpenIdAuthManager({
    getPublicVerificationKey: async () => ({ kid: example.resourceUuid }), createCompactJws,
  } as any, {
    findTenantVaultIdByDid: async () => example.tenantId, tenantExists: async () => true,
    isTenantOperational: async () => true, getDidDocument: async () => ({ id: providerDid }),
  } as any, { getContainersInSection: async () => [rule] } as any, {
    verifyVpToken: async () => ({
      acr: professionalAssurance, amr: ['openid4vp'], ledgerVerified: true,
      vpHash: createHash('sha256').update(vpToken).digest('hex'),
    }),
  } as any);
  const issue = (scope: string) => manager.process({
    id: example.resourceUuid, sequence: 0, status: JobStatus.DRAFT, createdAtTimestamp: Date.now(),
    tenantId: example.tenantId, sector, jurisdiction, section: 'identity', format: 'openid',
    resourceType: 'smart', action: 'token',
    content: { thid: example.resourceUuid, iss: actorDid, aud: providerDid,
      body: { sub: actorDid, scope, purpose, acr_values: professionalAssurance, vp_token: vpToken },
    },
  } as JobRequest);
  const verify = (scope: string) => manager.verifyCurrentConsentContext({
    vpToken, acrValues: [professionalAssurance], tokenIssuer: providerDid, tokenSubject: actorDid,
    tokenScope: scope, tokenPurpose: purpose, consentIdentifiers: [consentId],
  }, currentIdentity);

  for (const scope of [root('r'), root('c'), root('u'), `${root('r')} ${readings('r')}`, `${root('r')} ${readings('u')}`]) {
    await expect(issue(scope)).resolves.toMatchObject({ body: { scope, subject } });
    expect(createCompactJws).toHaveBeenLastCalledWith(expect.objectContaining({ sub: actorDid, scope, consent_ids: [consentId] }),
      expect.any(String), expect.any(String), 'comm_sig', { typ: 'JWT' });
    await expect(verify(scope)).resolves.toBeUndefined();
  }
  rule[ClaimConsent.actorIdentifier] = contactValue(other);
  await expect(issue(root('r'))).rejects.toThrow(/no matching consent/i);
  await expect(verify(`${root('r')} ${readings('u')}`)).rejects.toThrow(/current consent/i);
  if (contactKind === 'phone') {
    // A historical noncanonical contact must not silently normalize to the verified recipient.
    rule[ClaimConsent.actorIdentifier] = `tel:${contact} extension`;
    await expect(issue(root('r'))).rejects.toThrow(/no matching consent/i);
    await expect(verify(root('r'))).rejects.toThrow(/current consent/i);
  }
});
