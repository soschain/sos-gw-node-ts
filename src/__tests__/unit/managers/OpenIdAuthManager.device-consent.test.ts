// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import { createHash } from 'node:crypto';
import { buildOrganizationEmployeeDidWeb, buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { JobStatus, type JobRequest } from 'sos-data-utils-ts/confidential-job';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { buildUnsignedProfessionalIdentityVpJwt } from 'sos-data-utils-ts/professional-smart';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { professionalAssurance, type VerifiedPresentationIdentity } from '../../../services/LedgerPresentationVerifier';
import { OpenIdAuthManager } from '../../../managers/OpenIdAuthManager';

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
