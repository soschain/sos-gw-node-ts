// Flow contract: a current medical-device write grant permits a verified professional, and a read-only or changed grant denies the same operation.
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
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
