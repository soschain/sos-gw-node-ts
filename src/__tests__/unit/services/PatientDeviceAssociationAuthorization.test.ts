// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A signed controller and a consented professional can act on the same patient through their respective current authority.
import { jest } from '@jest/globals';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import {
  individualMemberAssurance, registeredIndividualControllerMethods,
} from '../../../services/registered-individual-member-authority';
import { createPatientDeviceAssociationAuthorization } from '../../../services/PatientDeviceAssociationAuthorization';

const subjectDid = example.subjectCardProviders.humanIndexDid;
const target = { kind: 'person', reference: subjectDid } as const;
const section = HealthcareCoreSections.MedicalDevices.attributeValue;
const scopeFor = (actions: string, subject: string = subjectDid) =>
  `organization/Composition.${actions}?${new URLSearchParams({ subject, section })}`;
const request = {
  tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
  subjectDid, bearer: 'synthetic-signed-smart-token', operation: 'associate' as const,
};
const professionalOrganizationDid = `${example.didWeb}:cds-${request.jurisdiction}:v1:${request.sector}`;
const verified = {
  iss: example.didWeb, aud: example.didWeb,
  sub: buildOrganizationEmployeeDidWeb({ organizationDidWeb: professionalOrganizationDid,
    role: HealthcareActorRoles.MedicalDoctors, contactKind: 'phone', contact: example.phoneE164 }),
  client_id: example.resourceUuid, scope: scopeFor('cru'), ledger_verified: true,
  acr: professionalAssurance,
  vp_token: 'synthetic-professional-presentation',
  consent_ids: [example.organizationScopedResources.serviceUuid],
};

function fixture() {
  const verify = jest.fn<() => Promise<Record<string, unknown>>>().mockResolvedValue(verified);
  const verifyProfessional = jest.fn<() => Promise<{ kind: 'person' | 'animal'; reference: string } | undefined>>().mockResolvedValue(target);
  const verifyController = jest.fn(async () => target);
  const verifyEmergency = jest.fn(async () => target);
  const verifyRemoteProfessional = jest.fn<() => Promise<{ target: typeof target; role: string } | undefined>>()
    .mockResolvedValue({ target, role: HealthcareActorRoles.MedicalDoctors });
  const authorize = createPatientDeviceAssociationAuthorization({
    resolveTenant: async () => ({ issuer: example.didWeb, vaultId: example.tenantId }),
    verify, verifyProfessional, verifyController, verifyEmergency,
    verifyRemoteProfessional,
  });
  return { authorize, verify, verifyProfessional, verifyRemoteProfessional, verifyController };
}

it('rechecks remote workforce before assignment and removal and denies a revoked or changed role', async () => {
  const { authorize, verify, verifyProfessional, verifyRemoteProfessional } = fixture();
  const assignment = { ...verified, workforce_clinic: professionalOrganizationDid, consent_ids: undefined, exp: Math.floor(Date.now() / 1000) + 30,
    purpose: HealthcareConsentPurposes.Treatment, scope: `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: subjectDid })}` };
  verify.mockResolvedValue(assignment);
  await expect(authorize(request)).resolves.toMatchObject({ target, professionalOrganizationDid, organizationEquipmentOnly: true });
  expect(verifyRemoteProfessional).toHaveBeenCalledWith(expect.objectContaining({ clinicDid: professionalOrganizationDid, subjectDid,
    actorDid: verified.sub, presentation: verified.vp_token, clientId: verified.client_id }));
  const removal = { ...assignment, scope: assignment.scope.replace('.c?', '.u?') };
  verify.mockResolvedValue(removal);
  await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toMatchObject({ target });
  verifyRemoteProfessional.mockResolvedValueOnce(undefined);
  await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toBeUndefined();
  verifyRemoteProfessional.mockResolvedValueOnce({ target, role: HealthcareActorRoles.MedicalSecretary });
  await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toBeUndefined();
  for (const bad of [{ workforce_clinic: 'did:web:wrong-clinic.example' }, { scope: scopeFor('r') }, { purpose: HealthcareConsentPurposes.Research }]) {
    verify.mockResolvedValue({ ...removal, ...bad });
    await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toBeUndefined();
  }
  expect(verifyRemoteProfessional).toHaveBeenCalledTimes(4);
  expect(verifyProfessional).not.toHaveBeenCalled();
});

it('requires a currently authorized professional for the precise patient, section and action', async () => {
  const { authorize, verify, verifyProfessional, verifyController } = fixture();
  await expect(authorize(request)).resolves.toMatchObject({ target, actorDid: verified.sub, professionalOrganizationDid });
  expect(verifyProfessional).toHaveBeenCalledWith(expect.objectContaining({
    subjectDid, clientId: verified.client_id, consentIdentifiers: verified.consent_ids,
    presentation: verified.vp_token,
  }));
  expect(verifyController).not.toHaveBeenCalled();
  verifyProfessional.mockResolvedValueOnce(undefined);
  await expect(authorize(request)).resolves.toBeUndefined();
  for (const denial of [
    { scope: scopeFor('r') },
    { scope: scopeFor('c', example.subjectCardProviders.animalIndexDid) },
    { emergency: true },
    { ledger_verified: false },
    { acr: individualMemberAssurance },
    { acr: undefined },
    { vp_token: undefined },
    { consent_ids: [] },
  ]) {
    verify.mockResolvedValueOnce({ ...verified, ...denial });
    await expect(authorize(request)).resolves.toBeUndefined();
  }
  expect(verifyProfessional).toHaveBeenCalledTimes(2);
});

it('sends a remote routine reading to the current consent verifier for the exact patient and device', async () => {
  const { authorize, verify, verifyProfessional, verifyRemoteProfessional } = fixture();
  const deviceReference = `urn:uuid:${example.wearableUuid}`;
  const read = { ...request, operation: 'read-observations', deviceReference } as const;
  const scope = `${scopeFor('r')} organization/Observation.r?${new URLSearchParams({ subject: subjectDid, device: `Device/${example.wearableUuid}` })}`;
  const delegated = { ...verified, scope, purpose: HealthcareConsentPurposes.Treatment,
    exp: Math.floor(Date.now() / 1000) + 30, workforce_clinic: professionalOrganizationDid };
  verify.mockResolvedValue(delegated);
  await expect(authorize(read)).resolves.toMatchObject({ target, professionalOrganizationDid });
  expect(verifyProfessional).toHaveBeenCalledWith(expect.objectContaining({ workforceClinic: professionalOrganizationDid, scope }));
  expect(verifyRemoteProfessional).not.toHaveBeenCalled();
  await expect(authorize(request)).resolves.toBeUndefined();
  await expect(authorize({ ...read, operation: 'withdraw-observations' })).resolves.toBeUndefined();
  await expect(authorize({ ...read, deviceReference: `urn:uuid:${example.resourceUuid}` })).resolves.toBeUndefined();
  for (const invalid of [{ scope: `${scope} organization/Observation.r` }, { scope: scope.replace('.r?', '.u?') },
    { workforce_clinic: example.didWeb }, { purpose: HealthcareConsentPurposes.Research }, { consent_ids: [] }, { exp: 0 }]) {
    verify.mockResolvedValue({ ...delegated, ...invalid });
    await expect(authorize(read)).resolves.toBeUndefined();
  }
  expect(verifyProfessional).toHaveBeenCalledTimes(1);
  verify.mockResolvedValue(delegated);
  verifyProfessional.mockRejectedValueOnce(new Error('Current consent is unavailable'));
  await expect(authorize(read)).resolves.toBeUndefined();
});

it('reads devices under an audited emergency grant for all sections of the exact patient', async () => {
  const { authorize, verify } = fixture();
  const scope = `organization/Composition.rs?${new URLSearchParams({ subject: subjectDid, section: '*' })}`;
  const emergency = { ...verified, scope, emergency: true, break_glass_incident_id: example.resourceUuid,
    break_glass_authorization_id: example.wearableUuid, emergency_consent_id: example.organizationScopedResources.serviceUuid };
  verify.mockResolvedValue(emergency);
  const read = { ...request, operation: 'read-observations', deviceReference: `urn:uuid:${example.wearableUuid}` } as const;
  await expect(authorize(read)).resolves.toMatchObject({ target, emergencyRead: true });
  await expect(authorize({ ...read, subjectDid: example.subjectCardProviders.animalIndexDid })).resolves.toBeUndefined();
  await expect(authorize({ ...read, operation: 'withdraw-observations' })).resolves.toBeUndefined();
  verify.mockResolvedValue({ ...emergency, scope: `${scope} organization/Observation.r?${new URLSearchParams({
    subject: subjectDid, device: `Device/${example.resourceUuid}`,
  })}` });
  await expect(authorize(read)).resolves.toBeUndefined();
});

it('rechecks the remote responder and incident before listing or reading monitoring', async () => {
  const { authorize, verify, verifyRemoteProfessional } = fixture();
  const scope = `organization/Composition.rs?${new URLSearchParams({ subject: subjectDid, section: '*' })}`;
  const emergency = { ...verified, scope, emergency: true, purpose: HealthcareConsentPurposes.EmergencyTreatment,
    exp: Math.floor(Date.now() / 1000) + 30, workforce_clinic: professionalOrganizationDid, consent_ids: undefined,
    break_glass_incident_id: example.resourceUuid, break_glass_authorization_id: example.wearableUuid,
    emergency_consent_id: example.organizationScopedResources.serviceUuid };
  verify.mockResolvedValue(emergency);
  const sources = { ...request, operation: 'list-observation-sources' } as const;
  await expect(authorize(sources)).resolves.toMatchObject({ target, emergencyRead: true });
  expect(verifyRemoteProfessional).toHaveBeenCalledWith(expect.objectContaining({
    subjectDid, clinicDid: professionalOrganizationDid, actorDid: verified.sub, clientId: verified.client_id,
  }));
  verifyRemoteProfessional.mockResolvedValueOnce(undefined);
  await expect(authorize(sources)).resolves.toBeUndefined();
  verifyRemoteProfessional.mockResolvedValueOnce({ target, role: HealthcareActorRoles.MedicalSecretary });
  await expect(authorize(sources)).resolves.toBeUndefined();
  verify.mockResolvedValueOnce({ ...emergency, workforce_clinic: 'did:web:wrong-clinic.example' });
  await expect(authorize(sources)).resolves.toBeUndefined();
  await expect(authorize({ ...request, operation: 'withdraw-observations', deviceReference: `urn:uuid:${example.wearableUuid}` }))
    .resolves.toBeUndefined();
  expect(verifyRemoteProfessional).toHaveBeenCalledTimes(3);
});

it('does not treat an arbitrary DID prefix or a bearer organization claim as equipment authority', async () => {
  const { authorize, verify } = fixture();
  verify.mockResolvedValueOnce({ ...verified, sub: `${professionalOrganizationDid}:employee:${example.resourceUuid}`,
    professionalOrganizationDid });
  await expect(authorize(request)).resolves.toMatchObject({ target, professionalOrganizationDid: null });
});

it('uses standalone clinical assignment authority for exactly one patient and action', async () => {
  const { authorize, verify, verifyProfessional } = fixture();
  const scope = `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: subjectDid })}`;
  const clinical = { ...verified, scope, consent_ids: undefined };
  verify.mockResolvedValue(clinical);
  await expect(authorize(request)).resolves.toMatchObject({ target, professionalOrganizationDid, organizationEquipmentOnly: true });
  await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toBeUndefined();
  await expect(authorize({ ...request, operation: 'read-observations', deviceReference: `urn:uuid:${example.wearableUuid}` })).resolves.toBeUndefined();
  expect(verifyProfessional).toHaveBeenCalledTimes(1);
  expect(verifyProfessional).toHaveBeenCalledWith(expect.objectContaining({ scope, consentIdentifiers: [] }));
  verify.mockResolvedValueOnce({ ...clinical, scope: `${scope} ${scopeFor('r')}` });
  await expect(authorize(request)).resolves.toBeUndefined();
});

it.each([
  [HealthcareActorRoles.HealthCareAssistant, 'person', true],
  [HealthcareActorRoles.HealthCareAssistant, 'animal', false],
  [HealthcareActorRoles.Paramedic, 'person', true],
  [HealthcareActorRoles.Paramedic, 'animal', false],
  [HealthcareActorRoles.VeterinaryTechnicianOrAssistant, 'animal', true],
  [HealthcareActorRoles.VeterinaryTechnicianOrAssistant, 'person', false],
  [HealthcareActorRoles.MedicalSecretary, 'person', false],
] as const)('checks current device assignment eligibility for %s and %s', async (role, kind, permitted) => {
  const { authorize, verify, verifyProfessional } = fixture();
  const reference = kind === 'person' ? subjectDid : example.subjectCardProviders.animalIndexDid;
  const sub = buildOrganizationEmployeeDidWeb({
    organizationDidWeb: professionalOrganizationDid, role, contactKind: 'phone', contact: example.phoneE164,
  });
  verifyProfessional.mockResolvedValue({ kind, reference });
  verify.mockResolvedValue({ ...verified, sub, consent_ids: undefined,
    scope: `organization/DeviceUseStatement.c?${new URLSearchParams({ subject: reference })}` });
  const result = await authorize({ ...request, subjectDid: reference });
  if (permitted) expect(result).toMatchObject({ target: { kind, reference }, professionalOrganizationDid, organizationEquipmentOnly: true });
  else expect(result).toBeUndefined();
});

it('uses registered controller authority for a Personal session and keeps it separate from professional Consent', async () => {
  const { authorize, verify, verifyProfessional, verifyController } = fixture();
  const controller = {
    ...verified, sub: `${example.didWeb}:controller`, acr: individualMemberAssurance,
    amr: [...registeredIndividualControllerMethods], ledger_verified: false, consent_ids: [],
  };
  verify.mockResolvedValue(controller);
  await expect(authorize({ ...request, operation: 'disassociate' })).resolves.toMatchObject({ target, actorDid: controller.sub });
  expect(verifyController).toHaveBeenCalledWith(expect.objectContaining({ subjectDid, actorDid: controller.sub }));
  expect(verifyProfessional).not.toHaveBeenCalled();
  verify.mockResolvedValue({ ...controller, amr: [] });
  await expect(authorize(request)).resolves.toBeUndefined();
});

it('accepts the explicit medical-device section in a grouped Personal clinical scope and rejects a wildcard', async () => {
  const { authorize, verify } = fixture();
  const controller = {
    ...verified, acr: individualMemberAssurance, amr: [...registeredIndividualControllerMethods],
    ledger_verified: false, consent_ids: [],
  };
  const grouped = buildScopeSmartCompositionAccess({ subjectDid, accessVerb: 'cruds',
    sections: [HealthcareCoreSections.PatientSummaryDocument.attributeValue, section] });
  verify.mockResolvedValue({ ...controller, scope: grouped });
  for (const operation of ['list', 'associate', 'disassociate'] as const) {
    await expect(authorize({ ...request, operation })).resolves.toMatchObject({ target, operation });
  }
  verify.mockResolvedValue({ ...controller, scope: buildScopeSmartCompositionAccess({
    subjectDid, accessVerb: 'cruds', sections: ['*', section],
  }) });
  await expect(authorize(request)).resolves.toBeUndefined();
});

it('revalidates the exact patient and device observation permission separately from association', async () => {
  const { authorize, verify, verifyProfessional } = fixture();
  const deviceReference = `urn:uuid:${example.wearableUuid}`;
  const reading = { ...request, operation: 'read-observations' as const, deviceReference };
  const observationScope = (subject: string, device: string) =>
    `organization/Observation.r?${new URLSearchParams({ subject, device })}`;
  const readScope = `${scopeFor('r')} ${observationScope(subjectDid, `Device/${example.wearableUuid}`)}`;
  verify.mockResolvedValueOnce({ ...verified, scope: readScope });
  await expect(authorize(reading)).resolves.toMatchObject({ target, operation: reading.operation });
  expect(verifyProfessional).toHaveBeenCalledWith(expect.objectContaining({ scope: readScope }));
  verifyProfessional.mockResolvedValueOnce(undefined);
  verify.mockResolvedValueOnce({ ...verified, scope: readScope });
  await expect(authorize(reading)).resolves.toBeUndefined();
  for (const scope of [scopeFor('r'), `${scopeFor('r')} ${observationScope(subjectDid, `Device/${example.resourceUuid}`)}`,
    `${scopeFor('r')} ${observationScope(example.subjectCardProviders.animalIndexDid, `Device/${example.wearableUuid}`)}`]) {
    verify.mockResolvedValueOnce({ ...verified, scope });
    await expect(authorize(reading)).resolves.toBeUndefined();
  }
  for (const emergencyClaims of [{ emergency: true }, { break_glass_incident_id: example.resourceUuid }]) {
    verify.mockResolvedValueOnce({ ...verified, scope: readScope, ...emergencyClaims });
    await expect(authorize(reading)).resolves.toBeUndefined();
  }
  expect(verifyProfessional).toHaveBeenCalledTimes(2);
});
