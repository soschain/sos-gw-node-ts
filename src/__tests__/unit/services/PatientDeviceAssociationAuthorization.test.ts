// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A signed controller and a consented professional can act on the same patient through their respective current authority.
import { jest } from '@jest/globals';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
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
  const verifyProfessional = jest.fn<() => Promise<typeof target | undefined>>().mockResolvedValue(target);
  const verifyController = jest.fn(async () => target);
  const authorize = createPatientDeviceAssociationAuthorization({
    resolveTenant: async () => ({ issuer: example.didWeb, vaultId: example.tenantId }),
    verify, verifyProfessional, verifyController,
  });
  return { authorize, verify, verifyProfessional, verifyController };
}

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
