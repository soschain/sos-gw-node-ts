// Flow contract: a registered exact-card controller can put and read a panel through a Communication attachment, while invalid requests cannot reach the vault.
import { ClaimConsent, CommunicationClaim, ConsentDecisions, FhirCodeSystems } from 'fhir-data-utils-ts';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { EmergencyProfessionalRoleIds, EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import { emergencyPanelResponseId } from '../../../managers/EmergencyPanelManager';
import * as emergencyTransport from '../../../managers/EmergencyPanelCommunication';

const scope = {
  vaultId: example.tenantId,
  collectionName: example.tenantId,
  subject: `Patient/${example.resourceUuid}`,
  panelCode: '93165-9',
};
const resourceId = emergencyPanelResponseId(scope);
const reference = `QuestionnaireResponse/${resourceId}`;
const coded = encodeEmergencySupportAnswers(scope.panelCode, scope.subject, { '95744-9': `${FhirCodeSystems.Loinc}|LA10944-9` });
const resource = {
  resourceType: 'QuestionnaireResponse', id: resourceId,
  meta: { claims: Object.fromEntries(Object.entries(coded).flatMap(([name, value]) => value === undefined ? [] : [[name, [value]]])) },
};
const job = { section: 'individual', resourceType: 'Communication', action: '_batch', format: Format.FHIR_API } as JobRequest;

function requestClaims(method: 'GET' | 'PUT') {
  const command = { method, url: method === 'GET' ? 'QuestionnaireResponse' : reference, ...(method === 'PUT' && { ifMatch: 'W/"0"' }) };
  const batch = { resourceType: 'Bundle', type: 'batch', data: [{ request: command, ...(method === 'PUT' && { resource }) }] };
  return {
    [CommunicationClaim.ContentReference]: 'QuestionnaireResponse/_batch',
    [CommunicationClaim.Subject]: scope.subject,
    [CommunicationClaim.Topic]: `${FhirCodeSystems.Loinc}|${scope.panelCode}`,
    [CommunicationClaim.ContentAttachmentType]: 'application/fhir+json',
    [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify(batch)).toString('base64'),
  };
}

it('binds draft writes and readback to a verified controller scope', async () => {
  const saved = { revision: 1, resource };
  const vault = { save: jest.fn(async () => saved), read: jest.fn(async () => saved) };
  const authorize = jest.fn(async () => scope);
  const { processEmergencyPanelCommunication } = emergencyTransport;

  expect(await processEmergencyPanelCommunication(job, requestClaims('PUT'), vault, authorize)).toMatchObject({ resource });
  expect(vault.save).toHaveBeenCalledWith(scope, 0, resource);
  expect(await processEmergencyPanelCommunication(job, requestClaims('GET'), vault, authorize)).toMatchObject({ resource });
  expect(vault.read).toHaveBeenCalledWith(scope);

  authorize.mockResolvedValueOnce({ ...scope, subject: `${scope.subject}-other` });
  await expect(processEmergencyPanelCommunication(job, requestClaims('GET'), vault, authorize)).rejects.toThrow(/card/u);
  expect(vault.read).toHaveBeenCalledTimes(1);
});

it('returns a server-derived draft identifier for an empty authorized panel', async () => {
  const vault = { save: jest.fn(), read: jest.fn(async () => undefined) };
  const authorize = async () => scope;
  await expect(emergencyTransport.processEmergencyPanelCommunication(job, requestClaims('GET'), vault, authorize))
    .resolves.toEqual({ revision: 0, resource: { id: resourceId, resourceType: 'QuestionnaireResponse', meta: { claims: {} } } });
  expect(vault.save).not.toHaveBeenCalled();
});

it('allows the exact registered controller to grant and revoke one panel audience', async () => {
  const audience = { organizationDid: example.didWeb, jurisdiction: 'ES', role: EmergencyProfessionalRoleIds.PoliceOfficer };
  const disclosure = { approve: jest.fn(), withdraw: jest.fn() };
  const vault = { save: jest.fn(), read: jest.fn() };
  const authorize = async () => scope;
  const makeRequest = (permit: boolean) => {
    const request = { method: 'PUT', url: 'Consent', ...(permit && { ifMatch: 'W/"3"' }) };
    const resource = { resourceType: 'Consent', meta: { claims: {
      [ClaimConsent.subject]: [scope.subject],
      [ClaimConsent.action]: [`${FhirCodeSystems.Loinc}|${scope.panelCode}`],
      [ClaimConsent.actorIdentifier]: [audience.organizationDid, 'urn:iso:3166:ES'],
      [ClaimConsent.actorRole]: [EmergencyProfessionalRoles[audience.role].claim],
      [ClaimConsent.decision]: [permit ? ConsentDecisions.Permit : ConsentDecisions.Deny],
    } } };
    const batch = { resourceType: 'Bundle', type: 'batch', data: [{ request, resource }] };
    return { ...requestClaims('GET'), [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify(batch)).toString('base64') };
  };
  await emergencyTransport.processEmergencyPanelCommunication(job, makeRequest(true), vault, authorize, disclosure);
  expect(disclosure.approve).toHaveBeenCalledWith(scope, audience, 3);
  await emergencyTransport.processEmergencyPanelCommunication(job, makeRequest(false), vault, authorize, disclosure);
  expect(disclosure.withdraw).toHaveBeenCalledWith(scope, audience);
  await expect(emergencyTransport.processEmergencyPanelCommunication(job, makeRequest(true), vault, async () => undefined, disclosure))
    .rejects.toThrow(/card/u);
  expect(disclosure.approve).toHaveBeenCalledTimes(1);
  expect(vault.save).not.toHaveBeenCalled();
});
