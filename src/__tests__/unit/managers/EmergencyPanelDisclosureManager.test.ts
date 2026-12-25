// Flow contract: release one approved panel revision to an assigned responder in the exact authorized service and jurisdiction, and stop disclosure after withdrawal.
import { EmergencyProfessionalRoleIds } from 'sos-data-utils-ts/emergency-professional-roles';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import * as emergencyDisclosure from '../../../managers/EmergencyPanelDisclosureManager';

const scope = {
  vaultId: example.tenantId, collectionName: example.tenantId,
  subject: `Patient/${example.resourceUuid}`, panelCode: '93165-9',
};
const audience = { organizationDid: example.didWeb, jurisdiction: 'ES', role: EmergencyProfessionalRoleIds.PoliceOfficer };
const incident = { id: example.organizationScopedResources.placeUuid, subject: scope.subject, active: true, audience };

it('holds the whole-panel approval to one card, version, audience and active incident', async () => {
  const vault = new VaultMemRepository();
  await vault.createNewVault({ id: scope.collectionName });
  const kms = {
    protectAttributesNameAndValue: jest.fn(async () => []),
    protectConfidentialData: jest.fn(async (record: ConfidentialStorageDoc) => record),
    unprotectConfidentialData: jest.fn().mockImplementation(async (record: ConfidentialStorageDoc) => record.content),
  };
  const approvedPanel = { revision: 1, resource: { resourceType: 'QuestionnaireResponse', id: example.resourceUuid, meta: { claims: {} } } };
  const panels = { publish: jest.fn(async () => undefined), readApproved: jest.fn(async () => approvedPanel) };
  const manager = new emergencyDisclosure.EmergencyPanelDisclosureManager(vault, kms, panels);

  expect(await manager.readForAssignedResponder(scope, audience, incident)).toBeUndefined();
  await manager.approve(scope, audience, 1);
  expect(panels.publish).toHaveBeenCalledWith(scope, 1);
  expect(await manager.readForAssignedResponder(scope, audience, incident)).toEqual(approvedPanel);
  expect(panels.readApproved).toHaveBeenCalledWith(scope, 1);
  expect(await manager.readForAssignedResponder({ ...scope, panelCode: '45993-3' }, audience, incident)).toBeUndefined();
  expect(await manager.readForAssignedResponder(scope, { ...audience, role: EmergencyProfessionalRoleIds.Lifeguard }, incident)).toBeUndefined();
  expect(await manager.readForAssignedResponder(scope, { ...audience, jurisdiction: 'ES-MD' }, incident)).toBeUndefined();
  expect(await manager.readForAssignedResponder(scope, audience, { ...incident, active: false })).toBeUndefined();
  expect(await manager.readForAssignedResponder(scope, audience, { ...incident, subject: `${scope.subject}-other` })).toBeUndefined();
  await manager.withdraw(scope, audience);
  expect(await manager.readForAssignedResponder(scope, audience, incident)).toBeUndefined();
  expect(panels.readApproved).toHaveBeenCalledTimes(1);
});
