// Flow contract: the Gateway validates coded panel claims and stores encrypted responses in the card's provider vault with optimistic revisions.
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../../managers/EmergencyPanelManager';
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';

const id = REPOSITORY_SAFE_EXAMPLES.resourceUuid;
const scope = {
  vaultId: REPOSITORY_SAFE_EXAMPLES.tenantId,
  collectionName: REPOSITORY_SAFE_EXAMPLES.tenantId,
  subject: `Patient/${id}`,
  panelCode: '93165-9',
};
const coded = encodeEmergencySupportAnswers(scope.panelCode, scope.subject, { '95744-9': 'http://loinc.org|LA10944-9' });
const claims = Object.fromEntries(Object.entries(coded).map(([name, value]) => [name, [value]]));
const resource = { resourceType: 'QuestionnaireResponse', id: emergencyPanelResponseId(scope), meta: { claims } };

async function createHarness() {
  const repository = new VaultMemRepository();
  await repository.createNewVault({ id: scope.collectionName });
  const kms = {
    protectAttributesNameAndValue: jest.fn(async () => []),
    protectConfidentialData: jest.fn(async (record: ConfidentialStorageDoc) => record),
    unprotectConfidentialData: jest.fn().mockImplementation(async (record: ConfidentialStorageDoc) => record.content),
  };
  return { manager: new EmergencyPanelManager(repository, kms), kms };
}

describe('EmergencyPanelManager', () => {
  it('reads the saved flat claims from the same provider vault and rejects a stale write', async () => {
    const { manager, kms } = await createHarness();

    const saved = await manager.save(scope, 0, resource);
    expect(saved).toEqual({ revision: 1, resource });
    expect(await manager.read(scope)).toEqual(saved);
    expect(await manager.read({ ...scope, subject: `${scope.subject}-other` })).toBeUndefined();
    await expect(manager.save(scope, 0, resource)).rejects.toThrow(/revision/u);
    expect(kms.protectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({ content: { claims } }), scope.vaultId);
    expect(kms.protectAttributesNameAndValue).toHaveBeenCalledTimes(1);
  });

  it('rejects native fields and a response for a different card before writing', async () => {
    const { manager, kms } = await createHarness();

    await expect(manager.save(scope, 0, { ...resource, status: 'completed' })).rejects.toThrow(/native/u);
    const otherScope = { ...scope, subject: `${scope.subject}-other` };
    await expect(manager.save(otherScope, 0, { ...resource, id: emergencyPanelResponseId(otherScope) })).rejects.toThrow(/subject/u);
    expect(kms.protectConfidentialData).not.toHaveBeenCalled();
  });

  it('keeps an approved revision separate from later drafts and refuses to publish a stale draft', async () => {
    const { manager } = await createHarness();
    await manager.save(scope, 0, resource);
    expect(await manager.readApproved(scope, 1)).toBeUndefined();
    await manager.publish(scope, 1);
    const empty = encodeEmergencySupportAnswers(scope.panelCode, scope.subject, {});
    const emptyClaims = Object.fromEntries(Object.entries(empty).map(([name, value]) => [name, [value]]));
    await manager.save(scope, 1, { ...resource, meta: { claims: emptyClaims } });

    await expect(manager.publish(scope, 1)).rejects.toThrow(/revision/u);
    expect(await manager.readApproved(scope, 1)).toEqual({ revision: 1, resource });
    expect(await manager.readApproved(scope, 2)).toBeUndefined();
  });
});
