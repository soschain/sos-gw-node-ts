// Flow contract: the Gateway stores coded panel claims with revisions. Approved diagnoses expose only selected and still-confirmed codes from the same card.
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../../managers/EmergencyPanelManager';
import { emergencyActiveDiagnosesPanel, encodeEmergencyDiagnosisSelection, encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { FhirResourceTypeDataCollections } from 'sos-data-utils-ts/gateway-data-collections';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { CompositionAttesterModes, CompositionClaim, ConditionClaim, ConditionClinicalStatuses, ConditionVerificationStatuses } from 'fhir-data-utils-ts';
import { getIndividualSectionId } from '../../../utils/individual-sections';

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
  return { manager: new EmergencyPanelManager(repository, kms), kms, repository };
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

  it('only accepts existing clinically confirmed and active diagnoses on the selected card', async () => {
    const { manager, repository } = await createHarness();
    const diagnosisScope = { ...scope, panelCode: emergencyActiveDiagnosesPanel.code };
    const diagnosis = encodeEmergencyDiagnosisSelection(scope.subject, [`Condition/${id}`]);
    const selection = { ...resource, id: emergencyPanelResponseId(diagnosisScope), meta: {
      claims: Object.fromEntries(Object.entries(diagnosis).map(([name, value]) => [name, [value]])),
    } };
    const section = getIndividualSectionId(scope.subject, FhirResourceTypeDataCollections.Condition);
    const condition = {
      id,
      [ConditionClaim.Subject]: scope.subject,
      [ConditionClaim.Code]: 'SNOMED|35919005',
      [ConditionClaim.ClinicalStatus]: ConditionClinicalStatuses.Active,
      [ConditionClaim.VerificationStatus]: ConditionVerificationStatuses.Confirmed,
      [CompositionClaim.Attester]: `PractitionerRole/${id}`,
      [CompositionClaim.AttesterMode]: CompositionAttesterModes.Professional,
    };

    await expect(manager.save(diagnosisScope, 0, selection)).rejects.toThrow(/confirmed/u);
    await repository.put(scope.collectionName, [{ ...condition, [ConditionClaim.Subject]: `${scope.subject}-other` }], section);
    await expect(manager.save(diagnosisScope, 0, selection)).rejects.toThrow(/confirmed/u);
    await repository.put(scope.collectionName, [condition], section);
    await expect(manager.save(diagnosisScope, 0, selection)).resolves.toMatchObject({ resource: selection });
    await manager.publish(diagnosisScope, 1);
    await expect(manager.readApproved(diagnosisScope, 1)).resolves.toEqual({
      revision: 1, resource: selection,
      diagnoses: [{ resourceType: 'Condition', id, meta: { claims: { [ConditionClaim.Code]: ['SNOMED|35919005'] } } }],
    });
  });
});
