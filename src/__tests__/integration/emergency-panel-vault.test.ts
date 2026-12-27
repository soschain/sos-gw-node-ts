// Flow contract: persist a coded panel and its separate edit and disclosure grants in the protected vault. A delegate can change only the authorized draft. The approved revision remains pinned until the controller approves another revision, and withdrawal takes effect on the next operation.
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { CompositionAttesterModes, CompositionClaim, ConditionClaim, ConditionClinicalStatuses, ConditionVerificationStatuses } from 'fhir-data-utils-ts';
import {
  decodeEmergencySupportAnswers, emergencyActiveDiagnosesPanel, emergencySupportAnswerLists,
  emergencySupportPanels, encodeEmergencyDiagnosisSelection, encodeEmergencySupportAnswers,
} from 'sos-data-utils-ts/emergency-questionnaire';
import { FhirResourceTypeDataCollections } from 'sos-data-utils-ts/gateway-data-collections';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { EmergencyProfessionalRoleIds } from 'sos-data-utils-ts/emergency-professional-roles';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../managers/EmergencyPanelManager';
import { EmergencyPanelDisclosureManager } from '../../managers/EmergencyPanelDisclosureManager';
import { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import { KmsService } from '../../services/KmsService';
import { getIndividualSectionId } from '../../utils/individual-sections';

describe('Gateway emergency panel vault', () => {
  it.each(emergencySupportPanels)('reopens the coded answers for panel $code through a fresh vault manager', async panel => {
    const repository = new VaultMemRepository();
    const scope = {
      vaultId: example.tenantId,
      collectionName: example.tenantId,
      subject: `urn:uuid:${example.resourceUuid}`,
      panelCode: panel.code,
    };
    let kms: KmsService;
    const tenants = new TenantsCacheManager(repository, () => kms, scope.collectionName);
    kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants);
    await kms.init();
    try {
      await kms.provisionKeys(scope.vaultId);
      await repository.createNewVault({ id: scope.collectionName });
      const answers = Object.fromEntries(panel.items.filter(question => !question.when).map(question => {
        const { system, options } = emergencySupportAnswerLists[question.answerList];
        return [question.id, `${system}|${options[0].code}`];
      }));
      expect(Object.keys(answers).length).toBeGreaterThan(0);
      const flat = encodeEmergencySupportAnswers(panel.code, scope.subject, answers);
      const claims = Object.fromEntries(Object.entries(flat).map(([name, value]) => [name, [value]]));
      const resource = { id: emergencyPanelResponseId(scope), resourceType: 'QuestionnaireResponse', meta: { claims } };
      await new EmergencyPanelManager(repository, kms).save(scope, 0, resource);

      const result = await new EmergencyPanelManager(repository, kms).read(scope);
      expect(result).toEqual({ revision: 1, resource });
      const loaded = Object.fromEntries(Object.entries(result!.resource.meta.claims).map(([name, [value]]) => [name, value]));
      expect(decodeEmergencySupportAnswers(panel.code, scope.subject, loaded)).toEqual(answers);
    } finally {
      kms.destroy();
    }
  });

  it('hydrates the exact approved coded snapshot through a fresh manager', async () => {
    const repository = new VaultMemRepository();
    const scope = {
      vaultId: example.tenantId,
      collectionName: example.tenantId,
      subject: `Patient/${example.resourceUuid}`,
      panelCode: '93165-9',
    };
    let kms: KmsService;
    const tenants = new TenantsCacheManager(repository, () => kms, scope.collectionName);
    kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants);
    await kms.init();
    try {
      await kms.provisionKeys(scope.vaultId);
      await repository.createNewVault({ id: scope.collectionName });
      const writer = new EmergencyPanelManager(repository, kms);
      const severe = 'http://loinc.org|LA10944-9';
      const flat = encodeEmergencySupportAnswers(scope.panelCode, scope.subject, { '95744-9': severe });
      const claims = Object.fromEntries(Object.entries(flat).map(([name, value]) => [name, [value]]));
      const id = emergencyPanelResponseId(scope);
      const resource = { id, resourceType: 'QuestionnaireResponse', meta: { claims } };
      await writer.save(scope, 0, resource);
      const record = await repository.get<ConfidentialStorageDoc>(scope.collectionName, id, 'emergency-questionnaire-responses');
      expect(record).toBeDefined();
      expect(JSON.stringify(record)).not.toContain(severe);
      expect(JSON.stringify(record?.indexed)).not.toContain(flat['QuestionnaireResponse.questionnaire']);
      const audience = { organizationDid: example.didWeb, jurisdiction: 'ES', role: EmergencyProfessionalRoleIds.PoliceOfficer };
      const assignment = { id: example.resourceUuid, subject: scope.subject, active: true, audience };
      await new EmergencyPanelDisclosureManager(repository, kms, writer).approve(scope, audience, 1);

      const reader = new EmergencyPanelManager(repository, kms);
      const disclosure = new EmergencyPanelDisclosureManager(repository, kms, reader);
      expect(await reader.readApproved(scope, 1)).toEqual({ revision: 1, resource });
      expect(await disclosure.readForAssignedResponder(scope, audience, assignment)).toEqual({ revision: 1, resource });
      expect(await disclosure.readForAssignedResponder({ ...scope, panelCode: '45993-3' }, audience, assignment)).toBeUndefined();

      const editorDid = `${example.didWeb}:employee:synthetic:ISCO-08%7C3258`;
      const saveAsEditor = reader.saveAsEditor.bind(reader);
      await expect(saveAsEditor(scope, editorDid, 1, resource)).rejects.toThrow(/draft.*grant/iu);
      await writer.setDraftEditor(scope, editorDid, true);
      expect(await reader.readAsEditor(scope, editorDid)).toEqual({ revision: 1, resource });
      await expect(saveAsEditor({ ...scope, panelCode: '45993-3' }, editorDid, 1, resource)).rejects.toThrow(/draft.*grant/iu);
      await expect(saveAsEditor(scope, `${editorDid}-other`, 1, resource)).rejects.toThrow(/draft.*grant/iu);
      await expect(saveAsEditor(scope, editorDid, 1, resource)).resolves.toEqual({ revision: 2, resource });
      expect(await disclosure.readForAssignedResponder(scope, audience, assignment)).toEqual({ revision: 1, resource });
      await writer.setDraftEditor(scope, editorDid, false);
      await expect(reader.readAsEditor(scope, editorDid)).rejects.toThrow(/draft.*grant/iu);
      await expect(saveAsEditor(scope, editorDid, 2, resource)).rejects.toThrow(/draft.*grant/iu);
      await expect(reader.read(scope)).resolves.toEqual({ revision: 2, resource });

      await disclosure.withdraw(scope, audience);
      expect(await disclosure.readForAssignedResponder(scope, audience, assignment)).toBeUndefined();

      const diagnosisId = example.organizationScopedResources.placeUuid;
      const diagnosisCode = 'SNOMED|35919005';
      const diagnosisScope = {
        ...scope, subject: `Patient/${diagnosisId}`, panelCode: emergencyActiveDiagnosesPanel.code,
      };
      const diagnosisAssignment = { ...assignment, subject: diagnosisScope.subject };
      const conditionSection = getIndividualSectionId(diagnosisScope.subject, FhirResourceTypeDataCollections.Condition);
      await repository.put(scope.vaultId, [{
        id: diagnosisId,
        [ConditionClaim.Subject]: diagnosisScope.subject,
        [ConditionClaim.Code]: diagnosisCode,
        [ConditionClaim.VerificationStatus]: ConditionVerificationStatuses.Confirmed,
        [ConditionClaim.ClinicalStatus]: ConditionClinicalStatuses.Active,
        [CompositionClaim.Attester]: `PractitionerRole/${example.resourceUuid}`,
        [CompositionClaim.AttesterMode]: CompositionAttesterModes.Professional,
      }], conditionSection);
      const selection = encodeEmergencyDiagnosisSelection(diagnosisScope.subject, [`Condition/${diagnosisId}`]);
      const diagnosisResponse = {
        ...resource,
        id: emergencyPanelResponseId(diagnosisScope),
        meta: { claims: Object.fromEntries(Object.entries(selection).map(([name, value]) => [name, [value]])) },
      };
      await writer.save(diagnosisScope, 0, diagnosisResponse);
      expect(await disclosure.readForAssignedResponder(diagnosisScope, audience, diagnosisAssignment)).toBeUndefined();
      await disclosure.approve(diagnosisScope, audience, 1);
      expect(await disclosure.readForAssignedResponder(diagnosisScope, audience, assignment)).toBeUndefined();
      expect(await disclosure.readForAssignedResponder(diagnosisScope, audience, diagnosisAssignment)).toEqual({
        revision: 1, resource: diagnosisResponse,
        diagnoses: [{ id: diagnosisId, resourceType: 'Condition', meta: { claims: { [ConditionClaim.Code]: [diagnosisCode] } } }],
      });
    } finally {
      kms.destroy();
    }
  });
});
