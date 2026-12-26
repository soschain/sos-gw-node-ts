// Flow contract: persist a coded panel and its separate edit and disclosure grants in the protected vault. A delegate can change only the authorized draft. The approved revision remains pinned until the controller approves another revision, and withdrawal takes effect on the next operation.
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { EmergencyProfessionalRoleIds } from 'sos-data-utils-ts/emergency-professional-roles';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../managers/EmergencyPanelManager';
import { EmergencyPanelDisclosureManager } from '../../managers/EmergencyPanelDisclosureManager';
import { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import { KmsService } from '../../services/KmsService';

describe('Gateway emergency panel vault', () => {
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
    } finally {
      kms.destroy();
    }
  });
});
