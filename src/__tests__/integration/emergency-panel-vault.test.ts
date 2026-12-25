// Flow contract: write and approve a coded panel through the Gateway manager, verify protected vault bytes, and reopen it with a new manager.
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../managers/EmergencyPanelManager';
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
      await writer.publish(scope, 1);

      const reader = new EmergencyPanelManager(repository, kms);
      expect(await reader.readApproved(scope, 1)).toEqual({ revision: 1, resource });
      expect(await reader.readApproved({ ...scope, panelCode: '45993-3' }, 1)).toBeUndefined();
    } finally {
      kms.destroy();
    }
  });
});
