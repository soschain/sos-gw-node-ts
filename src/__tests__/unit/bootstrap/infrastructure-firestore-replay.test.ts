// Flow contract: bind replay and patient device records to the selected vault. Refuse Firestore replay with other databases and reject memory-backed device records on hosted networks.
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { buildExampleConfidentialStorageDoc } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { ReplayProtectionStoreFirestore } from '../../../adapters/replay-protection-store-firestore';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { patientDeviceAssociationSection } from '../../../services/PatientDeviceAssociationVault';
import { getEnvSectionId } from '../../../utils/section-env';
const database={collection:jest.fn(),runTransaction:jest.fn()};
const getFirestore=jest.fn(()=>database);
jest.unstable_mockModule('firebase-admin/firestore',()=>({getFirestore,FieldPath:{documentId:jest.fn()}}));
const {buildInfrastructure}=await import('../../../bootstrap/build-infrastructure');
const saved={...process.env};
afterEach(()=>{process.env={...saved};jest.clearAllMocks();});
const config={nodeEnv:'test',networkMode:'test',storageProvider:'mem',dbProvider:'firestore',kms:{provider:'memory'}} as any;
it('shares the existing database and chooses a dedicated replay collection without IO',async()=>{
 process.env.REPLAY_PROTECTION_PROVIDER='firestore';delete process.env.REPLAY_FIRESTORE_COLLECTION;
 const infrastructure=await buildInfrastructure({config,hostCollectionName:e.tenantId,initializeKms:false});
 try{
  expect(getFirestore).toHaveBeenCalledTimes(1);
  const replay=(infrastructure as any).infrastructureReplayProtectionStore;
  expect(replay).toBeInstanceOf(ReplayProtectionStoreFirestore);
  expect(replay.db).toBe((infrastructure.vaultRepository as any).db);
  expect(replay.collectionName).toBe(`${e.tenantId}_replay`);
  expect(database.runTransaction).not.toHaveBeenCalled();
 }finally{infrastructure.kmsService.destroy?.();}
});
it('rejects Firestore replay when the configured vault uses memory',async()=>{
 process.env.REPLAY_PROTECTION_PROVIDER='firestore';
 await expect(buildInfrastructure({config:{...config,dbProvider:'mem'},hostCollectionName:e.tenantId,initializeKms:false})).rejects.toThrow(/firestore|database/i);
 expect(getFirestore).not.toHaveBeenCalled();
});
it('rejects a replay collection that aliases the host vault',async()=>{
 process.env.REPLAY_PROTECTION_PROVIDER='firestore';process.env.REPLAY_FIRESTORE_COLLECTION=e.tenantId;
 await expect(buildInfrastructure({config,hostCollectionName:e.tenantId,initializeKms:false})).rejects.toThrow(/collection|separate|vault/i);
});

it('shares the local Gateway vault with the device adapter and supplies no memory adapter on a hosted network', async () => {
 delete process.env.REPLAY_PROTECTION_PROVIDER;
 const local = await buildInfrastructure({config:{...config,dbProvider:'mem'},hostCollectionName:e.tenantId,initializeKms:false});
 const hosted = await buildInfrastructure({config:{...config,dbProvider:'mem',networkMode:'test-network'},hostCollectionName:e.tenantId,initializeKms:false});
 try {
  expect(local.vaultRepository).toBeInstanceOf(VaultMemRepository);
  const records = local.patientDeviceRecords?.(e.tenantId);
  if (!records) throw new Error('The local device adapter is missing.');
  const record = buildExampleConfidentialStorageDoc();
  await records.transact(record.id, async (_current, write) => write(record));
  await expect(local.vaultRepository.get(e.tenantId, record.id, getEnvSectionId(patientDeviceAssociationSection)))
    .resolves.toEqual(record);
  expect(hosted.patientDeviceRecords).toBeUndefined();
  expect(getFirestore).not.toHaveBeenCalled();
 } finally {
  local.kmsService.destroy?.();
  hosted.kmsService.destroy?.();
 }
});
