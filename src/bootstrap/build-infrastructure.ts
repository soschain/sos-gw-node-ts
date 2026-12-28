import { readOpenBaoWalletSigner, type OpenBaoWalletSigner } from '../services/openbao-wallet-signer';
import { getGatewayFirestore } from '../utils/firebase';
import { ReplayProtectionStoreFirestore } from '../adapters/replay-protection-store-firestore';
import type { IReplayProtectionStore } from '../adapters/replay-protection-store';
import type { IServerConfig } from '../config';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { FirestoreVaultRepository } from '../database/repositories/firestore/firestore.vault.repository';
import { createPostgresPool } from '../database/repositories/postgres/postgres.client';
import { ensurePostgresVaultSchema } from '../database/repositories/postgres/postgres.schema';
import { PostgresVaultRepository } from '../database/repositories/postgres/postgres.vault.repository';
import { SupabaseStorageAdapter } from '../database/storage/supabase.storage.adapter';
import { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import type { IStorageAdapter } from '../database/storage/IStorageAdapter';
import { GcsStorageAdapter } from '../database/storage/gcs.storage.adapter';
import { IpfsStorageAdapter } from '../database/storage/ipfs.storage.adapter';
import { StorageMemAdapter } from '../database/storage/mem.storage.adapter';
import { StorageAdapterConfidentialBlobStore } from '../database/storage/storage-adapter-confidential-blob.store';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { AdapterCryptoSdkNode } from '../gdc-backend-utils-node/adapters/node/crypto';
import type { ILogger } from '../loggers/ILogger';
import { ConsoleLogger } from '../loggers/ConsoleLogger';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { AsyncJobPayloadProtection } from '../adapters/async-job-payload-store';
import { KmsService } from '../services/KmsService';
import { DemoKmsService } from '../services/DemoKmsService';
import { TenantsCacheManager } from '../managers/TenantsCacheManager';
import { createEnvelopeAdapter } from '../services/envelope-adapter-factory';
import { VaultWrappedKeyRepository } from '../services/wrapped-key-repository';
import type { PatientDeviceAssociationRecords } from '../services/PatientDeviceAssociationVault';
import {
  createPatientDeviceAssociationFirestoreRecords,
  createPatientDeviceAssociationMemoryRecords,
  createPatientDeviceAssociationPostgresRecords,
} from '../adapters/patient-device-association-records';

export async function buildInfrastructure(options: {
  config: IServerConfig;
  hostCollectionName: string;
  /** Server bootstrap defers this until Fabric ledger protection is verified. */
  initializeKms?: boolean;
  es256CredentialTenantVaultId?: string;
  walletProfile?: { credentialSigningAlgorithm?: string };
}): Promise<{
  vaultRepository: IVaultRepository;
  patientDeviceRecords?: (collection: string, section?: string) => PatientDeviceAssociationRecords;
  storageAdapter: IStorageAdapter;
  cryptographyService: CryptographyService;
  logger: ILogger;
  tenantManager: TenantsCacheManager;
  kmsService: IKmsService;
  asyncJobPayloadProtection: AsyncJobPayloadProtection;
  infrastructureReplayProtectionStore?: IReplayProtectionStore;
  walletIssuerSigner?: OpenBaoWalletSigner;
}> {
  const { config, hostCollectionName } = options;
  const walletIssuerSigner = readOpenBaoWalletSigner(process.env, config.networkMode, options.walletProfile);
  const useFirestoreReplay = String(process.env.REPLAY_PROTECTION_PROVIDER || '').trim().toLowerCase() === 'firestore';
  if (useFirestoreReplay && config.dbProvider !== 'firestore') {
    throw new Error('Firestore replay requires DB_PROVIDER=firestore and the existing vault database.');
  }
  let infrastructureReplayProtectionStore: IReplayProtectionStore | undefined;

  let storageAdapter: IStorageAdapter;
  if (config.storageProvider === 'gcs') {
    if (!config.gcsBucketName) {
      throw new Error("STORAGE_PROVIDER is 'gcs', but GCS_BUCKET_NAME is not configured.");
    }
    storageAdapter = new GcsStorageAdapter(config.gcsBucketName);
    console.log(`[GW-API] Using GCS Storage Adapter with bucket: ${config.gcsBucketName}`);
  } else if (config.storageProvider === 'supabase') {
    if (!config.supabase?.url) {
      throw new Error("STORAGE_PROVIDER is 'supabase', but SUPABASE_URL is not configured.");
    }
    if (!config.supabase?.serviceRoleKey) {
      throw new Error("STORAGE_PROVIDER is 'supabase', but SUPABASE_SERVICE_ROLE_KEY is not configured.");
    }
    if (!config.supabase?.storageBucket) {
      throw new Error("STORAGE_PROVIDER is 'supabase', but SUPABASE_STORAGE_BUCKET is not configured.");
    }
    storageAdapter = new SupabaseStorageAdapter({
      url: config.supabase.url,
      serviceRoleKey: config.supabase.serviceRoleKey,
      bucketName: config.supabase.storageBucket,
      publicBucket: config.supabase.storagePublic !== false,
    });
    console.log(`[GW-API] Using Supabase Storage Adapter with bucket: ${config.supabase.storageBucket}`);
  } else if (config.storageProvider === 'ipfs') {
    if (!config.ipfs?.apiUrl) {
      throw new Error("STORAGE_PROVIDER is 'ipfs', but IPFS_API_URL is not configured.");
    }
    if (!config.ipfs?.gatewayUrl) {
      throw new Error("STORAGE_PROVIDER is 'ipfs', but IPFS_GATEWAY_URL is not configured.");
    }
    storageAdapter = new IpfsStorageAdapter({
      apiUrl: config.ipfs.apiUrl,
      gatewayUrl: config.ipfs.gatewayUrl,
      mfsRoot: config.ipfs.mfsRoot,
    });
    console.log(`[GW-API] Using IPFS Storage Adapter with API: ${config.ipfs.apiUrl}`);
  } else {
    storageAdapter = new StorageMemAdapter();
    console.log('[GW-API] Using In-Memory Storage Adapter.');
  }

  const confidentialBlobStore = new StorageAdapterConfidentialBlobStore(storageAdapter, config.storageProvider);

  let vaultRepository: IVaultRepository;
  let patientDeviceRecords: ((collection: string, section?: string) => PatientDeviceAssociationRecords) | undefined;
  if (config.dbProvider === 'firestore') {
    const db = getGatewayFirestore();
    if (useFirestoreReplay) {
      const collectionName = process.env.REPLAY_FIRESTORE_COLLECTION === undefined
        ? `${hostCollectionName}_replay` : process.env.REPLAY_FIRESTORE_COLLECTION.trim();
      if (collectionName === hostCollectionName) throw new Error('Replay collection must be separate from the host vault collection.');
      infrastructureReplayProtectionStore = new ReplayProtectionStoreFirestore(db, { collectionName });
    }
    vaultRepository = new FirestoreVaultRepository(db, hostCollectionName, confidentialBlobStore);
    patientDeviceRecords = (collection, section) => createPatientDeviceAssociationFirestoreRecords(db, collection, section);
    console.log('[GW-API] Using Firestore Vault Repository.');
  } else if (config.dbProvider === 'postgres') {
    const pool = createPostgresPool(config.postgres);
    await ensurePostgresVaultSchema(pool, config.postgres?.schema);
    const postgres = new PostgresVaultRepository(pool, hostCollectionName, config.postgres?.schema, confidentialBlobStore);
    vaultRepository = postgres;
    patientDeviceRecords = (collection, section) => createPatientDeviceAssociationPostgresRecords(postgres, collection, section);
    console.log('[GW-API] Using PostgreSQL Vault Repository.');
  } else {
    const memory = new VaultMemRepository();
    memory.clear();
    vaultRepository = memory;
    if (config.networkMode === 'test' || config.networkMode === 'local-network') {
      patientDeviceRecords = (collection, section) => createPatientDeviceAssociationMemoryRecords(memory, collection, section);
    }
    console.log('[GW-API] Using In-Memory Vault Repository (cleared).');
  }

  const cryptographyService = new CryptographyService(new AdapterCryptoSdkNode());
  const logger: ILogger = new ConsoleLogger();

  let kmsService: IKmsService;
  const tenantManager = new TenantsCacheManager(vaultRepository, () => kmsService, hostCollectionName, {apiBaseUrl:config.apiBaseUrl,legacyPublicUrls:config.hostLegacyPublicUrls});
  const wrappedKeyRepository = new VaultWrappedKeyRepository(vaultRepository, hostCollectionName);
  const { adapter: envelopeAdapter, provider: envelopeProvider } = await createEnvelopeAdapter(config);
  if (envelopeProvider === 'memory') {
    console.warn('[GW-API] Envelope provider is memory. Use this only for dev/test.');
  }
  console.log(`[GW-API] Using envelope provider: ${envelopeProvider}`);
  const kmsOptions = { wrappedKeyRepository, envelopeAdapter, es256CredentialTenantVaultId: options.es256CredentialTenantVaultId };
  const asyncJobPayloadProtection = new KmsService(cryptographyService, tenantManager, kmsOptions);
  kmsService = config.nodeEnv === 'demo' ? new DemoKmsService(asyncJobPayloadProtection) : asyncJobPayloadProtection;
  console.log(`[GW-API] Using ${config.nodeEnv === 'demo' ? 'DemoKmsService (with real key generation)' : 'KmsService'}.`);
  if (options.initializeKms !== false) {
    await kmsService.init();
  }

  return { vaultRepository, patientDeviceRecords, storageAdapter, cryptographyService, logger, tenantManager, kmsService, asyncJobPayloadProtection, infrastructureReplayProtectionStore, walletIssuerSigner };
}
