import { createHash } from 'node:crypto';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { AsyncJobPayloadProtection } from './async-job-payload-store';
import type { IAsyncResponseStore, StoredJob } from './async-response-store.mem';

type FirestoreDocument = {
  get(): Promise<{ exists: boolean; data(): Record<string, any> | undefined }>;
  set(value: Record<string, unknown>): Promise<unknown>;
  delete(): Promise<unknown>;
};

type FirestoreLike = {
  collection(name: string): { doc(id: string): FirestoreDocument };
};

const RESPONSE_FORMAT = 'async-response/v1';

type ProtectedResponse = {
  format: typeof RESPONSE_FORMAT;
  reference: string;
  expiresAtMs: number;
  job: StoredJob;
};

export interface AsyncResponseStoreFirestoreOptions {
  protection: AsyncJobPayloadProtection;
  collectionName?: string;
  ttlSeconds?: number;
  now?: () => Date;
}

/**
 * Durable polling-state store shared by every GW replica.
 *
 * Firestore TTL can remove expired records asynchronously using `expiresAt`;
 * reads also reject expired records immediately so TTL cleanup latency never
 * exposes stale responses.
 */
export class AsyncResponseStoreFirestore implements IAsyncResponseStore {
  private readonly collectionName: string;
  private readonly ttlSeconds: number;
  private readonly now: () => Date;
  private readonly protection: AsyncJobPayloadProtection;

  constructor(
    private readonly firestore: FirestoreLike,
    options: AsyncResponseStoreFirestoreOptions,
  ) {
    this.protection = options.protection;
    this.collectionName = options.collectionName || 'gw_async_responses';
    this.ttlSeconds = Math.max(60, Math.floor(options.ttlSeconds || 86400));
    this.now = options.now || (() => new Date());
  }

  private documentId(thid: string): string {
    return createHash('sha256').update(thid, 'utf8').digest('base64url');
  }

  async get(thid: string): Promise<StoredJob | undefined> {
    const id = this.documentId(thid);
    const document = this.firestore.collection(this.collectionName).doc(id);
    const snapshot = await document.get();
    if (!snapshot.exists) return undefined;

    const persisted = snapshot.data();
    const expiresAtValue = persisted?.expiresAt;
    const expiresAt = expiresAtValue instanceof Date
      ? expiresAtValue
      : typeof expiresAtValue?.toDate === 'function'
        ? expiresAtValue.toDate()
        : undefined;
    if (!expiresAt || expiresAt.getTime() <= this.now().getTime()) {
      return undefined;
    }
    // Existing, unexpired polling records retain their original representation until TTL.
    if (!persisted || !Object.hasOwn(persisted, 'sealedJob')) return persisted?.job as StoredJob | undefined;
    const jwe = persisted.sealedJob as ConfidentialStorageDoc['jwe'];
    if (!jwe || typeof jwe !== 'object') throw new Error('Invalid encrypted asynchronous response.');
    const reference = `${this.collectionName}/${id}`;
    const content = await this.protection.unprotectConfidentialData<ProtectedResponse>(
      { id: reference, status: 'active', sequence: 1, jwe }, 'host',
    );
    if (content?.format !== RESPONSE_FORMAT || content.reference !== reference || content.expiresAtMs !== expiresAt.getTime()) {
      throw new Error('Encrypted asynchronous response does not match its storage record.');
    }
    return content.job;
  }

  async set(thid: string, value: StoredJob): Promise<void> {
    const id = this.documentId(thid);
    const reference = `${this.collectionName}/${id}`;
    const now = this.now();
    const expiresAtMs = now.getTime() + this.ttlSeconds * 1000;
    const content: ProtectedResponse = { format: RESPONSE_FORMAT, reference, expiresAtMs, job: value };
    const { jwe } = await this.protection.protectConfidentialData({ id: reference, status: 'active', sequence: 1, content }, 'host');
    if (!jwe || typeof jwe !== 'object') throw new Error('Asynchronous response encryption returned no ciphertext.');
    await this.firestore.collection(this.collectionName).doc(id).set({
      sealedJob: jwe,
      updatedAt: now,
      expiresAt: new Date(expiresAtMs),
    });
  }

  async delete(thid: string): Promise<void> {
    await this.firestore.collection(this.collectionName).doc(this.documentId(thid)).delete();
  }
}
