// Flow contract: 1. Write a pending job through a Firestore client. 2. Write its result.
// 3. Reconstruct the store and KMS from the same wrapped keys. 4. Poll using a fresh client.
// Authorization and persistence invariants: raw records contain no job data, each envelope is
// bound to its polling record, and a moved or expired record cannot return a response.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import test from 'node:test';
import { Firestore } from '@google-cloud/firestore';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { AsyncResponseStoreFirestore } from '../../build/adapters/async-response-store.firestore.js';
import { AdapterCryptoSdkNode } from '../../build/gdc-backend-utils-node/adapters/node/crypto.js';
import { KmsService } from '../../build/services/KmsService.js';
import { InMemoryEnvelopeAdapter } from '../../build/services/kms-envelope-adapter.js';
import { InMemoryWrappedKeyRepository } from '../../build/services/wrapped-key-repository.js';

test('persists authenticated polling ciphertext in Firestore across store reconstruction', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^(127\.0\.0\.1|localhost):\d+$/u);
  const projectId = 'demo-sos-async-response';
  const writerDb = new Firestore({ projectId });
  const readerDb = new Firestore({ projectId });
  const wrappedKeyRepository = new InMemoryWrappedKeyRepository();
  const newKms = () => new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), {}, {
    wrappedKeyRepository, envelopeAdapter: new InMemoryEnvelopeAdapter(),
  });
  const writerKms = newKms();
  const readerKms = newKms();
  let now = new Date();
  const options = { collectionName: `test-async-responses-${randomUUID()}`, ttlSeconds: 60, now: () => now };
  const collection = readerDb.collection(options.collectionName);
  t.after(async () => {
    writerKms.destroy();
    readerKms.destroy();
    await readerDb.recursiveDelete(collection);
    await Promise.all([writerDb.terminate(), readerDb.terminate()]);
  });
  const threadId = randomUUID();
  const rawDocument = collection.doc(createHash('sha256').update(threadId).digest('base64url'));
  await writerKms.init();
  const writer = new AsyncResponseStoreFirestore(writerDb, { ...options, protection: writerKms });
  await writer.set(threadId, { status: 'PENDING', vaultId: 'synthetic-vault' });
  const result = { status: 'COMPLETED', vaultId: 'synthetic-vault', result: { id: 'synthetic-poll-result' } };
  await writer.set(threadId, result);
  const persisted = (await rawDocument.get()).data();
  assert.ok(persisted.sealedJob);
  assert.doesNotMatch(JSON.stringify(persisted), /synthetic-vault|synthetic-poll-result/);
  await readerKms.init();
  const reader = new AsyncResponseStoreFirestore(readerDb, { ...options, protection: readerKms });
  assert.deepEqual(await reader.get(threadId), result);
  const foreignThread = randomUUID();
  await collection.doc(createHash('sha256').update(foreignThread).digest('base64url')).set(persisted);
  await assert.rejects(reader.get(foreignThread), /does not match its storage record/);
  now = new Date(now.getTime() + 60_000);
  assert.equal(await reader.get(threadId), undefined);
});
