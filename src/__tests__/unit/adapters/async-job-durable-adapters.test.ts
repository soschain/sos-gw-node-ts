// Flow contract: a durable async request is published once, processed by a pull subscriber,
// persisted as authenticated ciphertext before acknowledgement, and remains pollable through a different process instance.
// The memory fallback protects jobs up to the worker boundary and protects the stored response. Both queues preserve the wire thread while they store a protected reply under its scoped polling key.

import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { KmsService } from '../../../services/KmsService';
import { InMemoryEnvelopeAdapter } from '../../../services/kms-envelope-adapter';
import { InMemoryWrappedKeyRepository } from '../../../services/wrapped-key-repository';
import { EventEmitter } from 'node:events';
import { createServer } from 'node:net';
import { PubSub } from '@google-cloud/pubsub';
import { AsyncResponseStoreFirestore } from '../../../adapters/async-response-store.firestore';
import { QueueAdapterGcpPubSub } from '../../../adapters/queue-gcp-pubsub';
import { enqueueAsyncJob } from '../../../services/async-job-submission';
import { buildAsyncJobInfrastructure } from '../../../bootstrap/build-async-job-infrastructure';
import { AsyncJobPayloadObjectStorageGcs } from '../../../adapters/async-job-payload-store.gcs';
import { AsyncJobPayloadStoreEncrypted } from '../../../adapters/async-job-payload-store';
import { QueueAdapterMem } from '../../../adapters/queue-mem';
import { startQueueMetricsServer } from '../../../services/queue-operational-metrics';

class FirestoreDocumentFake {
  public value: Record<string, unknown> | undefined;

  async get() {
    return { exists: this.value !== undefined, data: () => this.value };
  }

  async set(value: Record<string, unknown>) {
    this.value = value;
  }

  async delete() {
    this.value = undefined;
  }
}

class FirestoreFake {
  readonly documents = new Map<string, FirestoreDocumentFake>();

  collection(collectionName: string) {
    return {
      doc: (documentId: string) => {
        const path = `${collectionName}/${documentId}`;
        const existing = this.documents.get(path);
        if (existing) return existing;
        const created = new FirestoreDocumentFake();
        this.documents.set(path, created);
        return created;
      },
    };
  }
}

async function createQueueTestKms(wrappedKeyRepository = new InMemoryWrappedKeyRepository()) {
  const kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), {} as any,
    { wrappedKeyRepository, envelopeAdapter: new InMemoryEnvelopeAdapter() });
  await kms.init();
  return kms;
}

class SubscriptionFake extends EventEmitter {
  async close(): Promise<void> {}
}

describe('async queue startup selection', () => {
  function setup() {
    const subscription = new SubscriptionFake();
    const testPermissions = jest.fn(async (permission: string) => [{ [permission]: true }]);
    const client = {
      topic: jest.fn(() => ({ iam: { testPermissions } })),
      subscription: jest.fn(() => Object.assign(subscription, { iam: { testPermissions } })),
      close: jest.fn(async () => undefined),
    };
    const env = {
      NETWORK_MODE: 'test-network',
      QUEUE_STARTUP_FALLBACK: 'mem',
      GCP_PUBSUB_TOPIC: 'gw-jobs',
      GCP_PUBSUB_SUBSCRIPTION: 'gw-jobs-worker',
      GCP_PUBSUB_JOB_BUCKET: 'private-job-bucket',
    };
    const worker = { process: jest.fn().mockResolvedValue('encrypted-result') };
    const params = {
      queueProvider: 'gcp-pubsub',
      responseStoreProvider: 'firestore',
      worker: worker as any,
      payloadProtection: {} as any,
      env,
      firestoreFactory: () => new FirestoreFake(),
      pubSubFactory: jest.fn(async () => client),
    };
    return { client, env, params, subscription, testPermissions, worker };
  }

  it('starts only Pub/Sub when publishing and consuming are available', async () => {
    const { params, subscription, testPermissions } = setup();
    const runtime = await buildAsyncJobInfrastructure(params);
    const { queueAdapter } = runtime;
    try {
      expect(queueAdapter).toBeInstanceOf(QueueAdapterGcpPubSub);
      expect(runtime).toHaveProperty('queueStartup', { primary: 'gcp-pubsub', secondary: 'mem', active: 'gcp-pubsub', outcome: 'primary' });
      expect(testPermissions).toHaveBeenCalledWith('pubsub.topics.publish', expect.any(Object));
      expect(testPermissions).toHaveBeenCalledWith('pubsub.subscriptions.consume', expect.any(Object));
      expect(subscription.listenerCount('message')).toBe(1);
    } finally {
      queueAdapter.stop();
    }
  });

  it('uses memory for an unavailable primary and persists the completed job in the existing store', async () => {
    const { client, params, subscription, testPermissions, worker } = setup();
    // gRPC UNAVAILABLE is the provider failure under test.
    testPermissions.mockRejectedValueOnce(Object.assign(new Error('service unavailable'), { code: 14 }));
    const kms = await createQueueTestKms();
    const runtime = await buildAsyncJobInfrastructure({ ...params, payloadProtection: kms });
    const { queueAdapter, asyncResponseStore } = runtime;
    try {
      expect(queueAdapter).toBeInstanceOf(QueueAdapterMem);
      expect(runtime).toHaveProperty('queueStartup', { primary: 'gcp-pubsub', secondary: 'mem', active: 'mem', outcome: 'primary-unavailable' });
      expect(subscription.listenerCount('message')).toBe(0);
      expect(client.close).toHaveBeenCalledTimes(1);
      const thid = 'thread-queue-startup';
      const request = { tenantId: 'host', content: { thid } } as any;
      await queueAdapter.addJob('host:Organization:_status', request);
      expect(queueAdapter).toHaveProperty('getUsage', expect.any(Function));
      expect((queueAdapter as any).getUsage()).toEqual({ pending: 1, active: 0 });
      await (queueAdapter as QueueAdapterMem).waitForEmptyQueue();
      expect((queueAdapter as any).getUsage()).toEqual({ pending: 0, active: 0 });
      expect(worker.process).toHaveBeenCalledTimes(1);
      await expect(asyncResponseStore.get(thid)).resolves.toMatchObject({ status: 'COMPLETED', result: 'encrypted-result' });
    } finally {
      queueAdapter.stop();
      kms.destroy();
    }
  });

  it('rejects missing Pub/Sub permissions without starting either consumer', async () => {
    const { params, subscription, testPermissions } = setup();
    testPermissions
      .mockResolvedValueOnce([{ 'pubsub.topics.publish': false }])
      .mockRejectedValueOnce(Object.assign(new Error('service unavailable'), { code: 14 }));
    const result = await buildAsyncJobInfrastructure(params).then(value => {
      value.queueAdapter.stop();
      return value;
    }, error => error);
    expect(result).toEqual(expect.objectContaining({ message: expect.stringContaining('pubsub.topics.publish') }));
    expect(subscription.listenerCount('message')).toBe(0);
  });

  it('uses memory when the real Pub/Sub client cannot establish a local connection', async () => {
    const server = createServer(socket => socket.destroy());
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    try {
      if (!address || typeof address === 'string') throw new Error('The probe did not bind TCP.');
      const { params } = setup();
      const { queueAdapter } = await buildAsyncJobInfrastructure({
        ...params,
        pubSubFactory: () => new PubSub({ apiEndpoint: `127.0.0.1:${address.port}`, projectId: 'queue-startup-test' }),
      });
      try {
        expect(queueAdapter).toBeInstanceOf(QueueAdapterMem);
      } finally {
        queueAdapter.stop();
      }
    } finally {
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
  });

  it('rejects memory fallback for Network before contacting Pub/Sub', async () => {
    const { env, params } = setup();
    env.NETWORK_MODE = 'network';
    const result = await buildAsyncJobInfrastructure(params).then(value => {
      value.queueAdapter.stop();
      return value;
    }, error => error);
    expect(result).toEqual(expect.objectContaining({ message: expect.stringContaining('QUEUE_STARTUP_FALLBACK') }));
    expect(params.pubSubFactory).not.toHaveBeenCalled();
  });

  it('keeps existing Pub/Sub startup behavior when fallback is disabled', async () => {
    const { env, params, testPermissions } = setup();
    env.QUEUE_STARTUP_FALLBACK = '';
    const { queueAdapter } = await buildAsyncJobInfrastructure(params);
    try {
      expect(queueAdapter).toBeInstanceOf(QueueAdapterGcpPubSub);
      expect(testPermissions).not.toHaveBeenCalled();
    } finally {
      queueAdapter.stop();
    }
  });

  it('exposes queue startup and process usage only to an authenticated scraper', async () => {
    const { params, testPermissions } = setup();
    testPermissions.mockRejectedValueOnce(Object.assign(new Error('service unavailable'), { code: 14 }));
    const { queueAdapter, queueStartup } = await buildAsyncJobInfrastructure(params);
    const token = 'synthetic-queue-metrics-scrape-token';
    const server = await startQueueMetricsServer({ port: 0, token, startup: queueStartup, queue: queueAdapter });
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Metrics listener did not bind TCP.');
      const url = `http://127.0.0.1:${address.port}/metrics`;
      expect((await fetch(url)).status).toBe(401);
      const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
      expect(response.status).toBe(200);
      const metrics = await response.text();
      expect(metrics).toContain('sos_gateway_queue_startup_info{primary="gcp-pubsub",secondary="mem",active="mem",outcome="primary-unavailable"} 1');
      expect(metrics).toContain('sos_gateway_queue_memory_jobs{state="pending"} 0');
      expect(metrics).toMatch(/sos_gateway_process_resident_memory_bytes [1-9][0-9]*/);
      expect(metrics).not.toContain(token);
    } finally {
      queueAdapter.stop();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
  });
});

describe('durable async job adapters', () => {
  it.each(['GCS', 'independent object storage'])('protects jobs written to %s', async (provider) => {
    const objects = new Map<string, Buffer>();
    const remove = (reference: string) => objects.delete(reference);
    const storage = { bucket: () => ({ file: (name: string) => ({
      save: async (value: Buffer) => { objects.set(name, value); },
      download: async () => [objects.get(name)],
      delete: async () => { remove(name); },
    }) }) };
    const objectStore = provider === 'GCS'
      ? new AsyncJobPayloadObjectStorageGcs('private-job-bucket', storage as any)
      : {
          write: async (reference: string, bytes: Buffer) => { objects.set(reference, bytes); },
          read: async (reference: string) => objects.get(reference)!,
          delete: async (reference: string) => { remove(reference); },
        };
    const wrappedKeyRepository = new InMemoryWrappedKeyRepository();
    const writer = await createQueueTestKms(wrappedKeyRepository);
    const reader = await createQueueTestKms(wrappedKeyRepository);
    try {
      const store = new AsyncJobPayloadStoreEncrypted('private-job-bucket', writer, objectStore, 'async-jobs/vet');
      const restartedStore = new AsyncJobPayloadStoreEncrypted('private-job-bucket', reader, objectStore, 'async-jobs/vet');
      const payload = { job: 'synthetic confidential content' };
      const reference = await store.put(payload);
      expect(objects.get(reference)?.toString()).not.toContain(payload.job);
      await expect(restartedStore.get(reference)).resolves.toEqual(payload);

      const anotherReference = await store.put(payload);
      const ciphertext = objects.get(reference)!;
      objects.set(anotherReference, ciphertext);
      await expect(restartedStore.get(anotherReference)).rejects.toThrow();
      objects.set(reference, Buffer.from(JSON.stringify(payload)));
      await expect(restartedStore.get(reference)).rejects.toThrow();

      await store.delete(reference);
      expect(objects.has(reference)).toBe(false);
      await expect(store.get('../foreign-object')).rejects.toThrow('Invalid async job payload reference');
    } finally {
      writer.destroy();
      reader.destroy();
    }
  });

  it('persists PENDING before publish and removes it when publishing fails', async () => {
    const events: string[] = [];
    const responseStore = {
      get: jest.fn(),
      set: jest.fn(async () => { events.push('pending'); }),
      delete: jest.fn(async () => { events.push('deleted'); }),
    };
    const queue = {
      addJob: jest.fn(async () => {
        events.push('publish');
        throw new Error('pubsub unavailable');
      }),
    };

    await expect(enqueueAsyncJob({
      responseStore: responseStore as any,
      queueAdapter: queue,
      thid: 'thread-submit',
      jobName: 'host:Organization:_status',
      request: { content: { thid: 'thread-submit' } } as any,
      pending: { status: 'PENDING', vaultId: 'host' },
    })).rejects.toThrow('pubsub unavailable');

    expect(events).toEqual(['pending', 'publish', 'deleted']);
  });

  it('rejects Pub/Sub startup unless polling state is also durable', async () => {
    await expect(buildAsyncJobInfrastructure({
      queueProvider: 'gcp-pubsub',
      responseStoreProvider: 'mem',
      worker: {} as any,
      env: {
        GCP_PUBSUB_TOPIC: 'gw-jobs',
        GCP_PUBSUB_SUBSCRIPTION: 'gw-jobs-worker',
      },
      firestoreFactory: jest.fn() as any,
      pubSubFactory: jest.fn() as any,
    })).rejects.toThrow('ASYNC_RESPONSE_STORE_PROVIDER=firestore');
  });

  it.each([undefined, 'scoped-memory-reply'])('preserves the sealed memory job and its polling key %s', async responseStoreId => {
    const responseStore = { set: jest.fn(), get: jest.fn(), delete: jest.fn() };
    const worker = { process: jest.fn().mockResolvedValue('encrypted-result') };
    const queue = new QueueAdapterMem(responseStore, worker as any);
    queue.stop();
    const request = { tenantId: 'host', responseStoreId, content: { thid: 'memory-thread', body: 'synthetic confidential request', bytes: Buffer.from([1, 2]) } };
    await queue.addJob('example', request as any);
    const memory = queue as unknown as { queue: unknown[]; processQueue(): Promise<void> };
    expect(JSON.stringify(memory.queue)).not.toContain(request.content.body);
    await memory.processQueue();
    expect(worker.process).toHaveBeenCalledWith('example', request);
    expect(responseStore.set).toHaveBeenCalledWith(responseStoreId ?? 'memory-thread', expect.objectContaining({ status: 'COMPLETED' }));
  });

  it('seals a Firestore result for a restarted process and rejects an envelope moved to another thread', async () => {
    const firestore = new FirestoreFake();
    const wrappedKeyRepository = new InMemoryWrappedKeyRepository();
    const writer = await createQueueTestKms(wrappedKeyRepository);
    const reader = await createQueueTestKms(wrappedKeyRepository);
    let now = new Date('2026-01-01T00:00:00Z');
    const options = { collectionName: 'gw_async_responses', ttlSeconds: 3600, now: () => now };
    try {
      const firstProcess = new AsyncResponseStoreFirestore(firestore, { ...options, protection: writer });
      const secondProcess = new AsyncResponseStoreFirestore(firestore, { ...options, protection: reader });
      const result = { status: 'FAILED', vaultId: 'fixture-tenant', result: 'synthetic confidential response' } as const;
      await firstProcess.set('thread/one', result);
      await expect(secondProcess.get('thread/one')).resolves.toEqual(result);
      const [first] = firestore.documents.values();
      expect(first.value?.expiresAt).toBeInstanceOf(Date);
      expect(JSON.stringify(first.value)).not.toMatch(/fixture-tenant|synthetic confidential response/);
      expect([...firestore.documents.keys()][0]).not.toContain('thread/one');
      await firstProcess.set('thread/two', { status: 'PENDING' });
      const [, second] = firestore.documents.values();
      second.value = first.value;
      await expect(secondProcess.get('thread/two')).rejects.toThrow();
      // Records created by the earlier deployment remain pollable until TTL.
      second.value = { job: result, expiresAt: first.value?.expiresAt };
      await expect(secondProcess.get('thread/two')).resolves.toEqual(result);
      second.value = { ...second.value, sealedJob: null };
      await expect(secondProcess.get('thread/two')).rejects.toThrow();
      now = new Date('2026-01-01T01:00:00Z');
      await expect(secondProcess.get('thread/one')).resolves.toBeUndefined();
    } finally {
      writer.destroy();
      reader.destroy();
    }
  });

  it.each([undefined, 'scoped-durable-reply'])('acknowledges only after the response is durable under polling key %s', async responseStoreId => {
    const subscription = new SubscriptionFake();
    const publishMessage = jest.fn().mockResolvedValue('message-1');
    const client = {
      topic: jest.fn(() => ({ publishMessage })),
      subscription: jest.fn(() => subscription),
    };
    const events: string[] = [];
    const responseStore = {
      get: jest.fn(),
      set: jest.fn(async () => { events.push('persisted'); }),
      delete: jest.fn(),
    };
    const worker = {
      process: jest.fn(async () => {
        events.push('processed');
        return 'encrypted-result';
      }),
    };
    const payloads = new Map<string, unknown>();
    const payloadStore = {
      put: jest.fn(async (value: unknown) => {
        payloads.set('payload-1', value);
        return 'payload-1';
      }),
      get: jest.fn(async (reference: string) => payloads.get(reference)),
      delete: jest.fn(async (reference: string) => { payloads.delete(reference); }),
    };
    const adapter = new QueueAdapterGcpPubSub(responseStore as any, worker as any, {
      client: client as any,
      topicName: 'gw-jobs',
      subscriptionName: 'gw-jobs-worker',
      payloadStore: payloadStore as any,
    });
    const request = {
      tenantId: 'host',
      sector: 'animal-care',
      contentType: 'application/didcomm-encrypted+json',
      content: { thid: 'thread-1' },
      responseStoreId,
    } as any;

    await adapter.addJob('host:Organization:_status', request, 3);
    expect(payloadStore.put).toHaveBeenCalledWith({
      schemaVersion: 1,
      jobName: 'host:Organization:_status',
      priority: 3,
      request,
    });
    const publishedPointer = JSON.parse(publishMessage.mock.calls[0][0].data.toString('utf8'));
    expect(publishedPointer).toEqual({ schemaVersion: 1, payloadRef: 'payload-1' });

    const ack = jest.fn();
    const ackWithResponse = jest.fn(async () => { events.push('acked'); });
    const nack = jest.fn();
    subscription.emit('message', {
      data: publishMessage.mock.calls[0][0].data,
      ack,
      ackWithResponse,
      nack,
    });
    await new Promise((resolve) => setImmediate(resolve));

    expect(worker.process).toHaveBeenCalledWith('host:Organization:_status', request);
    expect(responseStore.set).toHaveBeenCalledWith(responseStoreId ?? 'thread-1', {
      status: 'COMPLETED',
      vaultId: 'host',
      result: 'encrypted-result',
      contentType: 'application/didcomm-encrypted+json',
    });
    expect(events).toEqual(['processed', 'persisted', 'acked']);
    expect(ack).not.toHaveBeenCalled();
    expect(ackWithResponse).toHaveBeenCalledTimes(1);
    expect(nack).not.toHaveBeenCalled();
    expect(payloadStore.get).toHaveBeenCalledWith('payload-1');
    expect(payloadStore.delete).toHaveBeenCalledWith('payload-1');
    await adapter.close();
  });

  it('nacks a valid job when its completed response cannot be persisted', async () => {
    const subscription = new SubscriptionFake();
    const client = {
      topic: jest.fn(() => ({ publishMessage: jest.fn().mockResolvedValue('message-1') })),
      subscription: jest.fn(() => subscription),
    };
    const responseStore = {
      get: jest.fn(),
      set: jest.fn().mockRejectedValue(new Error('firestore unavailable')),
      delete: jest.fn(),
    };
    const worker = { process: jest.fn().mockResolvedValue('encrypted-result') };
    const payloadStore = {
      put: jest.fn(),
      get: jest.fn().mockResolvedValue({
        schemaVersion: 1,
        jobName: 'host:Organization:_status',
        priority: 10,
        request: { tenantId: 'host', sector: 'animal-care', content: { thid: 'thread-2' } },
      }),
      delete: jest.fn(),
    };
    const adapter = new QueueAdapterGcpPubSub(responseStore as any, worker as any, {
      client: client as any,
      topicName: 'gw-jobs',
      subscriptionName: 'gw-jobs-worker',
      payloadStore: payloadStore as any,
    });
    const ack = jest.fn();
    const nack = jest.fn();

    subscription.emit('message', {
      data: Buffer.from(JSON.stringify({ schemaVersion: 1, payloadRef: 'payload-2' })),
      ack,
      nack,
    });
    await new Promise((resolve) => setImmediate(resolve));

    expect(ack).not.toHaveBeenCalled();
    expect(nack).toHaveBeenCalledTimes(1);
    await adapter.close();
  });
});
