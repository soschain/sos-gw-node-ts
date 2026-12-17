import { getGatewayFirestore } from '../utils/firebase';
import { status as grpcStatus } from '@grpc/grpc-js';
import type { PubSub } from '@google-cloud/pubsub';
import type { Worker } from '../worker';
import type { IAsyncResponseStore } from '../adapters/async-response-store.mem';
import { AsyncResponseStoreMem } from '../adapters/async-response-store.mem';
import { AsyncResponseStoreFirestore } from '../adapters/async-response-store.firestore';
import type { QueueAdapter } from '../adapters/queue';
import { QueueAdapterMem } from '../adapters/queue-mem';
import { QueueAdapterGcpPubSub } from '../adapters/queue-gcp-pubsub';
import { AsyncJobPayloadObjectStorageGcs } from '../adapters/async-job-payload-store.gcs';
import { AsyncJobPayloadStoreEncrypted, type AsyncJobPayloadProtection } from '../adapters/async-job-payload-store';

type Environment = Record<string, string | undefined>;
type QueueAdapterRuntime = QueueAdapter & { stop(): void };
export type QueueStartup = {
  primary: string;
  secondary: string;
  active: string;
  outcome: 'primary' | 'primary-unavailable';
};
type QueueAdapterCandidate = {
  name: string;
  prepare(): Promise<(() => QueueAdapterRuntime) | undefined>;
};

async function startQueue(candidates: QueueAdapterCandidate[]): Promise<{ queueAdapter: QueueAdapterRuntime; active: string }> {
  for (const candidate of candidates) {
    const start = await candidate.prepare();
    if (start) return { queueAdapter: start(), active: candidate.name };
    console.warn(`[async-queue] ${candidate.name} unavailable at startup. Trying the configured fallback.`);
  }
  throw new Error('No configured async queue provider is available.');
}

function isTemporaryPubSubError(error: unknown): boolean {
  const code = (error as { code?: number | string } | null)?.code;
  return code === grpcStatus.UNAVAILABLE || code === grpcStatus.DEADLINE_EXCEEDED
    || ['EAI_AGAIN', 'ETIMEDOUT', 'ECONNREFUSED', 'ECONNRESET', 'ENETUNREACH'].includes(String(code));
}

async function probePubSub(client: PubSub, topicName: string, subscriptionName: string): Promise<boolean> {
  const publish = 'pubsub.topics.publish';
  const consume = 'pubsub.subscriptions.consume';
  const options = { timeout: 3000, retry: null };
  const checks = await Promise.allSettled([
    client.topic(topicName).iam.testPermissions(publish, options),
    client.subscription(subscriptionName).iam.testPermissions(consume, options),
  ]);

  for (const [index, permission] of [publish, consume].entries()) {
    const check = checks[index];
    if (check.status === 'rejected') {
      if (!isTemporaryPubSubError(check.reason)) throw check.reason;
    } else if (check.value[0][permission] !== true) {
      throw new Error(`Pub/Sub startup requires ${permission} on the configured resource.`);
    }
  }
  return checks.every(check => check.status === 'fulfilled');
}

export async function buildAsyncJobInfrastructure(params: {
  queueProvider: string;
  responseStoreProvider?: string;
  worker: Worker;
  payloadProtection?: AsyncJobPayloadProtection;
  env?: Environment;
  firestoreFactory?: () => any;
  pubSubFactory?: (projectId?: string) => Promise<any> | any;
}): Promise<{ asyncResponseStore: IAsyncResponseStore; queueAdapter: QueueAdapterRuntime; queueStartup: QueueStartup }> {
  const env = params.env || process.env;
  const queueProvider = String(params.queueProvider || 'mem').trim().toLowerCase();
  const fallbackProvider = String(env.QUEUE_STARTUP_FALLBACK || '').trim().toLowerCase();
  const responseStoreProvider = String(params.responseStoreProvider || env.ASYNC_RESPONSE_STORE_PROVIDER || 'mem')
    .trim()
    .toLowerCase();

  if (!['mem', 'firestore'].includes(responseStoreProvider)) {
    throw new Error(`Unsupported ASYNC_RESPONSE_STORE_PROVIDER=${responseStoreProvider}. Use mem or firestore.`);
  }
  if (!['mem', 'gcp-pubsub'].includes(queueProvider)) {
    throw new Error(`Unsupported QUEUE_PROVIDER=${queueProvider}. Use mem or gcp-pubsub.`);
  }
  if (fallbackProvider && (
    queueProvider !== 'gcp-pubsub' || fallbackProvider !== 'mem'
    || !['test', 'local-network', 'test-network'].includes(String(env.NETWORK_MODE || '').trim().toLowerCase())
    || String(env.DEPLOYMENT_ENV || '').trim().toLowerCase() === 'production'
  )) {
    throw new Error('QUEUE_STARTUP_FALLBACK=mem requires gcp-pubsub and an explicit test, local-network or test-network mode outside production.');
  }
  if (queueProvider === 'gcp-pubsub' && responseStoreProvider !== 'firestore') {
    throw new Error('QUEUE_PROVIDER=gcp-pubsub requires ASYNC_RESPONSE_STORE_PROVIDER=firestore.');
  }

  const { payloadProtection } = params;
  let asyncResponseStore: IAsyncResponseStore;
  if (responseStoreProvider === 'firestore') {
    if (!payloadProtection) throw new Error('ASYNC_RESPONSE_STORE_PROVIDER=firestore requires encrypted response storage.');
    const firestore = params.firestoreFactory ? params.firestoreFactory() : getGatewayFirestore(env);
    asyncResponseStore = new AsyncResponseStoreFirestore(firestore, {
      protection: payloadProtection,
      collectionName: env.ASYNC_RESPONSE_FIRESTORE_COLLECTION || 'gw_async_responses',
      ttlSeconds: Number(env.ASYNC_RESPONSE_TTL_SECONDS || 86400),
    });
  } else {
    asyncResponseStore = new AsyncResponseStoreMem();
  }

  if (queueProvider === 'mem') {
    return {
      asyncResponseStore,
      queueAdapter: new QueueAdapterMem(asyncResponseStore, params.worker),
      queueStartup: { primary: queueProvider, secondary: '', active: queueProvider, outcome: 'primary' },
    };
  }

  if (!payloadProtection) throw new Error('QUEUE_PROVIDER=gcp-pubsub requires encrypted payload storage.');

  const topicName = String(env.GCP_PUBSUB_TOPIC || '').trim();
  const subscriptionName = String(env.GCP_PUBSUB_SUBSCRIPTION || '').trim();
  if (!topicName || !subscriptionName) {
    throw new Error('QUEUE_PROVIDER=gcp-pubsub requires GCP_PUBSUB_TOPIC and GCP_PUBSUB_SUBSCRIPTION.');
  }
  const projectId = String(env.GCP_PUBSUB_PROJECT_ID || env.GOOGLE_CLOUD_PROJECT || env.GCLOUD_PROJECT || '').trim() || undefined;
  const jobBucket = String(env.GCP_PUBSUB_JOB_BUCKET || env.GCS_BUCKET_NAME || '').trim();
  if (!jobBucket) {
    throw new Error('QUEUE_PROVIDER=gcp-pubsub requires GCP_PUBSUB_JOB_BUCKET or GCS_BUCKET_NAME.');
  }
  const candidates: QueueAdapterCandidate[] = [{
    name: queueProvider,
    async prepare() {
      let client: PubSub | undefined;
      let selected = false;
      try {
        const preparedClient: PubSub = params.pubSubFactory
          ? await params.pubSubFactory(projectId)
          : new (await import('@google-cloud/pubsub')).PubSub(projectId ? { projectId } : undefined);
        client = preparedClient;
        if (fallbackProvider && !await probePubSub(preparedClient, topicName, subscriptionName)) return undefined;

        selected = true;
        return () => new QueueAdapterGcpPubSub(asyncResponseStore, params.worker, {
          client: preparedClient,
          topicName,
          subscriptionName,
          payloadStore: new AsyncJobPayloadStoreEncrypted(
            jobBucket,
            payloadProtection,
            new AsyncJobPayloadObjectStorageGcs(jobBucket),
            env.GCP_PUBSUB_JOB_PREFIX || 'async-jobs',
          ),
          maxOutstandingMessages: Number(env.GCP_PUBSUB_MAX_OUTSTANDING_MESSAGES || 10),
        });
      } catch (error) {
        if (fallbackProvider && isTemporaryPubSubError(error)) return undefined;
        throw error;
      } finally {
        if (!selected) await client?.close();
      }
    },
  }];
  if (fallbackProvider) {
    candidates.push({ name: fallbackProvider, prepare: async () => () => new QueueAdapterMem(asyncResponseStore, params.worker) });
  }
  const { queueAdapter, active } = await startQueue(candidates);
  return {
    asyncResponseStore,
    queueAdapter,
    queueStartup: {
      primary: queueProvider,
      secondary: fallbackProvider,
      active,
      outcome: active === queueProvider ? 'primary' : 'primary-unavailable',
    },
  };
}
