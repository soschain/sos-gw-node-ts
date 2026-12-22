import { createHash } from 'node:crypto';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { IAsyncResponseStore, StoredJob } from '../adapters/async-response-store.mem';
import type { QueueAdapter } from '../adapters/queue';

type AsyncQueuedRequest = JobRequest & Readonly<{ responseStoreId?: string }>;

/** The thread in the signed response remains the original wire value. */
export function asyncResponseStoreId(request: AsyncQueuedRequest): string | undefined {
  return request.responseStoreId ?? request.content?.thid;
}

/** Binds the donor reply receipt to the submitting route and verified bearer. */
export function appointmentReplyResponseId(pollPath: string, authorization: string, thid: string): string {
  return createHash('sha256').update(JSON.stringify(['appointment-reply', pollPath, authorization, thid])).digest('base64url');
}

/** Binds registered EHR results to the submitting bearer and Communication route. */
export function ehrSummaryResponseId(pollPath: string, authorization: string, thid: string): string {
  return createHash('sha256').update(JSON.stringify(['ehr-summary', pollPath, authorization, thid])).digest('base64url');
}

/** Qualifies a response that requires a fresh emergency-consent check when polled. */
export function emergencySummaryResponseId(pollPath: string, authorization: string, thid: string): string {
  return createHash('sha256').update(JSON.stringify(['emergency-summary', pollPath, authorization, thid])).digest('base64url');
}

export async function enqueueAsyncJob(params: {
  responseStore: IAsyncResponseStore;
  queueAdapter: QueueAdapter;
  thid: string;
  jobName: string;
  request: JobRequest;
  priority?: number;
  responseStoreId?: string;
  pending: StoredJob;
}): Promise<void> {
  const responseId = params.responseStoreId ?? params.thid;
  const { responseStoreId: _untrustedResponseId, ...request } = params.request as AsyncQueuedRequest;
  const queuedRequest: AsyncQueuedRequest = params.responseStoreId ? { ...request, responseStoreId: params.responseStoreId } : request;
  await params.responseStore.set(responseId, params.pending);
  try {
    if (params.priority === undefined) {
      await params.queueAdapter.addJob(params.jobName, queuedRequest);
    } else {
      await params.queueAdapter.addJob(params.jobName, queuedRequest, params.priority);
    }
  } catch (error) {
    await params.responseStore.delete(responseId);
    throw error;
  }
}
