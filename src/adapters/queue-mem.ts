import { asyncResponseStoreId } from '../services/async-job-submission';
import { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { getTenantVaultId } from '../utils/tenant';
import { IAsyncResponseStore, StoredJob } from './async-response-store.mem';
import { QueueAdapter } from './queue';
import { Worker } from '../worker'

import { MemoryJobCipher, type SealedMemoryJob } from './memory-job-cipher';

/**
 * An in-memory implementation of the QueueAdapter.
 * It follows the Adapter pattern: its only job is to manage a queue of jobs in memory.
 * It is "dumb" and knows nothing about how to process the jobs. It delegates that
 * responsibility to an injected Worker instance.
 *
 * This design allows for easily swapping this implementation with a more robust one
 * like RabbitMQ or Redis (e.g., BullMQ) without changing any other part of the system.
 */
export class QueueAdapterMem implements QueueAdapter {
  private readonly queue: { name: string; thid?: string; sealed: SealedMemoryJob; priority: number }[] = [];
  private readonly cipher = new MemoryJobCipher();
  private activeJobs = 0;
  private responseStore: IAsyncResponseStore;
  private worker: Worker;
  private intervalId: NodeJS.Timeout | null = null;

  constructor(responseStore: IAsyncResponseStore, worker: Worker) {
    this.responseStore = responseStore;
    this.worker = worker;
    this.startWorker();
  }



  /**
   * Adds a job to the in-memory queue.
   */
  async addJob(jobName: string, request: JobRequest, priority = 10): Promise<void> {
    const thid = asyncResponseStoreId(request);
    const sealed = this.cipher.seal(request, JSON.stringify([jobName, thid]));
    this.queue.push({ name: jobName, thid, sealed, priority });
    // Sort by priority (lower value = higher priority)
    this.queue.sort((a, b) => a.priority - b.priority);
  }

  /**
   * The core processing loop. It pulls a job from the queue and passes it to the Worker.
   */
  private async processQueue(): Promise<void> {
    if (this.queue.length > 0) {
      const job = this.queue.shift();
      if (job) {
        const { name, thid, sealed } = job;
        if (!thid) {
          console.error(`Job ${job.name} is missing a 'thid'. Skipping.`);
          return;
        }
        this.activeJobs += 1;
        try {
          // Delegate to the worker, which now returns the final, encrypted JWE string.
          const request = this.cipher.open<JobRequest>(sealed, JSON.stringify([name, thid]));
          const encryptedResult = await this.worker.process(name, request);
          
          // CRITICAL ARCHITECTURE: The vaultId MUST be persisted in the stored job.
          // It is constructed here from the job's tenantId (alternateName) and sector,
          // because this is the last point before the result is stored for polling.
          const vaultId = request.tenantId === 'host'
            ? 'host'
            : getTenantVaultId(request.sector!, request.tenantId!);

          const finalResult: StoredJob = { 
            status: 'COMPLETED', 
            vaultId: vaultId, // Persist the vaultId
            result: encryptedResult,
            contentType: request.contentType, // Persist the original content type
          };
          await this.responseStore.set(thid, finalResult);
        } catch {
          console.error('[QueueAdapterMem] Failed to process an asynchronous job.');
          const finalResult: StoredJob = { status: 'FAILED', result: JSON.stringify({ error: 'Gateway operation failed.' }) };
          await this.responseStore.set(thid, finalResult);
        } finally {
          this.activeJobs -= 1;
        }
      }
    }
  }

  /**
   * Starts a simple interval to process the queue periodically.
   * In a real system, this would be a more robust consumer process.
   */
  private startWorker(): void {
    this.intervalId = setInterval(() => {
      void this.processQueue().catch(() => console.error('[QueueAdapterMem] Failed to persist an asynchronous response.'));
    }, 50);
  }

  public getUsage(): { pending: number; active: number } {
    return { pending: this.queue.length, active: this.activeJobs };
  }

  /**
   * Stops the worker's processing loop. Essential for graceful shutdowns in tests.
   */
  public stop(): void {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }
  
  /**
   * FOR TESTING ONLY: Resolves after queued jobs, active workers and response writes finish.
   * This is crucial for synchronous testing of asynchronous operations.
   */
  public async waitForEmptyQueue(): Promise<void> {
    return new Promise(resolve => {
      const checkQueue = () => {
        if (this.queue.length === 0 && this.activeJobs === 0) {
          resolve();
        } else {
          setTimeout(checkQueue, 50); // Check again after a short delay
        }
      };
      checkQueue();
    });
  }  
}
