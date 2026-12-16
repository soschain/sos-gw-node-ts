// Flow contract: the managed appointment reminder worker polls all registered tenants, isolates tenant failures and drains an in-flight poll before shutdown.
import { afterEach, beforeEach, expect, it, jest } from '@jest/globals';
import { AppointmentReminderWorker } from '../../../services/AppointmentReminderWorker';

beforeEach(() => { jest.useFakeTimers(); });
afterEach(() => { jest.useRealTimers(); });

it('keeps polling other tenants after a failure and stops the interval when shut down', async () => {
  const failure = new Error('temporary tenant failure');
  const reportError = jest.fn();
  const runDueForTenant = jest.fn(async (vaultId: string) => {
    if (vaultId === 'unavailable') throw failure;
    return 1;
  });
  const worker = new AppointmentReminderWorker({
    intervalMs: 30_000, reportError, runDueForTenant,
    listTenantVaultIds: async () => ['unavailable', 'collection-centre'],
  });
  worker.start();
  try {
    await jest.advanceTimersByTimeAsync(0);
    expect(runDueForTenant.mock.calls).toEqual([['unavailable'], ['collection-centre']]);
    expect(reportError).toHaveBeenCalledWith(failure);
    await jest.advanceTimersByTimeAsync(30_000);
    expect(runDueForTenant).toHaveBeenCalledTimes(4);
  } finally {
    await worker.stop();
  }
  await jest.advanceTimersByTimeAsync(60_000);
  expect(runDueForTenant).toHaveBeenCalledTimes(4);
});

it('allows one in-flight poll and drains it before stopping', async () => {
  let resolveTenant: (() => void) | undefined;
  const runDueForTenant = jest.fn(async () => {
    await new Promise<void>(resolve => { resolveTenant = resolve; });
    return 0;
  });
  const worker = new AppointmentReminderWorker({
    intervalMs: 30_000, reportError: jest.fn(), runDueForTenant,
    listTenantVaultIds: async () => ['collection-centre'],
  });
  worker.start();
  await jest.advanceTimersByTimeAsync(90_000);
  expect(runDueForTenant).toHaveBeenCalledTimes(1);
  const stopped = worker.stop();
  resolveTenant?.();
  await stopped;
  await jest.advanceTimersByTimeAsync(30_000);
  expect(runDueForTenant).toHaveBeenCalledTimes(1);
});
