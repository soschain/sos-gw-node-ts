/** Drives in-portal appointment reminders independently of the telephone provider. */
export class AppointmentReminderWorker {
  private timer?: ReturnType<typeof setInterval>;
  private active?: Promise<void>;

  constructor(private readonly options: Readonly<{
    listTenantVaultIds: () => Promise<readonly string[]>;
    runDueForTenant: (vaultId: string) => Promise<number>;
    reportError: (error: unknown) => void;
    intervalMs: number;
  }>) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => { void this.tick(); }, this.options.intervalMs);
    this.timer.unref();
    void this.tick();
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
    await this.active;
  }

  private tick(): Promise<void> {
    if (this.active) return this.active;
    this.active = this.processTenants()
      .catch(error => { this.options.reportError(error); })
      .finally(() => { this.active = undefined; });
    return this.active;
  }

  private async processTenants(): Promise<void> {
    const tenants = await this.options.listTenantVaultIds();
    for (const vaultId of tenants) {
      if (!this.timer) break;
      try {
        await this.options.runDueForTenant(vaultId);
      } catch (error) {
        this.options.reportError(error);
      }
    }
  }
}
