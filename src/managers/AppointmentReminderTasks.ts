import { createHash } from 'node:crypto';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { TaskArtifactSchema, TaskIntent, TaskStatus } from 'sos-data-utils-ts/task-artifact-schema';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository, VaultDocumentAddress, VaultDocumentTransaction } from '../database/repositories/vault/vault.repository';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { flatClaimsToIndexedAttributes, normalizeGovernedFlatClaims, readClaimsOnlyContent, type FlatClaims } from '../utils/fhir-flat-claims';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';

const sectionId = 'appointment-reminder-tasks';
const channel = 'appointment-reminder';
const allowed = new Set([...TaskArtifactSchema.requiredClaims, ...TaskArtifactSchema.optionalClaims]);
const indexed = new Set([TaskClaim.Identifier, TaskClaim.Focus, TaskClaim.For, TaskClaim.Status, TaskClaim.ScheduledAt]);

// The portal reminder cadence also applies to the managed booking runtime.
const reminderLeadMinutes = [30 * 24 * 60, 7 * 24 * 60, 24 * 60, 60] as const;

export function appointmentReminderAddresses(appointmentId: string, revision: number) {
  return reminderLeadMinutes.map(leadMinutes => ({
    leadMinutes,
    address: { sectionId, documentId: createHash('sha256').update(JSON.stringify([appointmentId, revision, leadMinutes])).digest('hex') },
  }));
}

export class AppointmentReminderTasks {
  constructor(private readonly repository: IVaultRepository, private readonly kms: IKmsService) {}

  async schedule(tx: VaultDocumentTransaction<ConfidentialStorageDoc>, input: Readonly<{
    vaultId: string; appointmentId: string; revision: number; subject: string; organization: string; start: number; now: number;
  }>) {
    const { vaultId, appointmentId, revision, subject, organization, start, now } = input;
    const created = new Date(now).toISOString();
    for (const { leadMinutes, address } of appointmentReminderAddresses(appointmentId, revision)) {
      const due = start - leadMinutes * 60_000;
      if (!(due > now) || tx.read(address)) continue;
      await this.write(tx, address, vaultId, {
        [TaskClaim.Identifier]: [address.documentId],
        [TaskClaim.Status]: [TaskStatus.Requested],
        [TaskClaim.Intent]: [TaskIntent.Order],
        [TaskClaim.Focus]: [`Appointment/${appointmentId}`],
        [TaskClaim.For]: [subject],
        [TaskClaim.Requester]: [organization],
        [TaskClaim.AuthoredOn]: [created],
        [TaskClaim.ScheduledAt]: [new Date(due).toISOString()],
      });
    }
  }

  async cancel(tx: VaultDocumentTransaction<ConfidentialStorageDoc>, vaultId: string, appointmentId: string, revision: number) {
    for (const { address } of appointmentReminderAddresses(appointmentId, revision)) {
      const task = await this.readActive(tx.read(address), vaultId);
      if (task) await this.finish(tx, address, vaultId, task.claims, TaskStatus.Cancelled);
    }
  }

  async listDue(collection: string, vaultId: string, now: number) {
    const records = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, sectionId);
    const due = [];
    for (const record of records) {
      if (record.status !== EntityLifecycleStatus.Active || record.audit?.channel !== channel) continue;
      const task = await this.readActive(await this.repository.get<ConfidentialStorageDoc>(collection, record.id, sectionId), vaultId);
      if (task && task.scheduled <= now) due.push(task);
    }
    return due.sort((left, right) => left.scheduled - right.scheduled).slice(0, 100);
  }

  async readActive(record: ConfidentialStorageDoc | undefined, vaultId: string) {
    if (record?.status !== EntityLifecycleStatus.Active || record.audit?.channel !== channel) return undefined;
    const raw = readClaimsOnlyContent(await this.kms.unprotectConfidentialData(record, vaultId));
    const claims = this.normalize(raw);
    const focus = claims[TaskClaim.Focus]?.[0];
    const scheduled = Date.parse(claims[TaskClaim.ScheduledAt]?.[0] ?? '');
    if (claims[TaskClaim.Status]?.join() !== TaskStatus.Requested || claims[TaskClaim.Identifier]?.join() !== record.id
      || claims[TaskClaim.Focus]?.length !== 1 || !/^Appointment\/[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(focus ?? '')
      || claims[TaskClaim.ScheduledAt]?.length !== 1 || !Number.isFinite(scheduled)) {
      throw new ManagerError('Invalid stored appointment reminder task.', IssueType.Invalid);
    }
    return { address: { sectionId, documentId: record.id }, appointmentId: focus.slice('Appointment/'.length), claims, scheduled };
  }

  async finish(tx: VaultDocumentTransaction<ConfidentialStorageDoc>, address: VaultDocumentAddress, vaultId: string, claims: FlatClaims,
    status: typeof TaskStatus.Completed | typeof TaskStatus.Cancelled) {
    return this.write(tx, address, vaultId, { ...claims, [TaskClaim.Status]: [status] }, EntityLifecycleStatus.Inactive);
  }

  private normalize(raw: unknown) {
    const claims = normalizeGovernedFlatClaims(raw, allowed, 'Task');
    if (TaskArtifactSchema.requiredClaims.some(key => claims[key]?.length !== 1)) {
      throw new ManagerError('Missing required appointment reminder task claims.', IssueType.Invalid);
    }
    return claims;
  }

  private async write(tx: VaultDocumentTransaction<ConfidentialStorageDoc>, address: VaultDocumentAddress, vaultId: string, input: FlatClaims,
    status = EntityLifecycleStatus.Active) {
    const claims = this.normalize(input);
    const attributes = await this.kms.protectAttributesNameAndValue(flatClaimsToIndexedAttributes(claims, indexed, TaskClaim.Identifier)
      .map(attribute => ({ ...attribute, type: 'string' })), vaultId);
    tx.write(address, await this.kms.protectConfidentialData({
      id: address.documentId, sequence: (tx.read(address)?.sequence ?? 0) + 1, status,
      content: { claims }, indexed: { attributes }, audit: { channel },
    }, vaultId));
  }
}
