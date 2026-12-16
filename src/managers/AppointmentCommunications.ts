import { createHash } from 'node:crypto';
import { CommunicationCategoryCodes, CommunicationClaim } from 'fhir-data-utils-ts';
import { buildCommunicationParticipantIndexAttributes } from 'fhir-data-utils-ts/communication-participant-search';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildSubjectCommunicationGroupReference } from 'sos-data-utils-ts/subject-communication-group';
import type { IVaultRepository, VaultDocumentTransaction } from '../database/repositories/vault/vault.repository';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { normalizeCommunicationStorageClaims, readCommunicationStorageClaims } from '../utils/communication-storage-claims';

export type AppointmentCommunicationRecord = { id: string } & Record<string, string>;

const messages = {
  requested: 'Appointment requested',
  offered: 'Appointment proposal',
  moved: 'Appointment time changed',
  booked: 'Appointment booked',
  declined: 'Appointment proposal declined',
  cancelled: 'Appointment cancelled',
  arrived: 'Arrival recorded',
  fulfilled: 'Appointment completed',
  attendance: 'Attendance confirmed',
  reminder: 'Appointment reminder',
} as const;

export type AppointmentCommunicationEvent = keyof typeof messages;
const channel = 'appointment-communication';

function section(appointmentId: string) {
  return `appointment-communications-${appointmentId}`;
}

export function appointmentNoticeAddress(appointmentId: string, revision: number, event: AppointmentCommunicationEvent, instance?: string) {
  return {
    sectionId: section(appointmentId),
    documentId: createHash('sha256').update(JSON.stringify([appointmentId, revision, event, ...(instance ? [instance] : [])])).digest('hex'),
  };
}

export class AppointmentCommunications {
  constructor(private readonly repository: IVaultRepository, private readonly kms: IKmsService) {}

  async write(tx: VaultDocumentTransaction<ConfidentialStorageDoc>, input: Readonly<{
    vaultId: string; appointmentId: string; revision: number; event: AppointmentCommunicationEvent;
    subject: string; organization: string; centre: boolean; sent: string; instance?: string;
  }>) {
    const { vaultId, appointmentId, revision, event, subject, organization, centre, sent } = input;
    const target = appointmentNoticeAddress(appointmentId, revision, event, input.instance);
    if (tx.read(target)) return;
    const sender = centre ? organization : subject;
    const recipient = centre ? subject : organization;
    const claims = normalizeCommunicationStorageClaims({
      [CommunicationClaim.Identifier]: target.documentId,
      [CommunicationClaim.Status]: 'completed',
      [CommunicationClaim.Subject]: subject,
      [CommunicationClaim.Sender]: sender,
      [CommunicationClaim.Recipient]: recipient,
      [CommunicationClaim.Sent]: sent,
      [CommunicationClaim.Category]: event === 'reminder'
        ? CommunicationCategoryCodes.Reminder.attributeValue : CommunicationCategoryCodes.Notification.attributeValue,
      [CommunicationClaim.ContentReference]: `Appointment/${appointmentId}`,
      [CommunicationClaim.NoteText]: messages[event],
      [CommunicationClaim.PartOf]: buildSubjectCommunicationGroupReference(subject),
    });
    const attributes = await this.kms.protectAttributesNameAndValue([
      ...buildCommunicationParticipantIndexAttributes({ subject, sender, recipients: recipient }).map(attribute => ({ ...attribute, type: 'string', unique: false })),
      { name: CommunicationClaim.Category, value: claims[CommunicationClaim.Category], type: 'string' },
    ], vaultId);
    tx.write(target, await this.kms.protectConfidentialData({
      id: target.documentId, sequence: 1, status: EntityLifecycleStatus.Active, contentType: 'CommMsgExtended',
      content: { claims }, indexed: { attributes }, audit: { channel, created: sent, updated: sent },
    }, vaultId));
  }

  async readForSubject(collection: string, vaultId: string, appointmentId: string, subject: string): Promise<AppointmentCommunicationRecord[]> {
    const sectionId = section(appointmentId);
    const records = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, sectionId);
    const [subjectIndex] = await this.kms.protectAttributesNameAndValue([{ name: CommunicationClaim.Subject, value: subject, type: 'string' }], vaultId);
    const matching = records.filter(record => record.status === EntityLifecycleStatus.Active && record.audit?.channel === channel
      && record.indexed?.attributes?.some(attribute => attribute.name === subjectIndex.name && attribute.value === subjectIndex.value));
    const data = await Promise.all(matching.map(async record => {
      const stored = await this.repository.get<ConfidentialStorageDoc>(collection, record.id, sectionId);
      if (stored?.status !== EntityLifecycleStatus.Active || stored.audit?.channel !== channel) return undefined;
      const claims = readCommunicationStorageClaims(await this.kms.unprotectConfidentialData(stored, vaultId));
      if (claims[CommunicationClaim.Subject] !== subject || claims[CommunicationClaim.ContentReference] !== `Appointment/${appointmentId}`
        || claims[CommunicationClaim.Identifier] !== record.id) return undefined;
      return { id: record.id, ...claims };
    }));
    return data.filter((record): record is AppointmentCommunicationRecord => record !== undefined);
  }
}
