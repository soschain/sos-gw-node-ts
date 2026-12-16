import { createHash } from 'node:crypto';
import {
  BookingCapacityEffects, BookingSlotStatuses, BookingStatuses, canRescheduleBooking,
  getBookingDecisionPolicy, matchesBookingHold, planBookingDecision, type BookingDecision, type BookingStatus,
} from 'antifraud-data-utils-ts/booking-transitions';
import { AppointmentClaim as Appointment, HealthcareServiceClaim as Service, ScheduleClaim as Schedule, SlotClaim as Slot, TaskClaim } from 'fhir-data-utils-ts/claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { AppointmentResponseStatuses, AppointmentStatuses, buildAppointmentResponseResource, normalizeSchedulingFlatClaimsResource, SlotStatuses, type SchedulingResourceType } from 'sos-data-utils-ts/scheduling';
import {
  ClaimsDirectoryOrganizationSchemaorg as Department, ClaimsDirectoryServiceSchemaorg as CatalogService,
  ClaimsPlaceSchemaorg as Place, normalizeDirectoryFlatClaimsResource,
} from 'sos-data-utils-ts/place-service-directory';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository, VaultDocumentAddress, VaultDocumentTransaction } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from './ITenantsManager';
import { getIndividualSectionId } from '../utils/individual-sections';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { flatClaimsToIndexedAttributes, normalizeGovernedFlatClaims, readClaimsOnlyContent, type FlatClaims } from '../utils/fhir-flat-claims';

import { TaskStatus } from 'sos-data-utils-ts/task-artifact-schema';
import { AppointmentReminderTasks, appointmentReminderAddresses } from './AppointmentReminderTasks';
import { AppointmentCommunications, appointmentNoticeAddress, type AppointmentCommunicationEvent } from './AppointmentCommunications';

export type AppointmentReservationSelection = Readonly<{
  appointmentId: string;
  slotReference: string;
  scheduleReference: string;
  locationReference: string;
  departmentReference?: string;
  replacement?: Readonly<{ previousSlotReference: string; expectedRevision: number }>;
}>;

/** Resolved by the host from the registered subject, published service and current scheduling authority. */
export type AppointmentReservationAuthority = Readonly<{
  vaultId: string;
  organizationReference: string;
  serviceReference: string;
  subjectReference: string;
  requestedBy: 'centre' | 'subject';
  recipientVaultId?: string;
  publication?: Readonly<{ issuerDid: string; jurisdiction: string }>;
}>;

type AppointmentDecision = typeof AppointmentResponseStatuses.Accepted | typeof AppointmentResponseStatuses.Declined
  | typeof AppointmentStatuses.Cancelled | typeof AppointmentStatuses.Arrived | typeof AppointmentStatuses.Fulfilled;

const appointmentDecisions = {
  [AppointmentResponseStatuses.Accepted]: { action: 'accept', event: 'booked' },
  [AppointmentResponseStatuses.Declined]: { action: 'decline', event: 'declined' },
  [AppointmentStatuses.Cancelled]: { action: 'cancel', event: 'cancelled' },
  [AppointmentStatuses.Arrived]: { action: 'arrive', event: 'arrived' },
  [AppointmentStatuses.Fulfilled]: { action: 'complete', event: 'fulfilled' },
} as const satisfies Record<AppointmentDecision, Readonly<{ action: BookingDecision; event: AppointmentCommunicationEvent }>>;

const appointmentStatusByBookingStatus = {
  [BookingStatuses.Requested]: AppointmentStatuses.Proposed,
  [BookingStatuses.Offered]: AppointmentStatuses.Pending,
  [BookingStatuses.Confirmed]: AppointmentStatuses.Booked,
  [BookingStatuses.Arrived]: AppointmentStatuses.Arrived,
  [BookingStatuses.Completed]: AppointmentStatuses.Fulfilled,
  [BookingStatuses.Cancelled]: AppointmentStatuses.Cancelled,
} as const satisfies Record<BookingStatus, string>;

const bookingStatusByAppointmentStatus = new Map<string, BookingStatus>(
  Object.entries(appointmentStatusByBookingStatus).map(([booking, appointment]) => [appointment, booking as BookingStatus] as const),
);

function readBookingStatus(claims: FlatClaims): BookingStatus | undefined {
  return bookingStatusByAppointmentStatus.get(singleClaim(claims, Appointment.Status) ?? '');
}

export type AppointmentOfferReply<Response extends AppointmentDecision = AppointmentDecision> = Readonly<{
  appointmentId: string;
  slotReference: string;
  expectedRevision: number;
  response: Response;
}>;

export type AppointmentOfferReplyAuthority = Readonly<Pick<AppointmentReservationAuthority,
  'vaultId' | 'organizationReference' | 'subjectReference'>>;

export type AppointmentCentreReplyAuthority = Readonly<Pick<AppointmentOfferReplyAuthority,
  'vaultId' | 'organizationReference'> & { kind: 'centre' }>;

export type AppointmentAttendanceSelection = Readonly<Pick<AppointmentOfferReply, 'appointmentId' | 'slotReference' | 'expectedRevision'>>;

export type AppointmentReplacementLookup = Readonly<{ appointmentId: string; expectedRevision: number }>;
export type AppointmentReplacementAuthority = AppointmentOfferReplyAuthority
  & Readonly<{ publication: NonNullable<AppointmentReservationAuthority['publication']> }>;

export type AppointmentInboxAuthority = Readonly<Pick<AppointmentOfferReplyAuthority, 'vaultId' | 'subjectReference'>>;

type BookingCalendar = Readonly<{
  locationReference: string;
  serviceReference: string;
  departmentReference?: string;
}>;

export const APPOINTMENT_RESERVATION_CHANNEL = 'appointment-reservation';
export const APPOINTMENT_SLOT_RESERVATION_SECTION = 'appointment-slot-reservations';

const proposalResponseSection = 'appointment-proposal-responses';
const attendanceSection = 'appointment-attendance-responses';
const responseTimestamp = 'AppointmentResponse._lastUpdated';

const appointmentSubject = 'Appointment.subject';
const serviceClaims = new Set<string>(Object.values(Service));
const resourceId = /^[a-zA-Z0-9.-]{1,64}$/;

function address(sectionId: string, documentId: string): VaultDocumentAddress {
  if (!resourceId.test(documentId) || documentId === '.' || documentId === '..') {
    throw new ManagerError('Invalid scheduling resource identifier.', IssueType.Invalid);
  }
  return { sectionId, documentId };
}

function referencedAddress(sectionId: string, resourceType: string, reference: string): VaultDocumentAddress {
  const prefix = `${resourceType}/`;
  if (!reference.startsWith(prefix)) throw new ManagerError(`Expected a ${resourceType} reference.`, IssueType.Invalid);
  return address(sectionId, reference.slice(prefix.length));
}

function singleClaim(claims: FlatClaims, key: string): string | undefined {
  const values = claims[key];
  return values?.length === 1 ? values[0] : undefined;
}

function exact(claims: FlatClaims, key: string, value: string): boolean {
  return singleClaim(claims, key) === value;
}

/** Internal operation. The caller supplies authority after authenticating the scheduling actor and card. */
export class SchedulingAppointmentReservation {
  private readonly communications: AppointmentCommunications;
  private readonly reminders: AppointmentReminderTasks;

  constructor(
    private readonly repository: IVaultRepository,
    private readonly kms: IKmsService,
    private readonly tenants: Readonly<Pick<ITenantsManager, 'getCollectionName' | 'isTenantOperational'>
      & Partial<Pick<ITenantsManager, 'getTenantDid' | 'findTenantVaultIdByDid'>>>,
    private readonly now: () => number = Date.now,
  ) {
    this.communications = new AppointmentCommunications(repository, kms);
    this.reminders = new AppointmentReminderTasks(repository, kms);
  }

  async reserve(selection: AppointmentReservationSelection, authorize: () => Promise<AppointmentReservationAuthority | undefined>) {
    const authority = await authorize();
    if (!authority) throw new ManagerError('Verified scheduling authority is required.', IssueType.Forbidden);
    const { vaultId, subjectReference, organizationReference, serviceReference } = authority;
    const collectionName = await this.getOperationalCollection(vaultId);
    const { appointmentId, locationReference, slotReference, scheduleReference, replacement } = selection;
    const appointment = address('appointments', appointmentId);
    const slot = referencedAddress('slots', 'Slot', slotReference);
    const schedule = referencedAddress('schedules', 'Schedule', scheduleReference);
    const location = referencedAddress('locations', 'Location', locationReference);
    const service = referencedAddress('healthcare-services', 'HealthcareService', serviceReference);
    const hold = address(APPOINTMENT_SLOT_RESERVATION_SECTION, slot.documentId);
    const departmentReference = selection.departmentReference ?? organizationReference;
    const department = departmentReference !== organizationReference
      ? referencedAddress('organizations', 'Organization', departmentReference) : undefined;
    const listing = address('services', service.documentId);
    const place = address('places', location.documentId);
    const previousSlot = replacement && referencedAddress('slots', 'Slot', replacement.previousSlotReference);
    const previousHold = previousSlot && address(hold.sectionId, previousSlot.documentId);
    if (replacement && (!Number.isSafeInteger(replacement.expectedRevision) || replacement.expectedRevision < 1
      || replacement.previousSlotReference === slotReference)) {
      throw new ManagerError('Invalid appointment revision or replacement slot.', IssueType.Invalid);
    }

    if (authority.recipientVaultId && authority.publication) {
      // Persist the opaque reference before the centre commits. A rejected or interrupted
      // reservation leaves no visible offer because readback checks the centre's actual record.
      await this.recordRecipientOffer(appointmentId, authority.recipientVaultId, subjectReference,
        organizationReference, authority.publication.issuerDid);
    }

    const event = replacement ? 'moved' : authority.requestedBy === 'centre' ? 'offered' : 'requested';
    const noticeRevision = (replacement?.expectedRevision ?? 0) + 1;
    const notice = appointmentNoticeAddress(appointmentId, noticeRevision, event);
    const organization = authority.publication?.issuerDid ?? await this.tenants.getTenantDid?.(vaultId) ?? organizationReference;
    return this.repository.transactVaultDocuments(collectionName,
      [appointment, slot, hold, service, schedule, location, notice,
        ...(authority.publication ? [listing, place, ...(department ? [department] : [])] : []),
        ...(previousSlot && previousHold ? [previousSlot, previousHold] : []),
        ...(replacement ? appointmentReminderAddresses(appointmentId, replacement.expectedRevision).map(entry => entry.address) : [])],
      async (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) => {
        const [serviceData, scheduled, currentSlot] = await Promise.all([
          this.read(tx, service, 'HealthcareService', vaultId),
          this.read(tx, schedule, 'Schedule', vaultId),
          this.read(tx, slot, 'Slot', vaultId),
        ]);
        if (department && !authority.publication) throw new ManagerError('A verified department publication is required.', IssueType.Forbidden);
        let verifiedPlace = false;
        if (authority.publication) {
          const [publishedService, publishedPlace, publishedDepartment] = await Promise.all([
            this.readDirectory(tx, listing, 'Service', vaultId),
            this.readDirectory(tx, place, 'Place', vaultId),
            department ? this.readDirectory(tx, department, 'Organization', vaultId) : undefined,
          ]);
          if (!publicationMatches({ publishedService, publishedPlace, publishedDepartment, serviceData,
            publication: authority.publication, departmentReference, organizationReference, placeId: place.documentId })) {
            throw new ManagerError('The selected service and Place are not currently published by the organization.', IssueType.Forbidden);
          }
          verifiedPlace = true;
        }
        const locationData = await this.readBookingLocation(tx.read(location), vaultId, location.documentId, departmentReference, verifiedPlace);
        if (!locationData) throw new ManagerError('The selected Location record is unavailable.', IssueType.NotFound);
        if (!serviceLocationMatches(serviceData, locationData, locationReference, departmentReference, organizationReference)
          || !calendarMatches(scheduled, locationReference, serviceReference) || !exact(currentSlot, Slot.Schedule, scheduleReference)) {
          throw new ManagerError('The slot does not belong to the authorized active service schedule and location.', IssueType.Forbidden);
        }
        const start = currentSlot[Slot.Start]?.[0];
        const end = currentSlot[Slot.End]?.[0];
        if (currentSlot[Slot.Start]?.length !== 1 || currentSlot[Slot.End]?.length !== 1
          || !Number.isFinite(Date.parse(start)) || !Number.isFinite(Date.parse(end)) || Date.parse(start) >= Date.parse(end)) {
          throw new ManagerError('The slot does not have a valid start and end.', IssueType.Invalid);
        }
        const existing = tx.read(appointment);
        const currentClaims = existing && await this.read(tx, appointment, 'Appointment', vaultId);
        if (currentClaims && (!exact(currentClaims, appointmentSubject, subjectReference)
          || !exact(currentClaims, Appointment.Location, locationReference)
          || !currentClaims[Appointment.ParticipantActor]?.includes(organizationReference)
          || !currentClaims[Appointment.ParticipantActor]?.includes(serviceReference))) {
          throw new ManagerError('Appointment authority does not match the stored reservation.', IssueType.Forbidden);
        }
        const currentHold = tx.read(hold);
        const ownerClaims = currentHold?.status === EntityLifecycleStatus.Active
          ? await this.read(tx, hold, 'Appointment', vaultId) : undefined;
        if (existing && currentClaims && ownerClaims && exact(ownerClaims, Appointment.Identifier, appointmentId)
          && exact(currentClaims, Appointment.Slot, slotReference)
          && existing.sequence === (replacement ? replacement.expectedRevision + 1 : 1)) {
          return { appointment: buildAppointment(appointmentId, currentClaims), revision: existing.sequence, end };
        }
        if (replacement ? existing?.sequence !== replacement.expectedRevision : Boolean(existing)) {
          throw new ManagerError('Appointment reservation revision conflict.', IssueType.Conflict);
        }
        if (ownerClaims || !exact(currentSlot, Slot.Status, SlotStatuses.Free) || Date.parse(start) <= this.now()) {
          throw new ManagerError('Appointment slot is unavailable.', IssueType.Conflict);
        }
        if (replacement && previousSlot && previousHold) {
          const priorRecord = tx.read(previousHold);
          const priorClaims = await this.read(tx, previousHold, 'Appointment', vaultId);
          const oldSlot = await this.read(tx, previousSlot, 'Slot', vaultId);
          if (!currentClaims || !exact(currentClaims, Appointment.Slot, replacement.previousSlotReference)
            || priorRecord?.status !== EntityLifecycleStatus.Active || !exact(priorClaims, Appointment.Identifier, appointmentId)
            || !exact(priorClaims, Appointment.Slot, replacement.previousSlotReference)
            || ![SlotStatuses.BusyTentative, SlotStatuses.Busy].some(status => exact(oldSlot, Slot.Status, status))
            || !canRescheduleBooking(readBookingStatus(currentClaims))) {
            throw new ManagerError('The previous appointment slot cannot be released.', IssueType.Conflict);
          }
          await this.write(tx, previousSlot, 'Slot', { ...oldSlot, [Slot.Status]: [SlotStatuses.Free] }, vaultId);
          await this.write(tx, previousHold, 'Appointment', priorClaims, vaultId, EntityLifecycleStatus.Inactive);
          await this.reminders.cancel(tx, vaultId, appointmentId, replacement.expectedRevision);
        }
        const claims: FlatClaims = {
          ...currentClaims,
          [Appointment.Identifier]: [appointmentId],
          [Appointment.Status]: [authority.requestedBy === 'centre' ? AppointmentStatuses.Pending : AppointmentStatuses.Proposed],
          [Appointment.ParticipantActor]: [subjectReference, organizationReference, serviceReference],
          [appointmentSubject]: [subjectReference],
          [Appointment.Location]: [locationReference],
          [Appointment.Slot]: [slotReference],
          [Appointment.Date]: [start],
        };
        const revision = await this.write(tx, appointment, 'Appointment', claims, vaultId);
        await this.write(tx, slot, 'Slot', { ...currentSlot, [Slot.Status]: [SlotStatuses.BusyTentative] }, vaultId);
        await this.write(tx, hold, 'Appointment', { [Appointment.Identifier]: [appointmentId], [Appointment.Slot]: [slotReference] }, vaultId);
        await this.communications.write(tx, { vaultId, appointmentId, revision, event, subject: subjectReference,
          organization, centre: authority.requestedBy === 'centre', sent: new Date(this.now()).toISOString() });
        return { appointment: buildAppointment(appointmentId, claims), revision, end };
      },
    );
  }

  /** Applies a verified participant's decision and changes capacity in the same vault transaction. */
  async respondToOffer(input: AppointmentOfferReply,
    authorize: () => Promise<AppointmentOfferReplyAuthority | AppointmentCentreReplyAuthority | undefined>) {
    const authority = await authorize();
    if (!authority) throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
    const centre = 'kind' in authority && authority.kind === 'centre';
    const { vaultId, organizationReference } = authority;
    const { appointmentId, slotReference, expectedRevision, response } = input;
    const decision = typeof response === 'string' && Object.hasOwn(appointmentDecisions, response)
      ? appointmentDecisions[response] : undefined;
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1 || !decision) {
      throw new ManagerError('Invalid appointment offer reply.', IssueType.Invalid);
    }
    const policy = getBookingDecisionPolicy(centre ? 'provider' : 'recipient', decision.action);
    if (!policy) throw new ManagerError('Verified appointment decision authority is required for this decision.', IssueType.Forbidden);

    const collectionName = await this.getOperationalCollection(vaultId);
    const appointment = address('appointments', appointmentId);
    const slot = referencedAddress('slots', 'Slot', slotReference);
    const hold = address(APPOINTMENT_SLOT_RESERVATION_SECTION, slot.documentId);
    const participantStatus = !centre && (response === AppointmentResponseStatuses.Accepted || response === AppointmentResponseStatuses.Declined)
      ? response : undefined;
    const proposal = participantStatus ? proposalResponseAddress(appointmentId, slotReference, expectedRevision) : undefined;
    const { event } = decision;
    const commit = policy.capacity === BookingCapacityEffects.Commit;
    const release = policy.capacity === BookingCapacityEffects.Release;
    const notice = appointmentNoticeAddress(appointmentId, expectedRevision + 1, event);
    const competingNotice = event === 'declined' || event === 'cancelled'
      ? appointmentNoticeAddress(appointmentId, expectedRevision + 1, event === 'declined' ? 'cancelled' : 'declined')
      : undefined;
    const organization = await this.tenants.getTenantDid?.(vaultId) ?? organizationReference;
    const reminderTasks = appointmentReminderAddresses(appointmentId, commit ? expectedRevision + 1 : expectedRevision);
    const transactionAddresses = [appointment, slot, hold, notice, ...(proposal ? [proposal] : []),
      ...(competingNotice ? [competingNotice] : []), ...reminderTasks.map(entry => entry.address)];
    return this.repository.transactVaultDocuments(collectionName, transactionAddresses,
      async (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) => {
        const current = tx.read(appointment);
        if (current?.status !== EntityLifecycleStatus.Active || current.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) {
          throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
        }
        const claims = await this.read(tx, appointment, 'Appointment', vaultId);
        if (('subjectReference' in authority && !exact(claims, appointmentSubject, authority.subjectReference))
          || !claims[Appointment.ParticipantActor]?.includes(organizationReference)) {
          throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
        }

        const booking = {
          reference: appointmentId, slotReference: singleClaim(claims, Appointment.Slot),
          revision: current.sequence, status: readBookingStatus(claims),
        };
        const plan = planBookingDecision(booking, input, policy);
        if (plan.kind === 'replay') {
          if (competingNotice && tx.read(competingNotice)?.status === EntityLifecycleStatus.Active) {
            throw new ManagerError('Appointment offer revision conflict.', IssueType.Conflict);
          }
          const stored = proposal && tx.read(proposal);
          const proposalResponse = stored && participantStatus && await this.readProposalResponse(stored, claims, appointmentId, participantStatus, vaultId);
          return { appointment: buildAppointment(appointmentId, claims), revision: plan.revision,
            ...(proposalResponse && { proposalResponse }) };
        }
        if (plan.kind === 'conflict') {
          throw new ManagerError('Appointment offer revision conflict.', IssueType.Conflict);
        }

        const holdRecord = tx.read(hold);
        const held = await this.read(tx, hold, 'Appointment', vaultId);
        const currentSlot = await this.read(tx, slot, 'Slot', vaultId);
        const slotStatus = singleClaim(currentSlot, Slot.Status);
        const heldCapacity = slotStatus === SlotStatuses.Busy ? BookingSlotStatuses.Occupied
          : slotStatus === SlotStatuses.BusyTentative ? BookingSlotStatuses.Tentative : undefined;
        if (holdRecord?.status !== EntityLifecycleStatus.Active || !matchesBookingHold(booking, {
          bookingReference: singleClaim(held, Appointment.Identifier),
          slotReference: singleClaim(held, Appointment.Slot),
          status: heldCapacity,
        }, plan.expectedHoldStatus)) {
          throw new ManagerError('Appointment slot is no longer held for this offer.', IssueType.Conflict);
        }
        const start = Date.parse(currentSlot[Slot.Start]?.[0] ?? '');
        if (commit && (!Number.isFinite(start) || start <= this.now())) {
          throw new ManagerError('Appointment offer has expired.', IssueType.Conflict);
        }

        const updated = { ...claims, [Appointment.Status]: [appointmentStatusByBookingStatus[plan.status]] };
        const revision = await this.write(tx, appointment, 'Appointment', updated, vaultId);
        if (commit || release) {
          await this.write(tx, slot, 'Slot', { ...currentSlot, [Slot.Status]: [commit ? SlotStatuses.Busy : SlotStatuses.Free] }, vaultId);
        }
        if (release) await this.write(tx, hold, 'Appointment', held, vaultId, EntityLifecycleStatus.Inactive);
        const subject = claims[appointmentSubject]?.[0];
        const sent = new Date(this.now()).toISOString();
        let proposalResponse;
        if (proposal && participantStatus && subject) {
          const entry = buildAppointmentResponseResource({
            id: proposal.documentId, appointmentReference: `Appointment/${appointmentId}`,
            actorReference: subject, participantStatus, respondedAt: sent,
          });
          proposalResponse = normalizeSchedulingFlatClaimsResource({
            resourceType: 'AppointmentResponse', id: entry.id, meta: { claims: entry.meta.claims },
          });
          await this.write(tx, proposal, 'AppointmentResponse', proposalResponse.meta.claims, vaultId);
        }
        if (commit && subject) {
          await this.reminders.schedule(tx, { vaultId, appointmentId, revision, subject, organization, start, now: this.now() });
        } else {
          await this.reminders.cancel(tx, vaultId, appointmentId, expectedRevision);
        }
        if (subject) await this.communications.write(tx, { vaultId, appointmentId, revision, event, subject,
          organization, centre, sent });
        return { appointment: buildAppointment(appointmentId, updated), revision, ...(proposalResponse && { proposalResponse }) };
      },
    );
  }

  /** Reads the response for the exact current appointment revision after its caller authorizes the appointment. */
  async readCurrentProposalResponse(appointmentId: string, claims: FlatClaims, revision: number, collection: string, vaultId: string) {
    const slot = singleClaim(claims, Appointment.Slot);
    const status = singleClaim(claims, Appointment.Status);
    const decision = status === AppointmentStatuses.Booked ? AppointmentResponseStatuses.Accepted
      : status === AppointmentStatuses.Cancelled ? AppointmentResponseStatuses.Declined : undefined;
    if (!slot || !decision || revision < 2) return undefined;
    const proposal = proposalResponseAddress(appointmentId, slot, revision - 1);
    const stored = await this.repository.get<ConfidentialStorageDoc>(collection, proposal.documentId, proposal.sectionId);
    return stored && this.readProposalResponse(stored, claims, appointmentId, decision, vaultId);
  }

  private async readProposalResponse(stored: ConfidentialStorageDoc, appointment: FlatClaims, appointmentId: string, decision: string, vaultId: string) {
    if (stored.status !== EntityLifecycleStatus.Active || stored.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) return undefined;
    const claims = await this.readStoredClaims(stored, 'AppointmentResponse', vaultId);
    const subject = singleClaim(appointment, appointmentSubject);
    if (!subject || !exact(claims, 'AppointmentResponse.identifier', stored.id)
      || !exact(claims, 'AppointmentResponse.appointment', `Appointment/${appointmentId}`)
      || !exact(claims, 'AppointmentResponse.actor', subject) || !exact(claims, 'AppointmentResponse.part-status', decision)
      || !Number.isFinite(Date.parse(singleClaim(claims, responseTimestamp) ?? ''))) {
      throw new ManagerError('Invalid stored appointment proposal response.', IssueType.Invalid);
    }
    return normalizeSchedulingFlatClaimsResource({ resourceType: 'AppointmentResponse', id: stored.id, meta: { claims } });
  }

  /** Releases a due in-portal reminder only while the matching booking still holds its slot. */
  async runDueAppointmentReminders(vaultId: string): Promise<number> {
    if (!await this.tenants.isTenantOperational(vaultId)) return 0;
    const collection = await this.tenants.getCollectionName(vaultId);
    if (!collection) return 0;
    const organization = await this.tenants.getTenantDid?.(vaultId);
    if (!organization) return 0;
    const due = await this.reminders.listDue(collection, vaultId, this.now());
    let sent = 0;
    for (const reminder of due) {
      const { appointmentId } = reminder;
      const appointment = address('appointments', appointmentId);
      const observed = await this.repository.get<ConfidentialStorageDoc>(collection, appointmentId, appointment.sectionId);
      const claims = observed?.status === EntityLifecycleStatus.Active && observed.audit?.channel === APPOINTMENT_RESERVATION_CHANNEL
        ? await this.readStoredClaims(observed, 'Appointment', vaultId) : undefined;
      const slotReference = claims?.[Appointment.Slot]?.[0];
      const slot = slotReference ? referencedAddress('slots', 'Slot', slotReference) : undefined;
      const hold = slot ? address(APPOINTMENT_SLOT_RESERVATION_SECTION, slot.documentId) : undefined;
      const revision = observed?.sequence ?? 0;
      const notice = appointmentNoticeAddress(appointmentId, revision, 'reminder', reminder.address.documentId);
      const window = appointmentReminderAddresses(appointmentId, revision)
        .find(entry => entry.address.documentId === reminder.address.documentId);
      const delivered = await this.repository.transactVaultDocuments(collection,
        [appointment, reminder.address, notice, ...(slot && hold ? [slot, hold] : [])],
        async (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) => {
          const current = tx.read(appointment);
          if ((current?.sequence ?? 0) !== revision) return false;
          const task = await this.reminders.readActive(tx.read(reminder.address), vaultId);
          const now = this.now();
          if (!task || task.scheduled > now) return false;
          const subject = claims?.[appointmentSubject]?.[0];
          const canDeliver = current?.status === EntityLifecycleStatus.Active && claims && subject && slotReference && slot && hold && window
            && exact(claims, appointmentSubject, subject) && exact(claims, Appointment.Slot, slotReference)
            && exact(claims, Appointment.Status, AppointmentStatuses.Booked) && exact(task.claims, TaskClaim.For, subject);
          if (canDeliver && tx.read(hold)?.status === EntityLifecycleStatus.Active && tx.read(slot)?.status === EntityLifecycleStatus.Active) {
            const [held, slotClaims] = await Promise.all([
              this.read(tx, hold, 'Appointment', vaultId), this.read(tx, slot, 'Slot', vaultId),
            ]);
            const start = Date.parse(slotClaims[Slot.Start]?.[0] ?? '');
            if (start > now && task.scheduled === start - window.leadMinutes * 60_000
              && exact(slotClaims, Slot.Status, SlotStatuses.Busy) && exact(held, Appointment.Identifier, appointmentId)
              && exact(held, Appointment.Slot, slotReference)) {
              await this.communications.write(tx, { vaultId, appointmentId, revision, event: 'reminder', instance: reminder.address.documentId,
                subject, organization, centre: true, sent: new Date(now).toISOString() });
              await this.reminders.finish(tx, reminder.address, vaultId, task.claims, TaskStatus.Completed);
              return true;
            }
          }
          await this.reminders.finish(tx, reminder.address, vaultId, task.claims, TaskStatus.Cancelled);
          return false;
        });
      if (delivered) sent++;
    }
    return sent;
  }

  /** Records the donor's attendance response against the current booked slot without moving it. */
  async confirmAttendance(selection: AppointmentAttendanceSelection, authority: AppointmentOfferReplyAuthority) {
    const { vaultId, organizationReference, subjectReference } = authority;
    const { appointmentId, slotReference, expectedRevision } = selection;
    const collection = await this.getOperationalCollection(vaultId);
    const appointment = address('appointments', appointmentId);
    const slot = referencedAddress('slots', 'Slot', slotReference);
    const hold = address(APPOINTMENT_SLOT_RESERVATION_SECTION, slot.documentId);
    const observedHold = await this.repository.get<ConfidentialStorageDoc>(collection, hold.documentId, hold.sectionId);
    const holdSequence = observedHold?.sequence;
    const response = attendanceAddress(appointmentId, slotReference, holdSequence ?? 0);
    const notice = appointmentNoticeAddress(appointmentId, expectedRevision, 'attendance');
    const organization = await this.tenants.getTenantDid?.(vaultId) ?? organizationReference;
    return this.repository.transactVaultDocuments(collection, [appointment, slot, hold, response, notice],
      async (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) => {
        const current = tx.read(appointment);
        if (current?.status !== EntityLifecycleStatus.Active || current.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) {
          throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
        }
        const claims = await this.read(tx, appointment, 'Appointment', vaultId);
        if (!exact(claims, appointmentSubject, subjectReference) || !claims[Appointment.ParticipantActor]?.includes(organizationReference)) {
          throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
        }
        const currentHold = tx.read(hold);
        if (current.sequence !== expectedRevision || !exact(claims, Appointment.Slot, slotReference)
          || !exact(claims, Appointment.Status, AppointmentStatuses.Booked)
          || currentHold?.status !== EntityLifecycleStatus.Active || currentHold.sequence !== holdSequence) {
          throw new ManagerError('Appointment reservation revision conflict.', IssueType.Conflict);
        }
        const [held, slotClaims] = await Promise.all([
          this.read(tx, hold, 'Appointment', vaultId), this.read(tx, slot, 'Slot', vaultId),
        ]);
        if (!exact(held, Appointment.Identifier, appointmentId) || !exact(held, Appointment.Slot, slotReference)
          || !exact(slotClaims, Slot.Status, SlotStatuses.Busy)) {
          throw new ManagerError('Appointment reservation revision conflict.', IssueType.Conflict);
        }
        const previous = tx.read(response);
        if (previous?.status === EntityLifecycleStatus.Active) {
          return { resource: checkedAttendance(response.documentId, await this.read(tx, response, 'AppointmentResponse', vaultId),
            appointmentId, subjectReference), revision: current.sequence, slotReference };
        }
        if (!(Date.parse(slotClaims[Slot.Start]?.[0] ?? '') > this.now())) {
          throw new ManagerError('Appointment attendance confirmation has expired.', IssueType.Conflict);
        }
        const sent = new Date(this.now()).toISOString();
        const entry = buildAppointmentResponseResource({
          id: response.documentId, appointmentReference: `Appointment/${appointmentId}`, actorReference: subjectReference,
          participantStatus: AppointmentResponseStatuses.Accepted, respondedAt: sent,
        });
        const resource = normalizeSchedulingFlatClaimsResource({ resourceType: 'AppointmentResponse', id: entry.id, meta: { claims: entry.meta.claims } });
        await this.write(tx, response, 'AppointmentResponse', resource.meta.claims, vaultId);
        await this.communications.write(tx, { vaultId, appointmentId, revision: current.sequence, event: 'attendance',
          subject: subjectReference, organization, centre: false, sent });
        return { resource, revision: current.sequence, slotReference };
      },
    );
  }

  /** Reads the attendance marker for the booking's current hold generation. */
  async readAttendance(appointmentId: string, claims: FlatClaims, collection: string, vaultId: string) {
    const booked = exact(claims, Appointment.Status, AppointmentStatuses.Booked);
    const slotReference = claims[Appointment.Slot]?.[0];
    const subjectReference = claims[appointmentSubject]?.[0];
    if (!slotReference || !subjectReference || !exact(claims, Appointment.Slot, slotReference)
      || !exact(claims, appointmentSubject, subjectReference)
      || !(booked || [AppointmentStatuses.Arrived, AppointmentStatuses.Fulfilled].some(status => exact(claims, Appointment.Status, status)))) {
      return { canConfirmAttendance: false };
    }
    const slot = referencedAddress(APPOINTMENT_SLOT_RESERVATION_SECTION, 'Slot', slotReference);
    const hold = await this.repository.get<ConfidentialStorageDoc>(collection, slot.documentId, slot.sectionId);
    if (hold?.status !== EntityLifecycleStatus.Active) return { canConfirmAttendance: false };
    const held = await this.readStoredClaims(hold, 'Appointment', vaultId);
    if (!exact(held, Appointment.Identifier, appointmentId) || !exact(held, Appointment.Slot, slotReference)) {
      return { canConfirmAttendance: false };
    }
    const response = attendanceAddress(appointmentId, slotReference, hold.sequence);
    const stored = await this.repository.get<ConfidentialStorageDoc>(collection, response.documentId, response.sectionId);
    if (stored?.status !== EntityLifecycleStatus.Active) {
      return { canConfirmAttendance: booked && Date.parse(claims[Appointment.Date]?.[0] ?? '') > this.now() };
    }
    const resource = checkedAttendance(stored.id, await this.readStoredClaims(stored, 'AppointmentResponse', vaultId), appointmentId, subjectReference);
    return { canConfirmAttendance: false, attendanceConfirmedAt: resource.meta.claims[responseTimestamp][0] };
  }

  /** Lists future free times on the published calendar that owns the current reservation. */
  async listReplacementSlots(selection: AppointmentReplacementLookup, authority: AppointmentReplacementAuthority) {
    const { vaultId, organizationReference, subjectReference, publication } = authority;
    const collection = await this.getOperationalCollection(vaultId);
    const get = ({ documentId, sectionId }: VaultDocumentAddress) =>
      this.repository.get<ConfidentialStorageDoc>(collection, documentId, sectionId);
    const current = await get(address('appointments', selection.appointmentId));
    if (current?.status !== EntityLifecycleStatus.Active || current.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) {
      throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
    }
    const claims = await this.readStoredClaims(current, 'Appointment', vaultId);
    if (!exact(claims, appointmentSubject, subjectReference) || !claims[Appointment.ParticipantActor]?.includes(organizationReference)) {
      throw new ManagerError('Verified appointment recipient authority is required.', IssueType.Forbidden);
    }
    if (current.sequence !== selection.expectedRevision || !canRescheduleBooking(readBookingStatus(claims))) {
      throw new ManagerError('Appointment reservation revision conflict.', IssueType.Conflict);
    }

    const slotReference = claims[Appointment.Slot]?.[0] ?? '';
    const locationReference = claims[Appointment.Location]?.[0] ?? '';
    const services = claims[Appointment.ParticipantActor]?.filter(actor => actor.startsWith('HealthcareService/'));
    if (services?.length !== 1 || !exact(claims, Appointment.Slot, slotReference) || !exact(claims, Appointment.Location, locationReference)) {
      throw new ManagerError('Invalid appointment reservation selection.', IssueType.Invalid);
    }
    const [serviceReference] = services;
    const service = referencedAddress('healthcare-services', 'HealthcareService', serviceReference);
    const location = referencedAddress('locations', 'Location', locationReference);
    const [currentSlot, serviceRecord, locationRecord] = await Promise.all([
      get(referencedAddress('slots', 'Slot', slotReference)), get(service), get(location),
    ]);
    if (currentSlot?.status !== EntityLifecycleStatus.Active || serviceRecord?.status !== EntityLifecycleStatus.Active) return [];
    const [reservedSlot, serviceData] = await Promise.all([
      this.readStoredClaims(currentSlot, 'Slot', vaultId), this.readStoredClaims(serviceRecord, 'HealthcareService', vaultId),
    ]);
    const scheduleReference = reservedSlot[Slot.Schedule]?.[0] ?? '';
    const departmentReference = serviceData[Service.Organization]?.[0] ?? '';
    const department = departmentReference && departmentReference !== organizationReference
      ? referencedAddress('organizations', 'Organization', departmentReference) : undefined;
    if (!scheduleReference || !departmentReference || !exact(reservedSlot, Slot.Schedule, scheduleReference)) return [];

    const [scheduleRecord, publishedService, publishedPlace, publishedDepartment] = await Promise.all([
      get(referencedAddress('schedules', 'Schedule', scheduleReference)),
      this.readStoredDirectory(await get(address('services', service.documentId)), 'Service', vaultId),
      this.readStoredDirectory(await get(address('places', location.documentId)), 'Place', vaultId),
      department ? this.readStoredDirectory(await get(department), 'Organization', vaultId) : undefined,
    ]);
    if (scheduleRecord?.status !== EntityLifecycleStatus.Active
      || !calendarMatches(await this.readStoredClaims(scheduleRecord, 'Schedule', vaultId), locationReference, serviceReference)
      || !publicationMatches({ publishedService, publishedPlace, publishedDepartment, serviceData,
        publication, departmentReference, organizationReference, placeId: location.documentId })) return [];
    const locationData = await this.readBookingLocation(locationRecord, vaultId, location.documentId, departmentReference, true);
    if (!locationData || !serviceLocationMatches(serviceData, locationData, locationReference, departmentReference, organizationReference)) return [];

    return this.listFreeCalendarSlots(collection, vaultId, new Map([[scheduleReference, {
      locationReference, serviceReference, ...(department && { departmentReference }),
    }]]), currentSlot.id);
  }

  /** Projects only active directory services and their public places and bookable calendars. */
  async listPublishedBookingDirectory(
    authority: Pick<AppointmentReplacementAuthority, 'vaultId' | 'organizationReference' | 'publication'>,
    options: { offerCatalogOnly?: true } = {},
  ) {
    const { vaultId, organizationReference, publication } = authority;
    const collection = await this.getOperationalCollection(vaultId);
    const get = (section: string, id: string) => this.repository.get<ConfidentialStorageDoc>(collection, id, section);
    const activeClaims = async (record: ConfidentialStorageDoc | undefined, type: 'HealthcareService' | 'Schedule') =>
      record?.status === EntityLifecycleStatus.Active ? this.readStoredClaims(record, type, vaultId) : undefined;
    const directoryServices = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, 'services');
    const places = new Map<string, { resource: ReturnType<typeof normalizeDirectoryFlatClaimsResource> }>();
    const services = [];
    const bookable = new Map<string, BookingCalendar>();
    for (const record of directoryServices) {
      if (record.status !== EntityLifecycleStatus.Active) continue;
      const [publishedService, serviceData] = await Promise.all([
        get('services', record.id).then(service => this.readStoredDirectory(service, 'Service', vaultId)),
        get('healthcare-services', record.id).then(service => activeClaims(service, 'HealthcareService')),
      ]);
      if (!publishedService || !serviceData || !exact(serviceData, Service.Active, 'true')) continue;
      if (options.offerCatalogOnly && !exact(serviceData, Service.AppointmentRequired, 'true')) continue;
      const departmentReference = serviceData[Service.Organization]?.[0] ?? '';
      if (!departmentReference.startsWith('Organization/') || !exact(serviceData, Service.Organization, departmentReference)) continue;
      const department = departmentReference !== organizationReference
        ? referencedAddress('organizations', 'Organization', departmentReference) : undefined;
      const publishedDepartment = department ? await this.readStoredDirectory(
        await get(department.sectionId, department.documentId), 'Organization', vaultId,
      ) : undefined;
      const placeIds: string[] = [];
      const serviceReference = `HealthcareService/${record.id}`;
      for (const placeId of new Set(publishedService[CatalogService.placeIdentifier] ?? [])) {
        const locationReference = `Location/${placeId}`;
        const [publishedPlace, locationRecord] = await Promise.all([
          get('places', placeId).then(place => this.readStoredDirectory(place, 'Place', vaultId)),
          get('locations', placeId),
        ]);
        if (!publishedPlace || !publicationMatches({ publishedService, publishedPlace, publishedDepartment, serviceData,
          publication, departmentReference, organizationReference, placeId })) continue;
        const locationData = await this.readBookingLocation(locationRecord, vaultId, placeId, departmentReference, true);
        if (!locationData || !locationMatches(serviceData, locationData, locationReference, departmentReference, organizationReference)) continue;
        placeIds.push(placeId);
        places.set(placeId, { resource: normalizeDirectoryFlatClaimsResource({ resourceType: 'Place', id: placeId, meta: { claims: publishedPlace } }) });
        if (exact(serviceData, Service.AppointmentRequired, 'true')) {
          bookable.set(JSON.stringify([serviceReference, locationReference]), {
            locationReference, serviceReference, ...(department && { departmentReference }),
          });
        }
      }
      if (placeIds.length) services.push({ resource: normalizeDirectoryFlatClaimsResource({ resourceType: 'Service', id: record.id,
        meta: { claims: { ...publishedService, [CatalogService.placeIdentifier]: placeIds } } }) });
    }

    if (options.offerCatalogOnly) return [...places.values(), ...services];
    const calendars = new Map<string, BookingCalendar>();
    if (bookable.size) {
      const records = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, 'schedules');
      for (const record of records) {
        if (record.status !== EntityLifecycleStatus.Active) continue;
        const schedule = await activeClaims(await get('schedules', record.id), 'Schedule');
        const actors = schedule?.[Schedule.Actor] ?? [];
        const serviceReference = actors.filter(actor => actor.startsWith('HealthcareService/')).join();
        const locationReference = actors.filter(actor => actor.startsWith('Location/')).join();
        const calendar = bookable.get(JSON.stringify([serviceReference, locationReference]));
        if (schedule && calendar && calendarMatches(schedule, locationReference, serviceReference)) calendars.set(`Schedule/${record.id}`, calendar);
      }
    }
    const slots = await this.listFreeCalendarSlots(collection, vaultId, calendars);
    return [...places.values(), ...services, ...slots.map(({ resource, meta }) => ({
      resource, meta: { ...meta, organizationDid: publication.issuerDid },
    }))];
  }

  private async listFreeCalendarSlots(collection: string, vaultId: string, calendars: ReadonlyMap<string, BookingCalendar>, excludedId?: string) {
    if (!calendars.size) return [];
    const [statusFilter, ...scheduleFilters] = await this.kms.protectAttributesNameAndValue([
      { name: Slot.Status, value: SlotStatuses.Free, type: 'string' },
      ...[...calendars.keys()].map(value => ({ name: Slot.Schedule, value, type: 'string' as const })),
    ], vaultId);
    const indexedSchedules = new Set(scheduleFilters.map(filter => filter.value));
    const scheduleAttribute = scheduleFilters[0]?.name;
    const candidates = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, 'slots');
    const slots = [];
    const now = this.now();
    for (const candidate of candidates) {
      if (candidate.id === excludedId || candidate.status !== EntityLifecycleStatus.Active
        || !candidate.indexed?.attributes?.some(attribute => attribute.name === statusFilter.name && attribute.value === statusFilter.value)
        || !candidate.indexed.attributes.some(attribute => attribute.name === scheduleAttribute && indexedSchedules.has(attribute.value))) continue;
      const row = await this.repository.get<ConfidentialStorageDoc>(collection, candidate.id, 'slots');
      if (row?.status !== EntityLifecycleStatus.Active) continue;
      const data = await this.readStoredClaims(row, 'Slot', vaultId);
      const scheduleReference = data[Slot.Schedule]?.[0] ?? '';
      const meta = calendars.get(scheduleReference);
      const start = Date.parse(data[Slot.Start]?.[0] ?? '');
      const end = Date.parse(data[Slot.End]?.[0] ?? '');
      if (!meta || !exact(data, Slot.Schedule, scheduleReference) || !exact(data, Slot.Status, SlotStatuses.Free)
        || data[Slot.Start]?.length !== 1 || data[Slot.End]?.length !== 1 || !(start > now && end > start)) continue;
      slots.push({
        resource: normalizeSchedulingFlatClaimsResource({ resourceType: 'Slot', id: row.id, meta: { claims: {
          [Slot.Schedule]: [scheduleReference], [Slot.Status]: [SlotStatuses.Free], [Slot.Start]: data[Slot.Start], [Slot.End]: data[Slot.End],
        } } }),
        meta, start, scheduleReference,
      });
    }
    const counts = new Map<string, number>();
    return slots.sort((left, right) => left.start - right.start || left.resource.id.localeCompare(right.resource.id))
      .flatMap(({ resource, meta, scheduleReference }) => {
        const count = counts.get(scheduleReference) ?? 0;
        if (count >= 50) return [];
        counts.set(scheduleReference, count + 1);
        return [{ resource, meta }];
      });
  }

  /** Loads current managed appointments through the verified recipient's protected offer references. */
  async listOffersForRecipient(authority: AppointmentInboxAuthority) {
    const offers = [];
    for await (const { source, claims, clinicVault, clinicCollection, organizationDid, record } of this.recipientAppointments(authority)) {
      const serviceReference = claims[Appointment.ParticipantActor]?.find(actor => actor.startsWith('HealthcareService/'));
      const serviceId = serviceReference?.slice('HealthcareService/'.length);
      const service = serviceId && await this.repository.get<ConfidentialStorageDoc>(clinicCollection, serviceId, 'healthcare-services');
      const title = service && service.status === EntityLifecycleStatus.Active
        ? (await this.readStoredClaims(service, 'HealthcareService', clinicVault))[Service.Name]?.[0]
        : undefined;
      const attendance = await this.readAttendance(source.documentId, claims, clinicCollection, clinicVault);
      const proposalResponse = await this.readCurrentProposalResponse(source.documentId, claims, record.sequence, clinicCollection, clinicVault);
      offers.push({ appointment: buildAppointment(source.documentId, claims), revision: record.sequence, organizationDid, title, ...attendance,
        ...(proposalResponse && { proposalResponse }),
      });
    }
    return offers;
  }

  async listNoticesForRecipient(authority: AppointmentInboxAuthority) {
    const notices = [];
    for await (const { source, clinicVault, clinicCollection } of this.recipientAppointments(authority)) {
      notices.push(...await this.communications.readForSubject(clinicCollection, clinicVault, source.documentId, authority.subjectReference));
    }
    return notices;
  }

  private async *recipientAppointments(authority: AppointmentInboxAuthority) {
    const { vaultId, subjectReference } = authority;
    const collection = await this.getOperationalCollection(vaultId);
    const section = getIndividualSectionId(subjectReference, 'appointment-offers');
    const links = await this.repository.listContainersInSection<ConfidentialStorageDoc>(collection, section);
    for (const link of links) {
      if (link.status !== EntityLifecycleStatus.Active || link.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) continue;
      const linkClaims = await this.readStoredClaims(link, 'Appointment', vaultId);
      if (!exact(linkClaims, appointmentSubject, subjectReference)) continue;
      const [organizationReference, organizationDid] = linkClaims[Appointment.ParticipantActor] ?? [];
      const [relatedAppointment] = linkClaims[Appointment.SupportingInfo] ?? [];
      if (!organizationReference?.startsWith('Organization/') || !organizationDid?.startsWith('did:web:')
        || !relatedAppointment?.startsWith('Appointment/')) continue;
      const clinicVault = await this.tenants.findTenantVaultIdByDid?.(organizationDid);
      if (!clinicVault || !await this.tenants.isTenantOperational(clinicVault)
        || await this.tenants.getTenantDid?.(clinicVault) !== organizationDid) continue;
      const clinicCollection = await this.tenants.getCollectionName(clinicVault);
      if (!clinicCollection) continue;

      const source = referencedAddress('appointments', 'Appointment', relatedAppointment);
      const record = await this.repository.get<ConfidentialStorageDoc>(clinicCollection, source.documentId, source.sectionId);
      if (record?.status !== EntityLifecycleStatus.Active || record.audit?.channel !== APPOINTMENT_RESERVATION_CHANNEL) continue;
      const claims = await this.readStoredClaims(record, 'Appointment', clinicVault);
      if (!exact(claims, appointmentSubject, subjectReference)
        || !claims[Appointment.ParticipantActor]?.includes(organizationReference)) continue;
      yield { source, claims, clinicVault, clinicCollection, organizationDid, record };
    }
  }

  private async recordRecipientOffer(
    appointmentId: string, recipientVaultId: string, subjectReference: string,
    organizationReference: string, organizationDid: string,
  ): Promise<void> {
    const collection = await this.getOperationalCollection(recipientVaultId);
    const identifier = createHash('sha256').update(JSON.stringify([organizationDid, subjectReference, appointmentId])).digest('hex');
    const pointer = address(getIndividualSectionId(subjectReference, 'appointment-offers'), identifier);
    await this.repository.transactVaultDocuments(collection, [pointer], async (tx: VaultDocumentTransaction<ConfidentialStorageDoc>) => {
      if (tx.read(pointer)?.status === EntityLifecycleStatus.Active) return;
      await this.write(tx, pointer, 'Appointment', {
        [Appointment.Identifier]: [identifier],
        [appointmentSubject]: [subjectReference],
        [Appointment.ParticipantActor]: [organizationReference, organizationDid],
        [Appointment.SupportingInfo]: [`Appointment/${appointmentId}`],
      }, recipientVaultId);
    });
  }

  private async getOperationalCollection(vaultId: string): Promise<string> {
    const collectionName = await this.tenants.getCollectionName(vaultId);
    if (!collectionName || !await this.tenants.isTenantOperational(vaultId)) {
      throw new ManagerError('The scheduling tenant is unavailable.', IssueType.Forbidden);
    }
    return collectionName;
  }

  private async readDirectory(
    tx: VaultDocumentTransaction<ConfidentialStorageDoc>, address: VaultDocumentAddress,
    resourceType: 'Organization' | 'Place' | 'Service', vaultId: string,
  ): Promise<FlatClaims | undefined> {
    return this.readStoredDirectory(tx.read(address), resourceType, vaultId);
  }

  private async readStoredDirectory(record: ConfidentialStorageDoc | undefined,
    resourceType: 'Organization' | 'Place' | 'Service', vaultId: string): Promise<FlatClaims | undefined> {
    if (record?.status !== EntityLifecycleStatus.Active) return undefined;
    const content = await this.kms.unprotectConfidentialData<{ resource?: unknown }>(record, vaultId);
    if (!content?.resource) return undefined;
    const resource = normalizeDirectoryFlatClaimsResource(content.resource);
    return resource.resourceType === resourceType && resource.id === record.id ? resource.meta.claims : undefined;
  }

  private async read(
    tx: VaultDocumentTransaction<ConfidentialStorageDoc>, address: VaultDocumentAddress,
    resourceType: SchedulingResourceType | 'HealthcareService', vaultId: string,
  ): Promise<FlatClaims> {
    const record = tx.read(address);
    if (!record || record.status !== EntityLifecycleStatus.Active) {
      throw new ManagerError(`The selected ${resourceType} record is unavailable.`, IssueType.NotFound);
    }
    return this.readStoredClaims(record, resourceType, vaultId);
  }

  private async readBookingLocation(record: ConfidentialStorageDoc | undefined, vaultId: string, placeId: string,
    ownerReference: string, verifiedPlace: boolean): Promise<FlatClaims | undefined> {
    if (record) {
      return record.status === EntityLifecycleStatus.Active ? this.readStoredClaims(record, 'Location', vaultId) : undefined;
    }
    if (!verifiedPlace) return undefined;
    // The published Place is authoritative when no dedicated FHIR Location exists.
    return normalizeSchedulingFlatClaimsResource({ resourceType: 'Location', id: placeId, meta: { claims: {
      'Location.identifier': [placeId], 'Location.status': ['active'], 'Location.organization': [ownerReference],
    } } }).meta.claims;
  }

  private async readStoredClaims(
    record: ConfidentialStorageDoc, resourceType: SchedulingResourceType | 'HealthcareService', vaultId: string,
  ): Promise<FlatClaims> {
    const claims = readClaimsOnlyContent(await this.kms.unprotectConfidentialData(record, vaultId));
    if (!claims) throw new ManagerError(`Invalid stored ${resourceType} claims.`, IssueType.Invalid);
    if (resourceType === 'HealthcareService') {
      // The service manager persists its generated version alongside the business claims.
      const { 'HealthcareService.meta.versionId': _version, ...businessClaims } = claims;
      return normalizeGovernedFlatClaims(businessClaims, serviceClaims, resourceType);
    }
    return normalizeSchedulingFlatClaimsResource({ resourceType, id: record.id, meta: { claims } }).meta.claims;
  }

  private async write(
    tx: VaultDocumentTransaction<ConfidentialStorageDoc>, address: VaultDocumentAddress, resourceType: SchedulingResourceType,
    input: FlatClaims, vaultId: string, status = EntityLifecycleStatus.Active,
  ): Promise<number> {
    const claims = normalizeSchedulingFlatClaimsResource({ resourceType, id: address.documentId, meta: { claims: input } }).meta.claims;
    const sequence = (tx.read(address)?.sequence ?? 0) + 1;
    const identifier = address.sectionId === APPOINTMENT_SLOT_RESERVATION_SECTION ? undefined : `${resourceType}.identifier`;
    const attributes = await this.kms.protectAttributesNameAndValue(
      flatClaimsToIndexedAttributes(claims, new Set(Object.keys(claims)), identifier).map(attribute => ({ ...attribute, type: 'string' })), vaultId,
    );
    tx.write(address, await this.kms.protectConfidentialData({
      id: address.documentId, sequence, status, content: { claims }, indexed: { attributes },
      audit: { updated: new Date(this.now()).toISOString(), channel: APPOINTMENT_RESERVATION_CHANNEL },
    }, vaultId));
    return sequence;
  }
}

function serviceLocationMatches(service: FlatClaims, location: FlatClaims, locationReference: string,
  departmentReference: string, organizationReference: string): boolean {
  return exact(service, Service.Active, 'true') && exact(service, Service.AppointmentRequired, 'true')
    && exact(service, Service.Organization, departmentReference)
    && locationMatches(service, location, locationReference, departmentReference, organizationReference);
}

function locationMatches(service: FlatClaims, location: FlatClaims, locationReference: string,
  departmentReference: string, organizationReference: string): boolean {
  return Boolean(service[Service.Location]?.includes(locationReference)) && exact(location, 'Location.status', 'active')
    && [departmentReference, organizationReference].some(owner => exact(location, 'Location.organization', owner));
}

function calendarMatches(schedule: FlatClaims, locationReference: string, serviceReference: string): boolean {
  return exact(schedule, Schedule.Active, 'true')
    && schedule[Schedule.Actor]?.filter(actor => actor.startsWith('Location/')).join() === locationReference
    && schedule[Schedule.Actor]?.filter(actor => actor.startsWith('HealthcareService/')).join() === serviceReference;
}

function publicationMatches(input: {
  publishedService?: FlatClaims;
  publishedPlace?: FlatClaims;
  publishedDepartment?: FlatClaims;
  serviceData: FlatClaims;
  publication: AppointmentReplacementAuthority['publication'];
  departmentReference: string;
  organizationReference: string;
  placeId: string;
}): boolean {
  const { publishedService, publishedPlace, publishedDepartment, serviceData, publication, departmentReference, organizationReference, placeId } = input;
  const { issuerDid, jurisdiction } = publication;
  const region = publishedPlace?.[Place.addressRegion]?.[0] ?? publishedPlace?.[Place.addressCountry]?.[0];
  return Boolean(publishedService && publishedPlace && exact(publishedPlace, Place.ownerIdentifier, issuerDid)
    && region?.toUpperCase() === jurisdiction.toUpperCase()
    && exact(publishedService, CatalogService.providerIdentifier, departmentReference.slice('Organization/'.length))
    && publishedService[CatalogService.placeIdentifier]?.includes(placeId)
    && publishedService[CatalogService.serviceType]?.some(type => serviceData[Service.ServiceType]?.includes(type))
    && (departmentReference === organizationReference
      || (publishedDepartment && exact(publishedDepartment, Department.parentOrganizationIdentifier, issuerDid))));
}

function proposalResponseAddress(appointmentId: string, slotReference: string, revision: number) {
  const id = createHash('sha256').update(JSON.stringify([appointmentId, slotReference, revision])).digest('hex');
  return address(proposalResponseSection, id);
}

function attendanceAddress(appointmentId: string, slotReference: string, holdSequence: number) {
  const id = createHash('sha256').update(JSON.stringify([appointmentId, slotReference, holdSequence])).digest('hex');
  return address(attendanceSection, id);
}

function checkedAttendance(id: string, claims: FlatClaims, appointmentId: string, subjectReference: string) {
  if (!exact(claims, 'AppointmentResponse.appointment', `Appointment/${appointmentId}`)
    || !exact(claims, 'AppointmentResponse.actor', subjectReference)
    || !exact(claims, 'AppointmentResponse.part-status', AppointmentResponseStatuses.Accepted)
    || claims[responseTimestamp]?.length !== 1 || !Number.isFinite(Date.parse(claims[responseTimestamp][0]))) {
    throw new ManagerError('Invalid stored attendance response.', IssueType.Invalid);
  }
  return normalizeSchedulingFlatClaimsResource({ resourceType: 'AppointmentResponse', id, meta: { claims } });
}

function buildAppointment(id: string, claims: FlatClaims) {
  return normalizeSchedulingFlatClaimsResource({ resourceType: 'Appointment', id, meta: { claims } });
}
