import { CommunicationCategoryCodes, CommunicationClaim } from 'fhir-data-utils-ts';
import { buildCommunicationParticipantSearchParameters } from 'fhir-data-utils-ts/communication-participant-search';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { AppointmentResponseStatuses, AppointmentStatuses } from 'sos-data-utils-ts/scheduling';
import type { AppointmentAttendanceSelection, AppointmentOfferReply, AppointmentReplacementLookup, AppointmentReservationSelection } from '../managers/SchedulingAppointmentReservation';
import type { AppointmentRecipientSelector } from '../utils/appointment-scheduling-authority';

type AppointmentServiceSelection = AppointmentReservationSelection & Readonly<{ serviceReference: string }>;
export type AppointmentOfferRequest = AppointmentServiceSelection & Readonly<{ recipient: AppointmentRecipientSelector }>;
export type AppointmentDonorReservationRequest = AppointmentServiceSelection & Readonly<{ organizationDid: string }>;

const reservationExample = {
  appointmentId: examples.resourceUuid,
  locationReference: 'Location/donation-room',
  serviceReference: 'HealthcareService/plasma',
  scheduleReference: 'Schedule/plasma-calendar',
  slotReference: 'Slot/plasma-one',
};

export const APPOINTMENT_DONOR_RESERVATION_EXAMPLE: AppointmentDonorReservationRequest = Object.freeze({
  ...reservationExample, organizationDid: examples.didWeb,
});
export type AppointmentReplacementRequest = AppointmentReplacementLookup & Readonly<{ organizationDid: string }>;
export type AppointmentMarketplaceDirectory = Readonly<{ tenantId: string; jurisdiction: string; sector: string }>;
export type AppointmentAvailabilityRequest = AppointmentReplacementRequest | Readonly<{ directory: AppointmentMarketplaceDirectory }>;

export const APPOINTMENT_AVAILABILITY_EXAMPLE: AppointmentReplacementRequest = Object.freeze({
  appointmentId: reservationExample.appointmentId, organizationDid: examples.didWeb, expectedRevision: 1,
});
export const APPOINTMENT_MARKETPLACE_EXAMPLE = Object.freeze({
  directory: { tenantId: examples.tenantId, jurisdiction: 'ES-MD', sector: examples.sector },
});

export function readAppointmentAvailabilityRequest(body: unknown): AppointmentAvailabilityRequest {
  const request = object(body, ['organizationDid', 'appointmentId', 'expectedRevision', 'directory']);
  if ('directory' in request) {
    if (Object.keys(request).length !== 1) return invalid();
    const directory = object(request.directory, ['tenantId', 'jurisdiction', 'sector']);
    const { jurisdiction, sector, tenantId } = directory;
    if (typeof jurisdiction !== 'string' || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(jurisdiction)
      || typeof sector !== 'string' || !/^[a-z][a-z0-9-]{0,47}$/u.test(sector)
      || typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/u.test(tenantId)
      || tenantId.toLowerCase() === 'host') return invalid();
    return { directory: { tenantId, jurisdiction, sector } };
  }
  const { expectedRevision } = request;
  if (typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1) return invalid();
  return { organizationDid: did(request.organizationDid), appointmentId: identifier(request.appointmentId), expectedRevision };
}

export const APPOINTMENT_OFFER_EXAMPLE: AppointmentOfferRequest = Object.freeze({
  ...reservationExample,
  recipient: {
    providerDid: examples.subjectCardProviders.humanIndexDid,
    locator: buildIndividualDidWeb({ providerDidWeb: examples.subjectCardProviders.humanIndexDid,
      secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
      secureIdValueIndividual: buildSecureIdValueIndividual({
        secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: examples.resourceUuid,
      }),
    }),
  },
});

function invalid(): never {
  throw new ManagerError('Invalid appointment reservation selection.', IssueType.Invalid);
}

function object(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) return invalid();
  return value as Record<string, unknown>;
}

function identifier(value: unknown, resourceType?: string): string {
  const pattern = resourceType ? new RegExp(`^${resourceType}/[A-Za-z0-9.-]{1,64}$`, 'u') : /^[A-Za-z0-9.-]{1,64}$/u;
  return typeof value === 'string' && pattern.test(value) ? value : invalid();
}

function did(value: unknown): string {
  return typeof value === 'string' && /^did:web:[^\s/#?]{1,1000}$/u.test(value) ? value : invalid();
}

const selectionFields = ['appointmentId', 'locationReference', 'departmentReference', 'serviceReference',
  'scheduleReference', 'slotReference', 'replacement'];

export function readAppointmentOfferRequest(body: unknown): AppointmentOfferRequest {
  const request = object(body, [...selectionFields, 'recipient']);
  const recipient = object(request.recipient, ['providerDid', 'locator']);
  return { ...readSelection(request), recipient: { providerDid: did(recipient.providerDid), locator: did(recipient.locator) } };
}

export function readAppointmentDonorReservationRequest(body: unknown): AppointmentDonorReservationRequest {
  const request = object(body, [...selectionFields, 'organizationDid']);
  return { ...readSelection(request), organizationDid: did(request.organizationDid) };
}

function readSelection(request: Record<string, unknown>): AppointmentServiceSelection {
  const replacement = request.replacement === undefined ? undefined
    : object(request.replacement, ['previousSlotReference', 'expectedRevision']);
  if (replacement && (typeof replacement.expectedRevision !== 'number'
    || !Number.isSafeInteger(replacement.expectedRevision) || replacement.expectedRevision < 1)) invalid();
  return {
    appointmentId: identifier(request.appointmentId),
    locationReference: identifier(request.locationReference, 'Location'),
    serviceReference: identifier(request.serviceReference, 'HealthcareService'),
    scheduleReference: identifier(request.scheduleReference, 'Schedule'),
    slotReference: identifier(request.slotReference, 'Slot'),
    ...(request.departmentReference === undefined ? {} : { departmentReference: identifier(request.departmentReference, 'Organization') }),
    ...(replacement ? { replacement: { previousSlotReference: identifier(replacement.previousSlotReference, 'Slot'),
      expectedRevision: replacement.expectedRevision as number } } : {}),
  };
}

const donorDecisions = [AppointmentResponseStatuses.Accepted, AppointmentResponseStatuses.Declined, AppointmentStatuses.Cancelled] as const;
const centreDecisions = [AppointmentResponseStatuses.Accepted, AppointmentStatuses.Cancelled, AppointmentStatuses.Arrived, AppointmentStatuses.Fulfilled] as const;

export type AppointmentReplyRequest = AppointmentOfferReply<typeof donorDecisions[number]> & Readonly<{ organizationDid: string }>;

export type AppointmentAttendanceRequest = AppointmentAttendanceSelection & Readonly<{ organizationDid: string }>;
export const APPOINTMENT_ATTENDANCE_EXAMPLE: AppointmentAttendanceRequest = Object.freeze({
  organizationDid: examples.didWeb, appointmentId: reservationExample.appointmentId,
  slotReference: reservationExample.slotReference, expectedRevision: 2,
});

export function readAppointmentAttendanceRequest(body: unknown): AppointmentAttendanceRequest {
  const request = object(body, ['organizationDid', 'appointmentId', 'slotReference', 'expectedRevision']);
  const { expectedRevision } = request;
  if (typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1) return invalid();
  return { organizationDid: did(request.organizationDid), appointmentId: identifier(request.appointmentId),
    slotReference: identifier(request.slotReference, 'Slot'), expectedRevision };
}

export const APPOINTMENT_REPLY_EXAMPLE: AppointmentReplyRequest = Object.freeze({
  organizationDid: examples.didWeb,
  appointmentId: APPOINTMENT_OFFER_EXAMPLE.appointmentId,
  slotReference: APPOINTMENT_OFFER_EXAMPLE.slotReference,
  expectedRevision: 1,
  response: AppointmentResponseStatuses.Accepted,
});

export const APPOINTMENT_CENTRE_CANCELLATION_EXAMPLE: AppointmentOfferReply = Object.freeze({
  appointmentId: APPOINTMENT_OFFER_EXAMPLE.appointmentId,
  slotReference: APPOINTMENT_OFFER_EXAMPLE.slotReference,
  expectedRevision: 2,
  response: AppointmentStatuses.Cancelled,
});

export const APPOINTMENT_CENTRE_ARRIVAL_EXAMPLE: AppointmentOfferReply = Object.freeze({
  ...APPOINTMENT_CENTRE_CANCELLATION_EXAMPLE,
  response: AppointmentStatuses.Arrived,
});

export const APPOINTMENT_NOTICE_SEARCH_EXAMPLE = buildCommunicationParticipantSearchParameters({
  subject: APPOINTMENT_OFFER_EXAMPLE.recipient.locator,
  searchParams: { [CommunicationClaim.Category]: [
    CommunicationCategoryCodes.Notification.attributeValue, CommunicationCategoryCodes.Reminder.attributeValue,
  ] },
});

export const appointmentOpenApiExamples = Object.freeze({
  AppointmentNoticeSearch: {
    summary: 'Subject and appointment notice categories inside the signed DIDComm body', value: APPOINTMENT_NOTICE_SEARCH_EXAMPLE,
  },
  AppointmentReservationSelection: {
    summary: 'Selection carried inside the signed DIDComm body', value: APPOINTMENT_OFFER_EXAMPLE,
  },
  AppointmentMarketplace: {
    summary: 'Initial published appointment availability inside the signed DIDComm body', value: APPOINTMENT_MARKETPLACE_EXAMPLE,
  },
  AppointmentAvailability: {
    summary: 'Replacement availability carried inside the signed DIDComm body', value: APPOINTMENT_AVAILABILITY_EXAMPLE,
  },
  AppointmentDonorReservation: {
    summary: 'Donor slot selection carried inside the signed DIDComm body', value: APPOINTMENT_DONOR_RESERVATION_EXAMPLE,
  },
  AppointmentAttendance: {
    summary: 'Attendance confirmation carried inside the signed DIDComm body', value: APPOINTMENT_ATTENDANCE_EXAMPLE,
  },
  AppointmentOfferReply: {
    summary: 'Donor response carried inside the signed DIDComm body', value: APPOINTMENT_REPLY_EXAMPLE,
  },
  AppointmentCentreCancellation: {
    summary: 'Centre cancellation carried inside the signed DIDComm body', value: APPOINTMENT_CENTRE_CANCELLATION_EXAMPLE,
  },
  AppointmentCentreArrival: {
    summary: 'Centre arrival carried inside the signed DIDComm body', value: APPOINTMENT_CENTRE_ARRIVAL_EXAMPLE,
  },
});

export function readAppointmentCentreReplyRequest(body: unknown): AppointmentOfferReply {
  const request = object(body, ['appointmentId', 'slotReference', 'expectedRevision', 'response']);
  return appointmentDecision(request, centreDecisions);
}

export function readAppointmentReplyRequest(body: unknown): AppointmentReplyRequest {
  const request = object(body, ['organizationDid', 'appointmentId', 'slotReference', 'expectedRevision', 'response']);
  return { ...appointmentDecision(request, donorDecisions), organizationDid: did(request.organizationDid) };
}

function appointmentDecision<Response extends AppointmentOfferReply['response']>(
  request: Record<string, unknown>, allowed: readonly Response[],
): AppointmentOfferReply<Response> {
  const { expectedRevision } = request;
  const response = allowed.find(candidate => candidate === request.response);
  if (typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1 || !response) return invalid();
  return {
    appointmentId: identifier(request.appointmentId),
    slotReference: identifier(request.slotReference, 'Slot'),
    expectedRevision, response,
  };
}
