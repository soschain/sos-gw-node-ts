import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { AppointmentResponseStatuses, AppointmentStatuses } from 'sos-data-utils-ts/scheduling';
import type { AppointmentOfferReply, AppointmentReservationSelection } from '../managers/SchedulingAppointmentReservation';
import type { AppointmentRecipientSelector } from '../utils/appointment-scheduling-authority';

export type AppointmentOfferRequest = AppointmentReservationSelection & Readonly<{
  serviceReference: string;
  recipient: AppointmentRecipientSelector;
}>;

export const APPOINTMENT_OFFER_EXAMPLE: AppointmentOfferRequest = Object.freeze({
  appointmentId: examples.resourceUuid,
  locationReference: 'Location/donation-room',
  serviceReference: 'HealthcareService/plasma',
  scheduleReference: 'Schedule/plasma-calendar',
  slotReference: 'Slot/plasma-one',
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

export function readAppointmentOfferRequest(body: unknown): AppointmentOfferRequest {
  const request = object(body, ['appointmentId', 'locationReference', 'departmentReference', 'serviceReference',
    'scheduleReference', 'slotReference', 'recipient', 'replacement']);
  const recipient = object(request.recipient, ['providerDid', 'locator']);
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
    recipient: { providerDid: did(recipient.providerDid), locator: did(recipient.locator) },
    ...(request.departmentReference === undefined ? {} : { departmentReference: identifier(request.departmentReference, 'Organization') }),
    ...(replacement ? { replacement: { previousSlotReference: identifier(replacement.previousSlotReference, 'Slot'),
      expectedRevision: replacement.expectedRevision as number } } : {}),
  };
}

const donorDecisions = [AppointmentResponseStatuses.Accepted, AppointmentResponseStatuses.Declined, AppointmentStatuses.Cancelled] as const;
const centreDecisions = [AppointmentResponseStatuses.Accepted, AppointmentStatuses.Cancelled, AppointmentStatuses.Arrived, AppointmentStatuses.Fulfilled] as const;

export type AppointmentReplyRequest = AppointmentOfferReply<typeof donorDecisions[number]> & Readonly<{ organizationDid: string }>;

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

export const appointmentOpenApiExamples = Object.freeze({
  AppointmentReservationSelection: {
    summary: 'Selection carried inside the signed DIDComm body', value: APPOINTMENT_OFFER_EXAMPLE,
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
