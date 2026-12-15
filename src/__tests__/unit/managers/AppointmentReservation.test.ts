// Flow contract: verified scheduling authority reserves one stored service slot, rejects competing bookings, and moves a reservation to another slot without changing the appointment identifier. Wrong service or location, stale revisions and missing authority leave capacity unchanged. The vault stores protected flat claims.
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SchedulingAppointmentReservation } from '../../../managers/SchedulingAppointmentReservation';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';

const collectionName = 'scheduling-tenant';
const vaultId = 'health-care_test-centre';
const organizationReference = 'Organization/test-centre';
const serviceReference = 'HealthcareService/plasma';
const locationReference = 'Location/donation-room';
const scheduleReference = 'Schedule/plasma-calendar';
const requester = 'Patient/donor-one';

describe('SchedulingAppointmentReservation', () => {
  let repository: VaultMemRepository;
  let reservation: SchedulingAppointmentReservation;
  const selection = { appointmentId: 'appointment-one', slotReference: 'Slot/plasma-one', scheduleReference, locationReference };
  const authorized = { vaultId, organizationReference, serviceReference, subjectReference: requester, requestedBy: 'centre' as const };

  beforeEach(async () => {
    repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: jest.fn(async attributes => attributes),
      protectConfidentialData: jest.fn(async ({ content, ...document }: ConfidentialStorageDoc) => ({ ...document, jwe: { payload: content } })),
      unprotectConfidentialData: jest.fn(async (document: ConfidentialStorageDoc) => document.jwe?.payload),
    } as unknown as IKmsService;
    reservation = new SchedulingAppointmentReservation(repository, kms, {
      getCollectionName: async (id) => id === vaultId ? collectionName : undefined, isTenantOperational: async () => true,
    }, () => Date.parse('2030-01-01T00:00:00Z'));
    const record = (id: string, claims: Record<string, unknown>) => ({ id, sequence: 1, status: 'active', jwe: { payload: { claims } } });
    await repository.put(collectionName, [record('plasma', { 'HealthcareService.identifier': ['plasma'],
      'HealthcareService.active': ['true'], 'HealthcareService.organization': [organizationReference],
      'HealthcareService.location': [locationReference], 'HealthcareService.appointment-required': ['true'] })], 'healthcare-services');
    await repository.put(collectionName, ['donation-room', 'elsewhere'].map(id => record(id, {
      'Location.identifier': [id], 'Location.status': ['active'], 'Location.organization': [organizationReference],
    })), 'locations');
    await repository.put(collectionName, [record('plasma-calendar', { 'Schedule.identifier': ['plasma-calendar'],
      'Schedule.active': ['true'], 'Schedule.actor': [serviceReference, locationReference] })], 'schedules');
    await repository.put(collectionName, [
      record('plasma-one', { 'Slot.identifier': ['plasma-one'], 'Slot.status': ['free'], 'Slot.schedule': [scheduleReference],
        'Slot.start': ['2030-01-02T09:00:00Z'], 'Slot.end': ['2030-01-02T10:00:00Z'] }),
      record('plasma-two', { 'Slot.identifier': ['plasma-two'], 'Slot.status': ['free'], 'Slot.schedule': [scheduleReference],
        'Slot.start': ['2030-01-03T09:00:00Z'], 'Slot.end': ['2030-01-03T10:00:00Z'] }),
    ], 'slots');
  });

  it('creates a single hold from authoritative times, safely replays an offer and moves it in place', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    expect(offer).toMatchObject({ revision: 1, end: '2030-01-02T10:00:00Z',
      appointment: { id: selection.appointmentId, meta: { claims: {
        'Appointment.status': ['pending'], 'Appointment.date': ['2030-01-02T09:00:00Z'], 'Appointment.subject': [requester],
      } } } });
    await expect(reservation.reserve(selection, async () => authorized)).resolves.toEqual(offer);
    await expect(reservation.reserve({ ...selection, appointmentId: 'competing' }, async () => authorized)).rejects.toThrow(/unavailable/i);
    const move = { ...selection, slotReference: 'Slot/plasma-two',
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: offer.revision } };
    const moved = await reservation.reserve(move, async () => authorized);
    expect(moved).toMatchObject({ revision: 2, appointment: { id: selection.appointmentId, meta: { claims: {
      'Appointment.slot': [move.slotReference], 'Appointment.date': ['2030-01-03T09:00:00Z'],
    } } } });
    await expect(reservation.reserve(move, async () => authorized)).resolves.toEqual(moved);
    await expect(reservation.reserve({ ...selection, appointmentId: 'new-donor' }, async () => ({
      ...authorized, subjectReference: 'Patient/donor-two', requestedBy: 'subject',
    })).then(result => result.appointment.meta.claims['Appointment.status'])).resolves.toEqual(['proposed']);
    const persisted = await repository.get<ConfidentialStorageDoc>(collectionName, selection.appointmentId, 'appointments');
    expect(persisted?.content).toBeUndefined();
    expect(persisted?.jwe?.payload).toEqual({ claims: moved.appointment.meta.claims });
  });

  it('rejects unauthorized and mismatched selections and leaves the original hold intact after a stale move', async () => {
    await expect(reservation.reserve(selection, async () => undefined)).rejects.toThrow(/authority/i);
    await expect(reservation.reserve(selection, async () => ({ ...authorized, vaultId: 'another-tenant' }))).rejects.toThrow(/tenant/i);
    await expect(reservation.reserve({ ...selection, locationReference: 'Location/elsewhere' }, async () => authorized)).rejects.toThrow(/schedule|service/i);
    const offer = await reservation.reserve(selection, async () => authorized);
    await expect(reservation.reserve({ ...selection, slotReference: 'Slot/plasma-two',
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: offer.revision + 1 },
    }, async () => authorized)).rejects.toThrow(/revision/i);
    await expect(reservation.reserve({ ...selection, appointmentId: 'competing' }, async () => authorized)).rejects.toThrow(/unavailable/i);
    await expect(reservation.reserve({ ...selection, slotReference: 'Slot/plasma-two', appointmentId: 'other' },
      async () => authorized)).resolves.toMatchObject({ revision: 1 });
  });
});
