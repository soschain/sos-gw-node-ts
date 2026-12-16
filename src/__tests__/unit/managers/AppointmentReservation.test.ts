// Flow contract: verified scheduling authority reserves one stored service slot, rejects competing bookings, and moves a reservation to another slot without changing the appointment identifier. Wrong service or location, stale revisions and missing authority leave capacity unchanged. The offered donor can accept or decline only the current hold; responses and capacity update atomically, and retries cannot change a different reservation. A donor index returns only the registered recipient's live centre offers. The vault stores protected flat claims. Discovery, reservation and replacement can project an authorized published Place into the scheduling profile when no FHIR Location exists. An inactive stored Location blocks booking. Centre acceptance, arrival and fulfilment follow the exact revision and preserve consumed capacity. A donor-created reservation is visible from their own provider and keeps an exact reference across slot changes. Booked reminders are durable, delivered once and withdrawn with the old reservation. Proposal decisions commit one distinct protected AppointmentResponse, and retries never invent a decision for a withdrawal.
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SchedulingAppointmentReservation } from '../../../managers/SchedulingAppointmentReservation';
import { CommunicationCategoryCodes, CommunicationClaim, TaskClaim } from 'fhir-data-utils-ts';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { ClaimsDirectoryOrganizationSchemaorg as Department, ClaimsDirectoryServiceSchemaorg as CatalogService, ClaimsPlaceSchemaorg as Place } from 'sos-data-utils-ts/place-service-directory';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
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
  let now: number;
  const selection = { appointmentId: 'appointment-one', slotReference: 'Slot/plasma-one', scheduleReference, locationReference };
  const authorized = { vaultId, organizationReference, serviceReference, subjectReference: requester, requestedBy: 'centre' as const };
  const recipientVault = 'health-care_recipient-index';
  const recipientCollection = 'recipient-index';
  const clinicDid = examples.didWeb;

  beforeEach(async () => {
    repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: jest.fn(async attributes => attributes),
      protectConfidentialData: jest.fn(async ({ content, ...document }: ConfidentialStorageDoc) => ({ ...document, jwe: { payload: content } })),
      unprotectConfidentialData: jest.fn(async (document: ConfidentialStorageDoc) => document.jwe?.payload),
    } as unknown as IKmsService;
    const tenants = {
      getCollectionName: async (id: string) => id === vaultId ? collectionName : id === recipientVault ? recipientCollection : undefined,
      getTenantDid: async (id: string) => id === vaultId ? clinicDid : undefined,
      findTenantVaultIdByDid: async (did: string) => did === clinicDid ? vaultId : undefined,
      isTenantOperational: async () => true,
    };
    now = Date.parse('2030-01-01T00:00:00Z');
    reservation = new SchedulingAppointmentReservation(repository, kms, tenants, () => now);
    const record = (id: string, claims: Record<string, unknown>) => ({ id, sequence: 1, status: 'active', jwe: { payload: { claims } } });
    await repository.put(collectionName, [record('plasma', { 'HealthcareService.identifier': ['plasma'],
      'HealthcareService.active': ['true'], 'HealthcareService.organization': [organizationReference], 'HealthcareService.name': ['Plasma donation'],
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
    ].map(slot => ({ ...slot, indexed: { attributes: [
      { name: 'Slot.status', value: 'free', type: 'string' },
      { name: 'Slot.schedule', value: scheduleReference, type: 'string' },
    ] } })), 'slots');
  });

  it('requires the current published service and Place for an organization offer', async () => {
    const publication = { issuerDid: examples.didWeb, jurisdiction: 'ES-MD' };
    const issuer = { ...authorized, publication };
    const authority = async () => issuer;
    await expect(reservation.reserve(selection, authority)).rejects.toThrow(/published/i);
    const listing = (resourceType: string, id: string, claims: Record<string, string[]>) =>
      ({ id, sequence: 1, status: 'active', jwe: { payload: { resource: { resourceType, id, meta: { claims } } } } });
    const directoryPlace = listing('Place', 'donation-room', {
      [Place.identifier]: ['donation-room'], [Place.ownerIdentifier]: [publication.issuerDid], [Place.addressRegion]: ['ES-MD'],
    });
    const directoryService = listing('Service', 'plasma', {
      [CatalogService.identifier]: ['plasma'], [CatalogService.providerIdentifier]: ['collection-department'],
      [CatalogService.placeIdentifier]: ['donation-room'], [CatalogService.serviceType]: ['collection'],
    });
    const department = listing('Organization', 'collection-department', {
      [Department.identifier]: ['collection-department'], [Department.parentOrganizationIdentifier]: [publication.issuerDid],
    });
    await repository.put(collectionName, [directoryPlace], 'places');
    await repository.put(collectionName, [directoryService], 'services');
    await repository.put(collectionName, [department], 'organizations');
    const service = await repository.get<ConfidentialStorageDoc>(collectionName, 'plasma', 'healthcare-services');
    const location = await repository.get<ConfidentialStorageDoc>(collectionName, 'donation-room', 'locations');
    if (!service?.jwe || !location?.jwe) throw new Error('missing fixture records');
    const rewrite = (record: ConfidentialStorageDoc, claims: Record<string, string[]>) => ({
      ...record, jwe: { payload: { claims: { ...record.jwe?.payload.claims, ...claims } } },
    });
    const departmentReference = 'Organization/collection-department';
    await repository.put(collectionName, [rewrite(service, {
      'HealthcareService.organization': [departmentReference], 'HealthcareService.service-type': ['collection'],
    })], 'healthcare-services');
    await repository.delete(collectionName, 'donation-room', 'locations');
    const directoryAuthority = { ...issuer, subjectReference: requester };
    const directory = await reservation.listPublishedBookingDirectory(directoryAuthority);
    expect(directory.map(({ resource }) => [resource.resourceType, resource.id])).toEqual([
      ['Place', 'donation-room'], ['Service', 'plasma'], ['Slot', 'plasma-one'], ['Slot', 'plasma-two'],
    ]);
    const selected = { ...selection, departmentReference };
    await expect(reservation.reserve(selected, authority)).resolves.toMatchObject({
      appointment: { meta: { claims: { 'Appointment.actor': [requester, organizationReference, serviceReference] } } },
    });
    const recipient = { vaultId: recipientVault, subjectReference: requester };
    const publishedRecipientAuthority = async () => ({ ...issuer, recipientVaultId: recipientVault });
    const first = await reservation.reserve(selected, publishedRecipientAuthority);
    let list = await reservation.listOffersForRecipient(recipient);
    expect(list).toEqual([expect.objectContaining({ organizationDid: clinicDid, revision: first.revision, appointment: first.appointment, title: 'Plasma donation' })]);
    await expect(reservation.listOffersForRecipient({ ...recipient, subjectReference: 'Patient/foreign' }))
      .resolves.toEqual([]);
    const moved = await reservation.reserve({
      ...selected, slotReference: 'Slot/plasma-two',
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: first.revision },
    }, publishedRecipientAuthority);
    list = await reservation.listOffersForRecipient(recipient);
    expect(list).toEqual([expect.objectContaining({ revision: 2, appointment: moved.appointment })]);
    const accepted = await reservation.respondToOffer({
      appointmentId: selected.appointmentId, slotReference: 'Slot/plasma-two', expectedRevision: moved.revision, response: 'accepted',
    }, async () => authorized);
    list = await reservation.listOffersForRecipient(recipient);
    expect(list).toEqual([expect.objectContaining({ revision: 3, appointment: accepted.appointment })]);
    const lookup = { appointmentId: selected.appointmentId, expectedRevision: accepted.revision };
    await expect(reservation.listReplacementSlots(lookup, directoryAuthority)).resolves.toEqual([
      expect.objectContaining({ resource: expect.objectContaining({ id: 'plasma-one' }) }),
    ]);
    expect(await repository.get(collectionName, 'donation-room', 'locations')).toBeUndefined();
    await expect(reservation.reserve({ ...selected, appointmentId: 'uncommitted', slotReference: 'Slot/missing' },
      publishedRecipientAuthority)).rejects.toThrow(/unavailable/i);
    await expect(reservation.listOffersForRecipient(recipient)).resolves.toEqual(list);


    const remaining = { ...selected, appointmentId: 'donor-request' };
    const donor = async () => ({ ...await publishedRecipientAuthority(), requestedBy: 'subject' as const });
    const requested = await reservation.reserve(remaining, donor);
    expect(requested.appointment.meta.claims['Appointment.status']).toEqual(['proposed']);
    await expect(reservation.listOffersForRecipient(recipient)).resolves.toEqual(expect.arrayContaining([
      expect.objectContaining({ revision: 1, appointment: requested.appointment }),
    ]));
    await expect(reservation.reserve(remaining, donor)).resolves.toEqual(requested);
    await expect(reservation.listOffersForRecipient({ ...recipient, subjectReference: 'Patient/foreign' })).resolves.toEqual([]);

    await repository.put(collectionName, [{ ...location, status: 'inactive' }], 'locations');
    await expect(reservation.listPublishedBookingDirectory(directoryAuthority)).resolves.toEqual([]);
    await expect(reservation.listReplacementSlots(lookup, directoryAuthority)).resolves.toEqual([]);
    await expect(reservation.reserve({ ...selected, appointmentId: 'inactive-location' }, authority)).rejects.toThrow(/location/i);
    await repository.delete(collectionName, 'donation-room', 'locations');
    await repository.put(collectionName, [{ ...directoryService, status: 'inactive' }], 'services');
    await expect(reservation.reserve({ ...selected, slotReference: 'Slot/plasma-two', appointmentId: 'other' }, authority)).rejects.toThrow(/published/i);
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

  it('books the offered slot exactly once when its verified donor accepts', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const input = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'accepted' as const,
    };
    await expect(reservation.respondToOffer(input, async () => ({ ...authorized, subjectReference: 'Patient/donor-two' })))
      .rejects.toThrow(/authority/i);
    const accepted = await reservation.respondToOffer(input, async () => authorized);
    expect(accepted).toMatchObject({ revision: 2, appointment: { meta: { claims: { 'Appointment.status': ['booked'] } } } });
    expect(accepted).toMatchObject({ proposalResponse: { resourceType: 'AppointmentResponse', meta: { claims: {
      'AppointmentResponse.appointment': [`Appointment/${selection.appointmentId}`],
      'AppointmentResponse.actor': [requester],
      'AppointmentResponse.part-status': ['accepted'],
    } } } });
    await expect(reservation.respondToOffer(input, async () => authorized)).resolves.toEqual(accepted);
    const responses = await repository.listContainersInSection<ConfidentialStorageDoc>(collectionName, 'appointment-proposal-responses');
    expect(responses).toEqual([expect.objectContaining({ sequence: 1, jwe: expect.anything() })]);
    expect(responses[0].content).toBeUndefined();
    const storedAppointment = await repository.get<ConfidentialStorageDoc>(collectionName, selection.appointmentId, 'appointments');
    const storedClaims = storedAppointment?.jwe?.payload.claims;
    expect(storedClaims).toBeDefined();
    expect(await reservation.readCurrentProposalResponse(selection.appointmentId, storedClaims, 2, collectionName, vaultId))
      .toEqual(expect.objectContaining({ id: responses[0].id }));
    expect((await reservation.readAttendance(selection.appointmentId, storedClaims, collectionName, vaultId))
      .attendanceConfirmedAt).toBeUndefined();
    await expect(reservation.respondToOffer({ ...input, response: 'declined' }, async () => authorized)).rejects.toThrow(/revision/i);
    const slot = await repository.get<ConfidentialStorageDoc>(collectionName, 'plasma-one', 'slots');
    expect(slot?.jwe?.payload.claims['Slot.status']).toEqual(['busy']);
    await expect(reservation.reserve({ ...selection, appointmentId: 'other' }, async () => authorized)).rejects.toThrow(/unavailable/i);

    const replacement = await reservation.reserve({
      ...selection, slotReference: 'Slot/plasma-two',
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: accepted.revision },
    }, async () => authorized);
    await expect(reservation.readCurrentProposalResponse(selection.appointmentId, replacement.appointment.meta.claims,
      replacement.revision, collectionName, vaultId)).resolves.toBeUndefined();
    const nextDecision = await reservation.respondToOffer({ ...input, slotReference: 'Slot/plasma-two',
      expectedRevision: replacement.revision }, async () => authorized);
    expect(nextDecision.proposalResponse?.id).toBeDefined();
    expect(nextDecision.proposalResponse?.id).not.toBe(accepted.proposalResponse?.id);
    const history = await repository.listContainersInSection<ConfidentialStorageDoc>(collectionName, 'appointment-proposal-responses');
    expect(history.map(record => record.id)).toEqual(expect.arrayContaining([responses[0].id, nextDecision.proposalResponse!.id]));
    expect(history).toHaveLength(2);
  });

  it('releases a declined slot once and cannot touch its next reservation on retry', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const input = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'declined' as const,
    };
    const decline = await reservation.respondToOffer(input, async () => authorized);
    expect(decline).toMatchObject({ proposalResponse: { resourceType: 'AppointmentResponse', meta: { claims: {
      'AppointmentResponse.actor': [requester],
      'AppointmentResponse.part-status': ['declined'],
    } } } });
    await expect(reservation.respondToOffer({ ...input, response: 'cancelled' }, async () => authorized)).rejects.toThrow(/revision/i);
    const notices = await repository.listContainersInSection<ConfidentialStorageDoc>(
      collectionName, `appointment-communications-${selection.appointmentId}`,
    );
    expect(notices.map(notice => notice.jwe?.payload.claims[CommunicationClaim.NoteText])).toEqual(
      expect.arrayContaining(['Appointment proposal', 'Appointment proposal declined']),
    );
    expect(decline).toMatchObject({ revision: 2, appointment: { meta: { claims: { 'Appointment.status': ['cancelled'] } } } });
    const newSelection = { ...selection, appointmentId: 'new-donor' };
    const newAuthority = { ...authorized, subjectReference: 'Patient/donor-two' };
    const next = await reservation.reserve(newSelection, async () => newAuthority);
    await expect(reservation.respondToOffer(input, async () => authorized)).resolves.toEqual(decline);
    await expect(reservation.reserve(newSelection, async () => newAuthority)).resolves.toEqual(next);
    await expect(reservation.reserve({ ...selection, appointmentId: 'other' }, async () => authorized)).rejects.toThrow(/unavailable/i);
  });

  it('schedules the four future booking windows and delivers each due reminder once through Communications', async () => {
    now = Date.parse('2029-11-25T00:00:00Z');
    const offer = await reservation.reserve(selection, async () => authorized);
    const accept = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'accepted' as const,
    };
    const accepted = await reservation.respondToOffer(accept, async () => authorized);
    await expect(reservation.respondToOffer(accept, async () => authorized)).resolves.toEqual(accepted);
    const getTasks = () => repository.listContainersInSection<ConfidentialStorageDoc>(collectionName, 'appointment-reminder-tasks');
    const times = ['2029-12-03T09:00:00.000Z', '2029-12-26T09:00:00.000Z', '2030-01-01T09:00:00.000Z', '2030-01-02T08:00:00.000Z'];
    const tasks = await getTasks();
    expect(tasks.map(task => task.jwe?.payload.claims[TaskClaim.ScheduledAt]?.[0]).sort()).toEqual(times);
    expect(tasks.every(task => task.jwe?.payload.claims[TaskClaim.For]?.[0] === requester)).toBe(true);
    const tick = () => reservation.runDueAppointmentReminders(vaultId);
    const getReminders = async () => (await repository.listContainersInSection<ConfidentialStorageDoc>(
      collectionName, `appointment-communications-${selection.appointmentId}`,
    )).filter(notice => notice.jwe?.payload.claims[CommunicationClaim.Category] === CommunicationCategoryCodes.Reminder.attributeValue);
    await tick();
    expect(await getReminders()).toHaveLength(0);
    now = Date.parse(times[0]);
    await Promise.all([tick(), tick()]);
    expect(await getReminders()).toHaveLength(1);
    expect((await getTasks()).filter(task => task.status === 'active')).toHaveLength(3);
    const moved = await reservation.reserve({
      ...selection, slotReference: 'Slot/plasma-two',
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: accepted.revision },
    }, async () => authorized);
    expect((await getTasks()).filter(task => task.status === 'active')).toHaveLength(0);
    now = Date.parse(times[1]);
    await tick();
    expect(await getReminders()).toHaveLength(1);
    const rebooked = await reservation.respondToOffer({
      ...accept, slotReference: 'Slot/plasma-two', expectedRevision: moved.revision,
    }, async () => authorized);
    expect((await getTasks()).filter(task => task.status === 'active')).toHaveLength(3);
    await reservation.respondToOffer({
      ...accept, slotReference: 'Slot/plasma-two', expectedRevision: rebooked.revision, response: 'cancelled',
    }, async () => authorized);
    now = Date.parse('2030-01-03T08:30:00Z');
    await tick();
    expect(await getReminders()).toHaveLength(1);
    expect((await getTasks()).filter(task => task.status === 'active')).toHaveLength(0);
  });

  it('delivers every due window for a booking that keeps the same slot', async () => {
    now = Date.parse('2029-11-25T00:00:00Z');
    const offer = await reservation.reserve(selection, async () => authorized);
    await reservation.respondToOffer({
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'accepted',
    }, async () => authorized);
    for (const due of ['2029-12-03T09:00:00Z', '2029-12-26T09:00:00Z', '2030-01-01T09:00:00Z', '2030-01-02T08:00:00Z']) {
      now = Date.parse(due);
      await expect(reservation.runDueAppointmentReminders(vaultId)).resolves.toBe(1);
      await expect(reservation.runDueAppointmentReminders(vaultId)).resolves.toBe(0);
    }
    const notices = await repository.listContainersInSection<ConfidentialStorageDoc>(
      collectionName, `appointment-communications-${selection.appointmentId}`,
    );
    expect(notices.filter(notice => notice.jwe?.payload.claims[CommunicationClaim.Category] === CommunicationCategoryCodes.Reminder.attributeValue))
      .toHaveLength(4);
  });

  it('allows the booked donor to cancel and reuses the slot without replay affecting the new recipient', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const accepted = await reservation.respondToOffer({
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'accepted',
    }, async () => authorized);
    const request = { appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: accepted.revision, response: 'cancelled' as const };
    await expect(reservation.respondToOffer(request, async () => ({ ...authorized, subjectReference: 'Patient/foreign' })))
      .rejects.toThrow(/authority/i);
    const cancelled = await reservation.respondToOffer(request, async () => authorized);
    expect(cancelled).toMatchObject({ revision: 3, appointment: { meta: { claims: { 'Appointment.status': ['cancelled'] } } } });
    const newSelection = { ...selection, appointmentId: 'after-cancellation' };
    const newAuthority = { ...authorized, subjectReference: 'Patient/another' };
    const next = await reservation.reserve(newSelection, async () => newAuthority);
    await expect(reservation.respondToOffer(request, async () => authorized)).resolves.toEqual(cancelled);
    await expect(reservation.reserve(newSelection, async () => newAuthority)).resolves.toEqual(next);
  });

  it('allows the owning centre to withdraw a pending offer using its exact revision', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const centre = { vaultId, organizationReference, kind: 'centre' as const };
    const input = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'cancelled' as const,
    };
    await expect(reservation.respondToOffer(input, async () => authorized)).rejects.toThrow(/revision/i);
    await expect(reservation.respondToOffer(input, async () => ({ ...centre, organizationReference: 'Organization/foreign' })))
      .rejects.toThrow(/authority/i);
    await expect(reservation.respondToOffer({ ...input, response: 'accepted' }, async () => centre)).rejects.toThrow(/revision/i);
    const withdrawn = await reservation.respondToOffer(input, async () => centre);
    expect(withdrawn).toMatchObject({ revision: 2, appointment: { meta: { claims: { 'Appointment.status': ['cancelled'] } } } });
    const slot = await repository.get<ConfidentialStorageDoc>(collectionName, 'plasma-one', 'slots');
    expect(slot?.jwe?.payload.claims['Slot.status']).toEqual(['free']);
  });

  it('lets the owning centre book a donor request, record arrival and fulfil the appointment', async () => {
    const centre = { vaultId, organizationReference, kind: 'centre' as const };
    const staff = async () => centre;
    const donor = async () => ({ ...authorized, requestedBy: 'subject' as const });
    const requested = await reservation.reserve(selection, donor);
    const input = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference, expectedRevision: requested.revision,
    };
    await expect(reservation.respondToOffer({ ...input, response: 'accepted' }, donor)).rejects.toThrow(/revision/i);
    const booked = await reservation.respondToOffer({ ...input, response: 'accepted' }, staff);
    expect(booked).toMatchObject({ revision: 2, appointment: { meta: { claims: { 'Appointment.status': ['booked'] } } } });

    const record = { ...input, expectedRevision: booked.revision };
    await expect(reservation.respondToOffer({ ...record, response: 'fulfilled' }, staff)).rejects.toThrow(/revision/i);
    await expect(reservation.respondToOffer({ ...record, response: 'arrived' }, donor)).rejects.toThrow(/authority/i);
    await expect(reservation.respondToOffer({ ...record, response: 'arrived' },
      async () => ({ ...centre, organizationReference: 'Organization/foreign' }))).rejects.toThrow(/authority/i);
    const arrived = await reservation.respondToOffer({ ...record, response: 'arrived' }, staff);
    expect(arrived).toMatchObject({ revision: 3, appointment: { meta: { claims: { 'Appointment.status': ['arrived'] } } } });
    await expect(reservation.respondToOffer({ ...record, response: 'arrived' }, staff)).resolves.toEqual(arrived);
    await expect(reservation.respondToOffer({ ...record, response: 'fulfilled' }, staff)).rejects.toThrow(/revision/i);

    const close = { ...input, expectedRevision: arrived.revision, response: 'fulfilled' as const };
    const complete = await reservation.respondToOffer(close, staff);
    expect(complete).toMatchObject({ revision: 4, appointment: { meta: { claims: { 'Appointment.status': ['fulfilled'] } } } });
    await expect(reservation.respondToOffer(close, staff)).resolves.toEqual(complete);
    const slot = await repository.get<ConfidentialStorageDoc>(collectionName, 'plasma-one', 'slots');
    expect(slot?.jwe?.payload.claims['Slot.status']).toEqual(['busy']);
    await expect(reservation.reserve({ ...selection, appointmentId: 'another' }, donor)).rejects.toThrow(/unavailable/i);
  });

  it('commits only one of two concurrent opposite replies', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const input = {
      appointmentId: selection.appointmentId, slotReference: selection.slotReference, expectedRevision: offer.revision,
    };
    const [accept, decline] = await Promise.allSettled([
      reservation.respondToOffer({ ...input, response: 'accepted' }, async () => authorized),
      reservation.respondToOffer({ ...input, response: 'declined' }, async () => authorized),
    ]);
    expect([accept, decline].filter(result => result.status === 'fulfilled')).toHaveLength(1);
    const final = accept.status === 'fulfilled' ? 'booked' : 'cancelled';
    const appointment = await repository.get<ConfidentialStorageDoc>(collectionName, selection.appointmentId, 'appointments');
    const slot = await repository.get<ConfidentialStorageDoc>(collectionName, 'plasma-one', 'slots');
    expect(appointment?.sequence).toBe(2);
    expect(appointment?.jwe?.payload.claims['Appointment.status']).toEqual([final]);
    expect(slot?.jwe?.payload.claims['Slot.status']).toEqual([final === 'booked' ? 'busy' : 'free']);
  });

  it('rejects an old offer response after moving an appointment and leaves the new offer pending', async () => {
    const offer = await reservation.reserve(selection, async () => authorized);
    const nextSlot = 'Slot/plasma-two';
    const moved = await reservation.reserve({
      ...selection, slotReference: nextSlot,
      replacement: { previousSlotReference: selection.slotReference, expectedRevision: offer.revision },
    }, async () => authorized);
    await expect(reservation.respondToOffer({
      appointmentId: selection.appointmentId, slotReference: selection.slotReference,
      expectedRevision: offer.revision, response: 'accepted',
    }, async () => authorized)).rejects.toThrow(/revision/i);
    const accepted = await reservation.respondToOffer({
      appointmentId: selection.appointmentId, slotReference: nextSlot, expectedRevision: moved.revision, response: 'accepted',
    }, async () => authorized);
    expect(accepted).toMatchObject({ revision: 3, appointment: { meta: { claims: {
      'Appointment.slot': [nextSlot], 'Appointment.status': ['booked'],
    } } } });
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
