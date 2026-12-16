// Flow contract: a signed reply must name the current registered individual controller's verified client and key. The controller's protected licence resolves the exact donor in the home index, and the organization selection resolves through the local tenant registry. Donor reservations use the same controller, exact registry destination and current managed Slot. A replacement search only reveals future free slots for the current donor, service and revision. Initial discovery returns the published Place and Service, and only the future free times on their exact calendar. Attendance creates a distinct response for the booked slot and is never carried to a replacement. The registered donor can read each committed transition as one Communication on the individual provider. A signed centre proposal decision returns and reads back the same AppointmentResponse without marking attendance.
import { beforeEach, expect, it, jest } from '@jest/globals';
import { HealthcareActorRoleCodes, HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { buildIndividualDidWeb, buildIndividualMemberDidWeb, buildSecureIdValueIndividual, buildSecureIdValueMember } from 'sos-data-utils-ts/hosted-did';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { deriveDeterministicEcJwkPair } from '../../utils/deterministic-jwt-fixtures';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { ClaimsDirectoryServiceSchemaorg as Service, ClaimsPlaceSchemaorg as Place } from 'sos-data-utils-ts/place-service-directory';
import { SchedulingAppointmentReservation } from '../../../managers/SchedulingAppointmentReservation';
import { CommunicationManager } from '../../../managers/CommunicationManager';
import { CommunicationCategoryCodes, CommunicationClaim } from 'fhir-data-utils-ts';
import { buildCommunicationParticipantSearchParameters } from 'fhir-data-utils-ts/communication-participant-search';
import { SchedulingManager } from '../../../managers/SchedulingManager';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { computeJwkThumbprint, toBaseJwk } from '../../../gdc-backend-utils-node/jwk-thumbprint';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { LICENSE_USER_CLASS_INDIVIDUAL } from '../../../constants/domain';
import { individualMemberAssurance, registeredIndividualControllerMethods } from '../../../services/registered-individual-member-authority';
import { getEnvSectionId } from '../../../utils/section-env';
import { getTenantVaultId } from '../../../utils/tenant';
import { readRegisteredAppointmentNotices, requireAppointmentAttendanceAuthority, requireAppointmentDonorReservationAuthority, requireAppointmentInboxAuthority, requireAppointmentReplyAuthority, requireAppointmentAvailabilityAuthority, requireRegisteredTaskSearchAuthority } from '../../../utils/appointment-scheduling-authority';

const recipientProvider = examples.subjectCardProviders.humanIndexDid;
const organizationDid = examples.didWeb;
const sector = 'health-care';
const homeVault = getTenantVaultId(sector, 'recipient-index');
const clinicVault = getTenantVaultId(sector, 'collection-centre');
const clientId: string = examples.resourceUuid;
const licenseId = examples.demoOrganizationUuids.healthCare;
const subjectId = examples.demoOrganizationUuids.publicSafety;
const subjectDid = buildIndividualDidWeb({
  providerDidWeb: recipientProvider, secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
  secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: subjectId }),
});
const actorDid = buildIndividualMemberDidWeb({
  individualDidWeb: subjectDid, roleType: HealthcareActorRoles.Controller.split('|')[0], roleValue: HealthcareActorRoleCodes.Controller,
  memberId: buildSecureIdValueMember({ secureIdTypeMember: SecureIdTypesIndividual.Phone, privateIdValueMember: examples.phoneE164 }),
});
const signingKey = deriveDeterministicEcJwkPair({ seed: clientId, purpose: subjectId }).publicJwk;
const repository = new VaultMemRepository();
const kms = {
  protectAttributesNameAndValue: async (attributes: unknown) => attributes,
  protectConfidentialData: async ({ content, ...document }: ConfidentialStorageDoc) => ({ ...document, jwe: { payload: content } }),
  unprotectConfidentialData: async (document: ConfidentialStorageDoc) => document.jwe?.payload,
} as unknown as IKmsService;
const registry = {
  getTenantDid: async (vaultId: string) => vaultId === homeVault ? recipientProvider : organizationDid,
  getTenantJurisdiction: async () => 'CA',
  findTenantVaultIdByDid: async (did: string) => did === organizationDid ? clinicVault : undefined,
  isTenantOperational: async () => true,
};
const resolveSubject = jest.fn(async (_input: unknown) => ({ kind: 'person' as const, reference: subjectDid }));

beforeEach(async () => {
  repository.clear();
  resolveSubject.mockClear();
  await repository.put(homeVault, [{
    id: clientId, sequence: 1, status: 'active', jwe: { payload: {
      clientId, actorDid, profileDid: actorDid, authorizedSubjectDid: subjectDid, licenseId,
      authenticatedSubject: 'registered-donor', authenticatedTelephone: examples.phoneE164,
      jwks: { keys: [signingKey] },
    } },
  }], getEnvSectionId('device-profiles'));
  await repository.put(homeVault, [{
    id: licenseId, sequence: 1, status: 'active', jwe: { payload: {
      id: licenseId, status: 'active', userClass: LICENSE_USER_CLASS_INDIVIDUAL, exp: Math.floor(Date.now() / 1000) + 3600,
      issuedToRole: HealthcareActorRoles.Controller, issuedToPhone: examples.phoneE164, authorizedSubjectDid: subjectDid,
      subjectId, deviceBindings: [{ clientId, status: 'active' }],
    } },
  }], getEnvSectionId('device-licenses'));
});

async function request() {
  return {
    organizationDid, vaultRepository: repository, kmsService: kms, tenantManager: registry, resolveSubject,
    job: {
      tenantId: 'recipient-index', jurisdiction: 'CA', sector, action: '_respond', format: 'org.hl7.fhir.api',
      section: 'individual', resourceType: 'Appointment',
      authenticatedTransport: { kind: 'registered-didcomm', actorDid, signedClientId: clientId, signingKeyId: signingKey.kid,
        signingKeyThumbprint: await computeJwkThumbprint(toBaseJwk(signingKey)) },
      content: { iss: actorDid, aud: recipientProvider, client_id: clientId, thid: 'signed-donor-reply',
        meta: { bearer: { jwt: { payload: {
          iss: recipientProvider, sub: actorDid, client_id: clientId, exp: Math.floor(Date.now() / 1000) + 3600,
          acr: individualMemberAssurance, amr: registeredIndividualControllerMethods,
        } } } },
      },
    },
  };
}

it('derives the exact donor and destination from current protected records', async () => {
  await expect(requireAppointmentReplyAuthority(await request() as any)).resolves.toEqual({
    vaultId: clinicVault, organizationReference: 'Organization/collection-centre', subjectReference: subjectDid,
  });
  expect(resolveSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid, licensedId: subjectId });
});

it('rejects a rotated key, mismatched token client, or inactive licence before resolving the subject', async () => {
  const valid = await request();
  const foreignKey = { ...valid.job.authenticatedTransport, signingKeyThumbprint: 'no-longer-registered' };
  await expect(requireAppointmentReplyAuthority({ ...valid, job: { ...valid.job, authenticatedTransport: foreignKey } } as any)).rejects.toThrow(/authority/i);
  const mismatch = await request();
  mismatch.job.content.meta.bearer.jwt.payload.client_id = licenseId;
  await expect(requireAppointmentReplyAuthority(mismatch as any)).rejects.toThrow(/authority/i);
  await repository.put(homeVault, [{ id: licenseId, sequence: 2, status: 'inactive' }], getEnvSectionId('device-licenses'));
  await expect(requireAppointmentReplyAuthority(valid as any)).rejects.toThrow(/authority/i);
  expect(resolveSubject).not.toHaveBeenCalled();
});

it('resolves a signed appointment search only to the current licensed home subject', async () => {
  const submitted = await request();
  const search = { ...submitted, job: { ...submitted.job, action: '_search' } };
  await expect(requireAppointmentInboxAuthority(search as any)).resolves.toEqual({ vaultId: homeVault, subjectReference: subjectDid });
  expect(resolveSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid, licensedId: subjectId });
  resolveSubject.mockClear();
  await expect(requireAppointmentInboxAuthority({ ...search, job: {
    ...search.job, authenticatedTransport: undefined,
  } } as any)).rejects.toThrow(/authority/i);
  expect(resolveSubject).not.toHaveBeenCalled();
});

it('binds registered Task search to the licensed subject and only that subject’s verified alias', async () => {
  const submitted = await request();
  const printed = 'did:web:printed-appointment-card.example';
  const resolveVerifiedSubject = jest.fn(async ({ subjectDid: requested }: { vaultId: string; subjectDid: string; licensedId?: string }) =>
    [subjectDid, printed].includes(requested) ? { kind: 'person' as const, reference: subjectDid } : undefined);
  const binding = { ...submitted, resolveSubject: resolveVerifiedSubject,
    job: { ...submitted.job, action: '_search', resourceType: 'Task' },
  };
  for (const subjectReference of [subjectDid, printed]) {
    await expect(requireRegisteredTaskSearchAuthority({ ...binding, subjectReference } as any))
      .resolves.toEqual({ subjectReference, providerDid: recipientProvider });
  }
  expect(resolveVerifiedSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid, licensedId: subjectId });
  expect(resolveVerifiedSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid: printed });
  await expect(requireRegisteredTaskSearchAuthority({ ...binding, subjectReference: 'did:web:foreign.example' } as any))
    .rejects.toThrow(/subject authority/i);
  await expect(requireRegisteredTaskSearchAuthority({ ...binding, subjectReference: subjectDid, job: {
    ...binding.job, authenticatedTransport: undefined,
  }} as any)).rejects.toThrow(/authority/i);
});

it('holds the selected published slot through the registered donor worker and reads it back through the same provider', async () => {
  const submitted = await request();
  const tenants = {
    ...registry, tenantExists: async () => true, getCollectionName: async (vaultId: string) => vaultId,
  };
  const reservations = new SchedulingAppointmentReservation(repository, kms, tenants);
  const dependencies = { vaultRepository: repository, kmsService: kms, tenantManager: tenants, resolveSubject };
  const manager = new SchedulingManager({
    resourceType: 'Appointment', repository, kms, tenantManager: tenants,
    appointmentInbox: { reservations, authorize: job => requireAppointmentInboxAuthority({ ...dependencies, job }) },
    appointmentReplies: {
      reservations, authorize: (job, { organizationDid }) => requireAppointmentReplyAuthority({ ...dependencies, job, organizationDid }),
    },
    appointmentAttendance: {
      reservations, authorize: (job, { organizationDid }) => requireAppointmentAttendanceAuthority({ ...dependencies, job, organizationDid }),
    },
    appointmentAvailability: {
      reservations, authorize: (job, selection) => requireAppointmentAvailabilityAuthority({ ...dependencies, job, selection }),
    },
    appointmentDonorReservations: {
      reservations, authorize: (job, selection) => requireAppointmentDonorReservationAuthority({ ...dependencies, job, ...selection }),
    },
  });
  const put = async (section: string, id: string, payload: object) =>
    repository.put(clinicVault, [{ id, sequence: 1, status: 'active', jwe: { payload } }], section);
  const owner = 'Organization/collection-centre';
  const location = 'Location/donation-room';
  const service = 'HealthcareService/plasma';
  const schedule = 'Schedule/plasma-calendar';
  const slot = 'Slot/plasma-one';
  await put('places', 'donation-room', { resource: { resourceType: 'Place', id: 'donation-room', meta: { claims: {
    [Place.identifier]: ['donation-room'], [Place.ownerIdentifier]: [organizationDid], [Place.addressCountry]: ['CA'],
  } } } });
  await put('services', 'plasma', { resource: { resourceType: 'Service', id: 'plasma', meta: { claims: {
    [Service.identifier]: ['plasma'], [Service.providerIdentifier]: ['collection-centre'],
    [Service.placeIdentifier]: ['donation-room'], [Service.serviceType]: ['plasma'],
  } } } });
  await put('healthcare-services', 'plasma', { claims: {
    'HealthcareService.identifier': ['plasma'], 'HealthcareService.active': ['true'], 'HealthcareService.organization': [owner],
    'HealthcareService.location': [location], 'HealthcareService.appointment-required': ['true'], 'HealthcareService.service-type': ['plasma'],
  } });
  await put('locations', 'donation-room', { claims: { 'Location.identifier': ['donation-room'], 'Location.status': ['active'],
    'Location.organization': [owner] } });
  await put('schedules', 'plasma-calendar', { claims: { 'Schedule.identifier': ['plasma-calendar'], 'Schedule.active': ['true'],
    'Schedule.actor': [service, location] } });
  await put('slots', 'plasma-one', { claims: { 'Slot.identifier': ['plasma-one'], 'Slot.status': ['free'],
    'Slot.schedule': [schedule], 'Slot.start': ['2099-01-03T10:00:00Z'], 'Slot.end': ['2099-01-03T11:00:00Z'] } });

  const base = submitted.job as unknown as Parameters<typeof manager.process>[0];
  const directory = { tenantId: 'collection-centre', sector, jurisdiction: 'CA' };
  const discover = { ...base, action: '_availability', content: { ...base.content!, body: { directory } } };
  await repository.put(clinicVault, [{ id: 'public-free-slot', sequence: 1, status: 'active',
    jwe: { payload: { claims: { 'Slot.identifier': ['public-free-slot'], 'Slot.status': ['free'],
      'Slot.schedule': [schedule], 'Slot.start': ['2099-01-05T10:00:00Z'], 'Slot.end': ['2099-01-05T11:00:00Z'] } } },
    indexed: { attributes: [{ name: 'Slot.status', value: 'free' }, { name: 'Slot.schedule', value: schedule }] },
  }, { id: 'private-slot', sequence: 1, status: 'active',
    jwe: { payload: { claims: { 'Slot.identifier': ['private-slot'], 'Slot.status': ['free'],
      'Slot.schedule': ['Schedule/internal-calendar'], 'Slot.start': ['2099-01-05T10:00:00Z'], 'Slot.end': ['2099-01-05T11:00:00Z'] } } },
    indexed: { attributes: [{ name: 'Slot.status', value: 'free' }, { name: 'Slot.schedule', value: 'Schedule/internal-calendar' }] },
  }], 'slots');
  await put('schedules', 'internal-calendar', { claims: { 'Schedule.identifier': ['internal-calendar'],
    'Schedule.active': ['true'], 'Schedule.actor': ['HealthcareService/private-service', location] } });
  await expect(manager.process(discover)).resolves.toMatchObject({ body: { type: 'searchset', data: [
    { resource: { resourceType: 'Place', id: 'donation-room' } },
    { resource: { resourceType: 'Service', id: 'plasma' } },
    { meta: { organizationDid, serviceReference: service, locationReference: location }, resource: { resourceType: 'Slot', id: 'public-free-slot' } },
  ] } });
  const foreign = { ...discover, content: { ...discover.content, body: { directory: { ...directory, jurisdiction: 'ES' } } } };
  await expect(manager.process(foreign)).rejects.toThrow(/authority/i);
  const unsignedDiscovery = { ...discover, authenticatedTransport: undefined };
  await expect(manager.process(unsignedDiscovery)).rejects.toThrow(/authority/i);
  // Remove the independent discovery fixture before exercising the reservation and replacement below.
  await repository.delete(clinicVault, 'public-free-slot', 'slots');

  const selection = { appointmentId: examples.resourceUuid, organizationDid, locationReference: location, serviceReference: service,
    scheduleReference: schedule, slotReference: slot };
  const booking = { ...base, action: '_reserve', content: { ...base.content!, body: selection } };
  await expect(manager.process({ ...booking, content: { ...booking.content, body: { ...selection, subjectReference: 'Patient/foreign' } } }))
    .rejects.toThrow(/invalid appointment reservation selection/i);
  await expect(manager.process({ ...booking, content: { ...booking.content, body: { ...selection, organizationDid: recipientProvider } } }))
    .rejects.toThrow(/authority/i);
  const unsigned = { ...booking, authenticatedTransport: undefined };
  await expect(manager.process(unsigned)).rejects.toThrow(/authority/i);
  const booked = await manager.process(booking);
  expect(booked.body).toMatchObject({ data: [{ meta: { revision: 1 }, resource: { id: selection.appointmentId, meta: { claims: {
    'Appointment.subject': [subjectDid], 'Appointment.status': ['proposed'], 'Appointment.slot': [slot],
  } } } }] });
  await expect(manager.process(booking)).resolves.toMatchObject({ body: booked.body });
  const held = await repository.get<ConfidentialStorageDoc>(clinicVault, 'plasma-one', 'slots');
  expect(held?.jwe?.payload.claims['Slot.status']).toEqual(['busy-tentative']);

  const browse = { ...base, action: '_search', content: { ...base.content!, body: { resourceType: 'Bundle', type: 'batch',
    data: [{ resource: { resourceType: 'Appointment', id: 'search', meta: { claims: { 'Appointment.subject': subjectDid } } } }],
  } } };
  await expect(manager.process(browse)).resolves.toMatchObject({ body: { data: [{
    meta: { organizationDid, revision: 1 }, resource: { id: selection.appointmentId },
  }] } });

  const replacementSlot = 'plasma-two';
  const nextSlotClaims = {
    'Slot.identifier': [replacementSlot], 'Slot.status': ['free'], 'Slot.schedule': [schedule],
    'Slot.start': ['2099-01-04T10:00:00Z'], 'Slot.end': ['2099-01-04T11:00:00Z'],
  };
  await repository.put(clinicVault, [
    { id: replacementSlot, sequence: 1, status: 'active', jwe: { payload: { claims: nextSlotClaims } },
      indexed: { attributes: [{ name: 'Slot.status', value: 'free' }, { name: 'Slot.schedule', value: schedule }] } },
    { id: 'foreign-slot', sequence: 1, status: 'active', jwe: { payload: { claims: { ...nextSlotClaims,
      'Slot.identifier': ['foreign-slot'], 'Slot.schedule': ['Schedule/whole-blood'],
    } } }, indexed: { attributes: [{ name: 'Slot.status', value: 'free' }, { name: 'Slot.schedule', value: 'Schedule/whole-blood' }] } },
  ], 'slots');
  const lookup = (expectedRevision: number) => ({ ...base, action: '_availability', content: { ...base.content!, body: {
    organizationDid, appointmentId: selection.appointmentId, expectedRevision,
  } } });
  await expect(manager.process(lookup(1))).resolves.toMatchObject({ body: { type: 'searchset', data: [
    { meta: { locationReference: location, serviceReference: service }, resource: { resourceType: 'Slot', id: replacementSlot } },
  ] } });
  await expect(manager.process(lookup(2))).rejects.toThrow(/revision/i);
  const unsignedLookup = { ...lookup(1), authenticatedTransport: undefined };
  await expect(manager.process(unsignedLookup)).rejects.toThrow(/authority/i);
  const moved = await manager.process({ ...booking, content: { ...booking.content, body: {
    ...selection, slotReference: `Slot/${replacementSlot}`, replacement: { previousSlotReference: slot, expectedRevision: 1 },
  } } });
  expect(moved.body).toMatchObject({ data: [{ meta: { revision: 2 }, resource: { id: selection.appointmentId, meta: { claims: {
    'Appointment.status': ['proposed'], 'Appointment.slot': [`Slot/${replacementSlot}`],
  } } } }] });
  await expect(manager.process(lookup(1))).rejects.toThrow(/revision/i);
  const released = await repository.get<ConfidentialStorageDoc>(clinicVault, 'plasma-one', 'slots');
  expect(released?.jwe?.payload.claims['Slot.status']).toEqual(['free']);


  const movedSlot = `Slot/${replacementSlot}`;
  const centre = async () => ({ vaultId: clinicVault, organizationReference: owner, kind: 'centre' as const });
  const accepted = await reservations.respondToOffer({
    appointmentId: selection.appointmentId, slotReference: movedSlot, expectedRevision: 2, response: 'accepted',
  }, centre);
  const confirm = { ...base, action: '_confirm-attendance', content: { ...base.content!, body: {
    organizationDid, appointmentId: selection.appointmentId, slotReference: movedSlot, expectedRevision: accepted.revision,
  } } };
  const unsignedConfirmation = { ...confirm, authenticatedTransport: undefined };
  const foreignSlot = { ...confirm, content: { ...confirm.content, body: { ...confirm.content.body, slotReference: slot } } };
  const confirmed = await manager.process(confirm);
  expect(confirmed.body).toMatchObject({ type: 'transaction-response', data: [{
    resource: { resourceType: 'AppointmentResponse', meta: { claims: {
      'AppointmentResponse.appointment': [`Appointment/${selection.appointmentId}`], 'AppointmentResponse.actor': [subjectDid],
      'AppointmentResponse.part-status': ['accepted'], 'AppointmentResponse._lastUpdated': [expect.any(String)],
    } } }, meta: { revision: 3, slotReference: movedSlot },
  }] });
  await expect(manager.process(confirm)).resolves.toMatchObject({ body: confirmed.body });
  await expect(manager.process(unsignedConfirmation)).rejects.toThrow(/authority/i);
  await expect(manager.process(foreignSlot)).rejects.toThrow(/revision/i);
  const afterConfirmation = await manager.process(browse);
  expect(afterConfirmation.body).toMatchObject({ data: [{
    meta: { organizationDid, revision: 3, attendanceConfirmedAt: expect.any(String), canConfirmAttendance: false },
    resource: { meta: { claims: { 'Appointment.status': ['booked'], 'Appointment.slot': [movedSlot] } } },
  }] });
  const staffSearch = { ...browse, tenantId: 'collection-centre', section: 'organization', content: { ...browse.content,
    body: { data: [{ resource: { meta: { claims: {} } } }] },
  } };
  await expect(manager.process(staffSearch)).resolves.toMatchObject({ body: { data: [{ meta: { revision: 3,
    attendanceConfirmedAt: expect.any(String) } }] } });
  await manager.process({ ...booking, content: { ...booking.content, body: {
    ...selection, replacement: { previousSlotReference: movedSlot, expectedRevision: 3 },
  } } });
  await expect(manager.process(confirm)).rejects.toThrow(/revision/i);
  const afterMove = (await manager.process(browse)).body as { data: Array<{ meta: Record<string, unknown> }> };
  expect(afterMove.data[0].meta).not.toHaveProperty('attendanceConfirmedAt');
  const cancel = { appointmentId: selection.appointmentId, slotReference: slot, expectedRevision: 4, response: 'cancelled' as const };
  const cancelAuthority = async () => ({ vaultId: clinicVault, organizationReference: owner, subjectReference: subjectDid });
  const cancelled = await reservations.respondToOffer(cancel, cancelAuthority);
  await expect(reservations.respondToOffer(cancel, cancelAuthority)).resolves.toEqual(cancelled);


  const inbox = new CommunicationManager({ vaultRepository: repository, kmsService: kms,
    tenantsCacheManager: tenants as unknown as ConstructorParameters<typeof CommunicationManager>[0]['tenantsCacheManager'],
    readAppointmentNotices: (job, subjectReference) => readRegisteredAppointmentNotices({ ...dependencies, job, subjectReference, reservations }),
  });
  const communicationSearch = { ...base, resourceType: 'Communication', action: '_search', content: { ...base.content!,
    body: buildCommunicationParticipantSearchParameters({ subject: subjectDid,
      searchParams: { [CommunicationClaim.Category]: CommunicationCategoryCodes.Notification.attributeValue },
    }),
  } };
  const notices = await inbox.process(communicationSearch);
  const rows = (notices.body as { data: Array<{ resource: { id: string; meta: { claims: Record<string, string> } } }> }).data;
  expect(rows).toHaveLength(6);
  expect(new Set(rows.map(row => row.resource.id)).size).toBe(6);
  expect(rows.map(row => row.resource.meta.claims[CommunicationClaim.NoteText])).toEqual(expect.arrayContaining([
    'Appointment requested', 'Appointment time changed', 'Appointment booked', 'Attendance confirmed', 'Appointment cancelled',
  ]));
  for (const row of rows) {
    expect(row.resource.meta.claims).toMatchObject({
      [CommunicationClaim.Subject]: subjectDid,
      [CommunicationClaim.ContentReference]: `Appointment/${selection.appointmentId}`,
    });
  }
  const unsignedNotices = { ...communicationSearch, authenticatedTransport: undefined };
  await expect(inbox.process(unsignedNotices)).resolves.toMatchObject({ body: { data: [] } });
  const foreignNotices = { ...communicationSearch, content: { ...communicationSearch.content, body: {
    ...buildCommunicationParticipantSearchParameters({ subject: 'Patient/foreign' }),
  } } };
  await expect(inbox.process(foreignNotices)).resolves.toMatchObject({ body: { data: [] } });
  const alertsOnly = { ...communicationSearch, content: { ...communicationSearch.content, body:
    buildCommunicationParticipantSearchParameters({ subject: subjectDid,
      searchParams: { [CommunicationClaim.Category]: CommunicationCategoryCodes.Alert.attributeValue },
    }),
  } };
  await expect(inbox.process(alertsOnly)).resolves.toMatchObject({ body: { data: [] } });

  const proposal = { ...selection, appointmentId: 'centre-proposal' };
  const offered = await reservations.reserve(proposal, async () => ({
    vaultId: clinicVault, organizationReference: owner, serviceReference: service, subjectReference: subjectDid,
    requestedBy: 'centre', recipientVaultId: homeVault, publication: { issuerDid: organizationDid, jurisdiction: 'CA' },
  }));
  const reply = { ...base, action: '_respond', content: { ...base.content!, body: {
    appointmentId: proposal.appointmentId, organizationDid, slotReference: slot, expectedRevision: offered.revision, response: 'accepted',
  } } };
  const unsignedReply = { ...reply, authenticatedTransport: undefined };
  await expect(manager.process(unsignedReply)).rejects.toThrow(/authority/i);
  const result = await manager.process(reply);
  const data = (result.body as { data: Array<{ meta: Record<string, unknown> }> }).data;
  expect(data).toEqual([expect.objectContaining({ meta: { revision: 2, proposalResponse: expect.objectContaining({
    resourceType: 'AppointmentResponse', id: expect.any(String), meta: { claims: expect.objectContaining({
      'AppointmentResponse.appointment': ['Appointment/centre-proposal'],
      'AppointmentResponse.actor': [subjectDid],
      'AppointmentResponse.part-status': ['accepted'],
    }) },
  }) } })]);
  for (const search of [browse, staffSearch]) {
    const reloaded = (await manager.process(search)).body as { data: Array<{ resource: { id: string }; meta: Record<string, unknown> }> };
    const booking = reloaded.data.find(row => row.resource.id === proposal.appointmentId);
    expect(booking).toBeDefined();
    expect(booking?.meta.proposalResponse).toEqual(data[0].meta.proposalResponse);
    expect(booking?.meta).not.toHaveProperty('attendanceConfirmedAt');
  }
});
