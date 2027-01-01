// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// The provider vault shares assignments across presenters and keeps a protected copy in the assigned patient's index.
// A qualifying emergency responder can read a different organization's measurements for the exact patient while the incident consent is current.
// A current clinical reader can read their organization's own attributed captures without gaining access to another owner's readings or corrections.
// An authenticated collection commits together, and a conflict on a later reading leaves all earlier readings in that request uncommitted.
// A currently registered card controller can publish only to an opted-in personal device, for that exact card and its declared metrics.
import { createHmac, randomUUID } from 'node:crypto';
import express from 'express';
import request from 'supertest';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { createPatientDeviceAssociationClient } from 'sos-sdk-core-ts/patient-device-association-client';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildVitalSignObservation, ObservationClaim, projectVitalSignObservationR4 } from 'fhir-data-utils-ts/vital-sign-observations';
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract';
import { JobStatus, type JobRequest } from 'sos-data-utils-ts/confidential-job';
import { HealthcareConsentPurposes, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { createPatientDeviceAssociationRuntime } from '../../../bootstrap/patient-device-association-runtime';
import { createPatientDeviceAssociationRouter, observationPath } from '../../../routes/patient-device-association';
import { createPatientDeviceCommunicationImport } from '../../../bootstrap/patient-device-communication-import';
import { createPatientDeviceAssociationMemoryRecords } from '../../../adapters/patient-device-association-records';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { individualMemberAssurance, registeredIndividualControllerMethods } from '../../../services/registered-individual-member-authority';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { getEnvSectionId } from '../../../utils/section-env';
import { getIndividualSectionId } from '../../../utils/individual-sections';
import type { RegisteredDidcommTransportEvidence } from '../../../utils/individual-registration-admission';

it.each([
  { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid },
  { kind: 'person', reference: example.subjectCardProviders.humanIndexDid },
] as const)('shares $kind associations across presenters and runtime recreation', async target => {
  const vaultRepository = new VaultMemRepository();
  const encrypted = new Map<string, unknown>();
  const hash = (value: string, scope: string) => createHmac('sha256', scope).update(value).digest('base64url');
  const logicalVaultId = example.tenantId;
  const physicalCollection = example.demoOrganizationUuids.animalCare;
  const reference = `urn:uuid:${example.wearableUuid}`;
  const clinicOrganization = `${example.didWeb}:cds-CA-BC:v1:${target.kind === 'animal' ? 'animal-care' : 'health-care'}`;
  const clinicianDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: clinicOrganization,
    role: target.kind === 'animal' ? HealthcareActorRoles.Veterinarian : HealthcareActorRoles.NursingProfessional,
    contactKind: 'phone', contact: example.phoneE164 });
  const responderDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: `${clinicOrganization}:emergency-provider`,
    role: target.kind === 'animal' ? HealthcareActorRoles.Veterinarian : HealthcareActorRoles.Paramedic,
    contactKind: 'phone', contact: example.firstContactPhoneE164 });
  const otherDevice = `urn:uuid:${example.organizationScopedResources.serviceUuid}`;
  const presenter = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: example.sector, subjectDid: target.reference };
  const measuredAt = example.organizationScopedResources.slotStart;
  const unlinkedAt = example.organizationScopedResources.slotEnd;
  let now: string = measuredAt;
  let registered = true;
  let emergencyConsentActive = true;
  let clinicalRegistrationActive = true;
  let ownerOrganizationDid: string | undefined;
  let otherRegistered = false;
  const patientReference = `Patient/${example.resourceUuid}`;
  const { subjectDid: _subjectDid, ...provider } = presenter;
  const senderDid = `${example.didWeb}:observation-sender`;
  const source = { ...provider, issuer: example.didWeb, reference, permittedKinds: ['temperature'] as const, senderDid };
  const reading = { kind: 'temperature' as const, entryId: example.resourceUuid, measuredAt, value: 38 };
  const start = (configureSender = true, publicationOptions: Record<string, unknown> = {}) => createPatientDeviceAssociationRuntime({
    recordsIn: (collection, section) => createPatientDeviceAssociationMemoryRecords(vaultRepository, collection, section),
    resolveCollection: async vaultId => vaultId === logicalVaultId ? physicalCollection : undefined,
    clock: () => new Date(now),
    resolvePatientReference: async ({ vaultId, subjectDid, kind }) =>
      vaultId === logicalVaultId && subjectDid === target.reference && kind === target.kind ? patientReference : undefined,
    kms: {
      getHmacBase64Url: async (value, scope) => hash(value, scope),
      protectAttributesNameAndValue: async (values, scope) => values.map(({ name, value }) => ({
        name: hash(name, scope), value: hash(String(value), scope),
      })),
      async protectConfidentialData({ content, ...record }, scope) {
        const ciphertext = hash(JSON.stringify(content), scope);
        encrypted.set(ciphertext, content);
        return { ...record, jwe: { ciphertext } };
      },
      async unprotectConfidentialData<T>(record: ConfidentialStorageDoc): Promise<T> {
        return encrypted.get(String(record.jwe?.ciphertext)) as T;
      },
    },
    authorization: {
      resolveTenant: async route => route.tenantId === provider.tenantId && route.sector === provider.sector
        && route.jurisdiction === provider.jurisdiction ? { issuer: example.didWeb, vaultId: logicalVaultId } : undefined,
      async verify(bearer) {
        if (['clinical-associate', 'clinical-read', 'other-clinic-read'].includes(bearer)) {
          const permission = bearer === 'clinical-associate' ? 'c' : 'r';
          return {
            iss: example.didWeb, aud: example.didWeb, sub: bearer === 'other-clinic-read' ? responderDid : clinicianDid,
            client_id: example.resourceUuid,
            scope: `organization/${ResourceTypesFhirR4.DeviceUseStatement}.${permission}?${new URLSearchParams({ subject: target.reference })}`,
            acr: professionalAssurance, ledger_verified: true, vp_token: 'synthetic-professional-presentation',
            purpose: HealthcareConsentPurposes.Treatment,
          };
        }
        const associationScope = `organization/Composition.cru?${new URLSearchParams({ subject: target.reference, section: HealthcareCoreSections.MedicalDevices.attributeValue })}`;
        const readingScope = `organization/Observation.r?${new URLSearchParams({ subject: target.reference, device: `Device/${example.wearableUuid}` })}`;
        if (bearer === 'emergency') return {
          iss: example.didWeb, aud: example.didWeb, sub: responderDid, client_id: example.resourceUuid,
          scope: `organization/Composition.rs?${new URLSearchParams({ subject: target.reference,
            section: target.kind === 'person' ? '*' : HealthcareCoreSections.VitalSigns.attributeValue })}`,
          acr: professionalAssurance, ledger_verified: true, emergency: true,
          break_glass_incident_id: example.resourceUuid, break_glass_authorization_id: example.wearableUuid,
          emergency_consent_id: example.organizationScopedResources.serviceUuid,
        };
        return {
          iss: example.didWeb, aud: example.didWeb, sub: `${example.didWeb}:${bearer}`, client_id: example.resourceUuid,
          scope: bearer.endsWith('-withdraw') ? `${associationScope} ${readingScope.replace('Observation.r?', 'Observation.u?')}`
            : bearer.endsWith('-readings') ? `${associationScope} ${readingScope}` : associationScope,
          ...(bearer.startsWith('personal') ? { acr: individualMemberAssurance, amr: registeredIndividualControllerMethods } :
            { acr: professionalAssurance, ledger_verified: true, vp_token: 'synthetic-professional-presentation',
              consent_ids: [example.organizationScopedResources.serviceUuid] }),
        };
      },
      verifyController: async () => target,
      verifyProfessional: async evidence => evidence.actorDid === clinicianDid && !clinicalRegistrationActive ? undefined : target,
      verifyEmergency: async evidence => emergencyConsentActive && evidence.actorDid === responderDid
        && evidence.subjectDid === target.reference ? target : undefined,
    },
    listDevices: async () => [
      ...(registered ? [{ reference, ...(ownerOrganizationDid && { ownerOrganizationDid }) }] : []),
      ...(otherRegistered ? [{ reference: otherDevice }] : []),
    ],
    ...(configureSender && { isObservationSender: (input: { issuer: string; reference: string; senderDid: string }) =>
      input.issuer === source.issuer && input.reference === reference && input.senderDid === senderDid }),
    ...publicationOptions,
  });
  const personal = { ...presenter, bearer: 'personal' };
  const professional = { ...presenter, bearer: 'professional' };
  const intent = { id: example.resourceUuid, deviceReference: reference };
  const commands = start();
  await expect(commands.associate(personal, { ...intent, deviceReference: `urn:uuid:${example.resourceUuid}` })).rejects.toThrow(/not available/i);
  await expect(commands.listAvailable(professional)).resolves.toEqual([{ reference }]);
  const association = await commands.associate(personal, intent);
  await expect(start().list(professional)).resolves.toEqual([association]);
  await expect(start().listAvailable(professional)).resolves.toEqual([]);
  await expect(vaultRepository.getAllSections(logicalVaultId)).resolves.toEqual([]);
  await expect(vaultRepository.getAllSections(physicalCollection)).resolves.toHaveLength(1);
  now = unlinkedAt;
  await commands.disassociate(professional, intent);
  await expect(start().list(personal)).resolves.toEqual([]);
  const [{ observation }] = await Promise.all([
    start().recordDeviceReading(source, reading), start().recordDeviceReading(source, reading),
  ]);
  expect(observation.primary.claims).toMatchObject({
    [ObservationClaim.Subject]: patientReference,
    [ObservationClaim.Device]: `Device/${example.wearableUuid}`,
    [ObservationClaim.EffectiveDateTime]: new Date(measuredAt).toISOString(),
  });
  await expect(start().recordDeviceReading(source, { ...reading, value: 39 })).rejects.toMatchObject({ status: '409' });
  const stored = await vaultRepository.listContainersInSection<ConfidentialStorageDoc>(
    physicalCollection, getIndividualSectionId(target.reference, 'patient-device-observations'),
  );
  expect(stored).toHaveLength(1);
  await expect(vaultRepository.listContainersInSection(
    physicalCollection, getEnvSectionId('patient-device-observations'),
  )).resolves.toEqual([]);
  expect(stored[0].content).toBeUndefined();
  expect(stored[0].indexed?.attributes).toContainEqual({
    name: hash(ObservationClaim.Subject, logicalVaultId), value: hash(patientReference, logicalVaultId),
  });
  expect(encrypted.get(String(stored[0].jwe?.ciphertext))).toEqual({ claims: observation.primary.claims });
  const query = { ...presenter, deviceReference: reference };
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional' })).rejects.toMatchObject({ status: '403' });
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional-readings', deviceReference: `urn:uuid:${example.resourceUuid}` }))
    .rejects.toMatchObject({ status: '403' });
  const page = await start().listDeviceObservations({ ...query, bearer: 'professional-readings' });
  expect(page.observations).toEqual([{ id: stored[0].id.replaceAll('_', '.'), resourceType: 'Observation',
    meta: { versionId: '0', claims: observation.primary.claims } }]);
  expect(page.next).toBeUndefined();
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).resolves.toEqual(page);
  ownerOrganizationDid = `${example.didWeb}:clinical-organization`;
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).rejects.toMatchObject({ status: '403' });
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional-readings' })).rejects.toMatchObject({ status: '403' });
  registered = false;
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).rejects.toMatchObject({ status: '403' });
  registered = true;
  ownerOrganizationDid = undefined;
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings', after: stored[0].id }))
    .resolves.toEqual({ observations: [], next: undefined });
  await expect(start().recordDeviceReading(source, { ...reading, measuredAt: unlinkedAt })).rejects.toThrow(/no active patient association/i);
  await expect(start().recordDeviceReading({ ...source, tenantId: example.wearableUuid }, reading)).rejects.toThrow(/provider/i);
  await expect(start().recordDeviceReading({ ...source, issuer: target.reference }, reading)).rejects.toThrow(/provider/i);
  registered = false;
  await expect(start().recordDeviceReading(source, reading)).rejects.toThrow(/unavailable/i);
  registered = true;

  otherRegistered = true;
  const otherIntent = { id: example.organizationScopedResources.serviceUuid, deviceReference: otherDevice };
  await commands.associate(personal, otherIntent);
  await Promise.all(Array.from({ length: 100 }, () => commands.recordDeviceReading(
    { ...source, reference: otherDevice }, { ...reading, entryId: randomUUID(), measuredAt: unlinkedAt },
  )));
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional-readings' })).resolves.toEqual(page);
  await commands.disassociate(personal, otherIntent);

  const firstAttempt = { ...intent, id: example.organizationScopedResources.serviceUuid };
  const secondAttempt = { ...intent, id: example.wearableUuid };
  const attempts = await Promise.allSettled([
    commands.associate(professional, firstAttempt),
    start().associate(personal, secondAttempt),
  ]);
  const accepted = attempts.filter(attempt => attempt.status === 'fulfilled');
  const denied = attempts.filter(attempt => attempt.status === 'rejected');
  expect(accepted).toHaveLength(1);
  expect(denied).toHaveLength(1);
  expect(denied[0].reason).toMatchObject({ message: 'The device is already associated.' });
  const next = accepted[0].value;
  await expect(start().list(personal)).resolves.toEqual([next]);
  await commands.disassociate(personal, { ...intent, id: next.id });
  await expect(start().list(professional)).resolves.toEqual([]);

  const readings = [example.organizationScopedResources.serviceUuid, example.wearableUuid].map(entryId => ({
    ...reading, entryId,
  }));
  const otherSubject = target.kind === 'person' ? example.subjectCardProviders.animalIndexDid : example.subjectCardProviders.humanIndexDid;
  await expect(start(false).recordDeviceReadingCollection(source, target.reference, readings)).rejects.toMatchObject({ status: '403' });
  const unauthorizedSource = { ...source, senderDid: otherSubject };
  await expect(start().recordDeviceReadingCollection(unauthorizedSource, target.reference, readings))
    .rejects.toMatchObject({ status: '403' });
  await expect(start().recordDeviceReadingCollection(source, otherSubject, readings)).rejects.toMatchObject({ status: '403' });
  await expect(start().recordDeviceReadingCollection(source, target.reference, [readings[0], readings[0]]))
    .rejects.toMatchObject({ status: '400' });
  await expect(start().recordDeviceReadingCollection(source, target.reference, [
    readings[0], { ...readings[1], measuredAt: unlinkedAt },
  ])).rejects.toThrow(/no active patient association/i);
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional-readings' })).resolves.toEqual(page);

  await expect(start().recordDeviceReadingCollection(source, target.reference, [
    readings[0], { ...reading, value: reading.value + 1 },
  ])).rejects.toMatchObject({ status: '409' });
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).resolves.toEqual(page);

  const mixedReadings = [readings[0], {
    kind: 'blood-pressure' as const, entryId: readings[1].entryId, measuredAt, systolic: 120, diastolic: 80,
  }];
  const collection = { resourceType: 'Bundle', type: BundleTypes.collection, entry: mixedReadings.map(item => ({
    resource: projectVitalSignObservationR4(buildVitalSignObservation({
      ...item, status: 'final', subjectReference: patientReference, deviceReference: `Device/${example.wearableUuid}`,
    })),
  })) };
  // The adapter receives ingress metadata after signature verification. Exercise the separate plaintext rejection here.
  const job: JobRequest & { authenticatedTransport: RegisteredDidcommTransportEvidence } = {
    ...provider, status: JobStatus.DRAFT, sequence: 0, id: randomUUID(), createdAtTimestamp: Date.now(),
    section: 'individual', format: 'org.hl7.fhir.r4', resourceType: ResourceTypesFhirR4.Communication, action: '_batch',
    contentType: 'application/x-www-form-urlencoded', content: {
      iss: senderDid, aud: source.issuer, jti: randomUUID(), thid: randomUUID(), type: 'org.hl7.fhir.r4.Bundle', body: {},
    },
    authenticatedTransport: { kind: 'registered-didcomm', actorDid: senderDid, signingKeyId: `${senderDid}#test`,
      signingKeyThumbprint: 'test-key-thumbprint', signedClientId: example.resourceUuid },
  };
  const delivery = { job, issuer: source.issuer, subjectDid: target.reference, collection };
  const plaintextJob = { ...job, contentType: 'application/fhir+json', authenticatedTransport: undefined };
  await expect(createPatientDeviceCommunicationImport(start())({
    ...delivery, job: plaintextJob,
  })).rejects.toMatchObject({ status: '403' });
  const misaddressed = { ...collection, entry: collection.entry.map(({ resource }) => ({
    resource: { ...resource, subject: { reference: `Patient/${example.wearableUuid}` } },
  })) };
  await expect(createPatientDeviceCommunicationImport(start())({ ...delivery, collection: misaddressed }))
    .rejects.toMatchObject({ status: '403' });
  const controllerDid = `${example.didWeb}:personal`;
  const controllerJob = { ...job, content: { ...job.content!, iss: controllerDid },
    authenticatedTransport: { ...job.authenticatedTransport, actorDid: controllerDid } };
  const currentController = async () => target.reference;
  const personalDevice = (input: { reference: string }, kinds: readonly string[]) =>
    input.reference === reference && kinds.every(kind => kind === 'temperature') && ownerOrganizationDid === undefined;
  const controllerOptions = { isControllerObservationDevice: personalDevice, resolveObservationController: currentController };
  const openControllerRuntime = start(false, controllerOptions);
  const controllerDelivery = { ...delivery, job: controllerJob, collection: { ...collection, entry: [collection.entry[0]] } };
  await expect(createPatientDeviceCommunicationImport(start(false))(controllerDelivery)).rejects.toMatchObject({ status: '403' });
  await expect(createPatientDeviceCommunicationImport(openControllerRuntime)({ ...controllerDelivery, subjectDid: otherSubject }))
    .rejects.toMatchObject({ status: '403' });
  await expect(createPatientDeviceCommunicationImport(openControllerRuntime)({ ...controllerDelivery, collection }))
    .rejects.toMatchObject({ status: '403' });
  await expect(createPatientDeviceCommunicationImport(start(false, { ...controllerOptions,
    resolveObservationController: async () => undefined }))(controllerDelivery)).rejects.toMatchObject({ status: '403' });
  await expect(createPatientDeviceCommunicationImport(openControllerRuntime)(controllerDelivery)).resolves.toBeUndefined();
  for (const runtime of [commands, start()]) await createPatientDeviceCommunicationImport(runtime)(delivery);
  const imported = await start().listDeviceObservations({ ...query, bearer: 'personal-readings' });
  expect(imported.observations).toHaveLength(3);
  expect(imported.observations.filter(({ meta }) => meta.claims[ObservationClaim.Status] === 'final')).toHaveLength(2);
  const panel = imported.observations.find(({ meta }) => meta.claims[ObservationClaim.Identifier] === readings[1].entryId);
  expect(panel?.meta.claims[ObservationClaim.ComponentValueQuantityNumber]).toBeUndefined();
  expect(panel?.meta.claims[ObservationClaim.HasMember]?.split(',')).toEqual(
    imported.components?.map(component => `Observation/${component.id}`),
  );
  expect(imported.components?.map(component => component.meta.claims[ObservationClaim.ValueQuantityNumber])).toEqual(['120', '80']);
  expect(imported.components?.every(component => component.meta.claims[ObservationClaim.Status] === undefined)).toBe(true);
  expect(imported.observations.every(({ meta }) => meta.claims[ObservationClaim.Subject] === patientReference)).toBe(true);

  const reader = start();
  const app = express().use(createPatientDeviceAssociationRouter(reader, reader.listDeviceObservations));
  const url = observationPath.replace(':tenantId', provider.tenantId)
    .replace(':jurisdiction', provider.jurisdiction).replace(':sector', provider.sector);
  const filters = { subjectDid: target.reference, deviceReference: reference };
  await request(app).get(url).query(filters).expect(401);
  const response = await request(app).get(url).set('Authorization', 'Bearer personal-readings').query(filters).expect(200);
  expect(response.body.entry.filter((entry: { search?: { mode: string } }) => entry.search?.mode === 'include'))
    .toEqual(imported.components?.map(resource => ({ resource, search: { mode: 'include' } })));
  const client = createPatientDeviceAssociationClient({ ...provider, subjectDid: target.reference }, async path => {
    const result = await request(app).get(path).set('Authorization', 'Bearer personal-readings');
    return Response.json(result.body, { status: result.status });
  });
  const { observations: native } = await client.readObservationPage({ deviceReference: reference });
  expect(native).toHaveLength(imported.observations.length);
  expect(native.find(entry => entry.id === panel?.id)?.component?.map(component => component.valueQuantity.value))
    .toEqual([120, 80]);

  const currentRows = await vaultRepository.listContainersInSection<ConfidentialStorageDoc>(
    physicalCollection, getIndividualSectionId(target.reference, 'patient-device-observations'),
  );
  const reduced = currentRows.filter(row => !row.indexed?.attributes.length);
  expect(reduced).toHaveLength(2);
  expect(reduced.map(row => encrypted.get(String(row.jwe?.ciphertext))))
    .toEqual(expect.arrayContaining(imported.components?.map(({ meta }) => ({ claims: meta.claims })) ?? []));


  const selection = {
    operationId: example.organizationScopedResources.serviceUuid,
    reason: 'incorrect-patient' as const,
    observations: [{ id: page.observations[0].id, revision: 0 }],
  };
  await expect(start().withdrawDeviceObservations({ ...query, bearer: 'professional-readings' }, selection)).rejects.toMatchObject({ status: '403' });
  await expect(start().withdrawDeviceObservations({ ...query, deviceReference: otherDevice, bearer: 'professional-withdraw' }, selection))
    .rejects.toMatchObject({ status: '403' });
  const correctionRequest = { ...query, bearer: 'professional-withdraw' };
  const [receipt, replay] = await Promise.all([
    commands.withdrawDeviceObservations(correctionRequest, selection),
    start().withdrawDeviceObservations(correctionRequest, selection),
  ]);
  expect(replay).toEqual(receipt);
  expect(receipt.observations).toEqual([{
    id: page.observations[0].id, previousRevision: 0, status: 'entered-in-error',
  }]);
  const afterWithdrawal = await start().listDeviceObservations({ ...query, bearer: 'personal-readings' });
  expect(afterWithdrawal.observations).toHaveLength(2);
  expect(afterWithdrawal.observations.some(({ id }) => id === page.observations[0].id)).toBe(false);
  const savedSource = await vaultRepository.get(physicalCollection, stored[0].id,
    getIndividualSectionId(target.reference, 'patient-device-observations'));
  expect(savedSource).toMatchObject({ jwe: stored[0].jwe, status: 'entered-in-error', sequence: 1 });
  await start().recordDeviceReading(source, reading);
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).resolves.toEqual(afterWithdrawal);

  // A late reading still belongs to the original organization after the
  // catalogue has reclassified the physical device. Neither read grants nor
  // withdrawals under patient authority can reach that protected capture.
  ownerOrganizationDid = clinicOrganization;
  const clinic = await start().associate({ ...presenter, bearer: 'clinical-associate' }, { ...intent, id: example.organizationScopedResources.scheduleUuid });
  expect(clinic).toMatchObject({ ownerOrganizationDid });
  const clinicReading = { ...reading, entryId: example.organizationScopedResources.scheduleUuid, measuredAt: unlinkedAt };
  await start().recordDeviceReading(source, clinicReading);
  ownerOrganizationDid = undefined;
  await start().recordDeviceReading(source, clinicReading);
  const lateReading = { ...clinicReading, entryId: example.organizationScopedResources.placeUuid };
  await start().recordDeviceReading(source, lateReading);
  await expect(start().listDeviceObservations({ ...query, bearer: 'personal-readings' })).resolves.toEqual(afterWithdrawal);
  await expect(start().listDeviceObservations({ ...query, bearer: 'professional-readings' })).resolves.toEqual(afterWithdrawal);
  const clinicObservationId = hash(JSON.stringify(['patient-device-observations', `Device/${example.wearableUuid}`, clinicReading.entryId]), logicalVaultId);
  const clinicalCapture = await vaultRepository.get<ConfidentialStorageDoc>(physicalCollection, clinicObservationId,
    getIndividualSectionId(target.reference, 'patient-device-observations'));
  expect(clinicalCapture).toMatchObject({ status: 'active', sequence: 0, jwe: expect.any(Object) });
  const clinicalReader = { ...query, bearer: 'clinical-read' };
  const clinicReadingIds = [clinicObservationId, hash(JSON.stringify([
    'patient-device-observations', `Device/${example.wearableUuid}`, lateReading.entryId,
  ]), logicalVaultId)].map(id => id.replaceAll('_', '.')).sort();
  const clinicPage = await start().listDeviceObservations(clinicalReader);
  expect(clinicPage.observations.map(({ id }) => id).sort()).toEqual(clinicReadingIds);
  await expect(start().listDeviceObservations({ ...query, bearer: 'other-clinic-read' })).resolves.toEqual({ observations: [] });
  await expect(start().withdrawDeviceObservations(clinicalReader, selection)).rejects.toMatchObject({ status: '403' });
  clinicalRegistrationActive = false;
  await expect(start().listDeviceObservations(clinicalReader)).rejects.toMatchObject({ status: '403' });
  const emergency = { ...query, bearer: 'emergency' };
  await expect(start().listDeviceObservations(emergency)).resolves.toMatchObject({
    observations: expect.arrayContaining([expect.objectContaining({ id: clinicObservationId.replaceAll('_', '.') })]),
  });
  await expect(start().list(emergency)).resolves.toEqual([expect.objectContaining({ id: clinic.id })]);
  await expect(start().withdrawDeviceObservations(emergency, selection)).rejects.toMatchObject({ status: '403' });
  await expect(start().associate(emergency, intent)).rejects.toMatchObject({ status: '403' });
  emergencyConsentActive = false;
  await expect(start().listDeviceObservations(emergency)).rejects.toMatchObject({ status: '403' });
  await expect(start().withdrawDeviceObservations(correctionRequest, { ...selection, operationId: example.wearableUuid,
    observations: [{ id: clinicObservationId, revision: 0 }],
  })).rejects.toMatchObject({ status: '404' });
});
