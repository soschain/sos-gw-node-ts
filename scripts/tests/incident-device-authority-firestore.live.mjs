// Flow contract: an authorized capture writes encrypted Observation claims to the
// emulator, a second connection reads them under the current incident grant, and
// replacement or withdrawal prevents disclosure and its audit.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { Firestore } from '@google-cloud/firestore';
import express from 'express';
import request from 'supertest';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { buildPractitionerRoleReferenceFromAssignmentIdentifier } from 'sos-data-utils-ts/provenance';
import { encodeMultibaseSha3, normalizeUuid } from 'antifraud-data-utils-ts';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { buildServiceRequestTriageTaskFlatEntry } from 'fhir-data-utils-ts/care-emergency-alert';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { buildIncidentDeviceGatewayPath, IncidentDeviceObservationActions } from 'sos-data-utils-ts/incident-device-observation';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { buildVitalSignObservation, ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';

const root = resolve(process.env.GW_INCIDENT_DEVICE_BUILD_ROOT || 'build');
const buildImport = name => import(pathToFileURL(resolve(root, name)).href);
const [{ IncidentDeviceAuthorityFirestore }, { KmsService }, { VaultMemRepository }, { FirestoreVaultRepository }, { TenantsCacheManager },
  { AdapterCryptoSdkNode }, { getTenantVaultId }] = await Promise.all([
  buildImport('adapters/incident-device-authority-firestore.js'),
  buildImport('services/KmsService.js'),
  buildImport('database/repositories/vault/vault.mem.repository.js'),
  buildImport('database/repositories/firestore/firestore.vault.repository.js'),
  buildImport('managers/TenantsCacheManager.js'),
  buildImport('gdc-backend-utils-node/adapters/node/crypto.js'),
  buildImport('utils/tenant.js'),
]);

test('fences disclosures against durable grant revisions and encrypts the records', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^(?:127\.0\.0\.1|localhost):[1-9][0-9]+$/u);
  const projectId = process.env.INCIDENT_DEVICE_EMULATOR_PROJECT;
  assert.match(projectId ?? '', /^demo-[a-z0-9-]+$/u);
  const first = new Firestore({ projectId });
  const second = new Firestore({ projectId });
  const namespace = `incident-device-test-${randomBytes(8).toString('hex')}`;
  const scope = { tenantId: safe.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
    incidentId: 'synthetic-incident', responderDid: 'did:web:example.invalid:responder',
    subjectDid: 'did:web:example.invalid:individual:subject' };
  const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
  const vault = new VaultMemRepository();
  const tenants = new TenantsCacheManager(vault, () => kms, safe.tenantId);
  const kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants);
  t.after(async () => {
    await Promise.all(['grants', 'audits'].map(name => first.recursiveDelete(first.collection(`${namespace}-${name}`))));
    await Promise.all([first.terminate(), second.terminate()]);
    kms.destroy();
    vault.clear();
  });
  await kms.init();
  await kms.provisionKeys(vaultId);
  let tokenCalls = 0;
  const getCustodianAccessToken = async () => { tokenCalls++; return 'synthetic-ephemeral-bearer'; };
  const options = { namespace, kms, getCustodianAccessToken };
  const resolveCollection = async candidate => candidate === vaultId ? `${namespace}-vault` : undefined;
  const a = new IncidentDeviceAuthorityFirestore(first, options, new FirestoreVaultRepository(first, safe.tenantId), resolveCollection);
  const b = new IncidentDeviceAuthorityFirestore(second, options, new FirestoreVaultRepository(second, safe.tenantId), resolveCollection);
  const instant = Date.now();
  const grant = { sourceId: 'synthetic-vendor', patientId: 'synthetic-patient', deviceId: 'synthetic-device',
    measuredSince: new Date(instant - 1_000).toISOString(), validUntil: new Date(instant + 60_000).toISOString() };

  assert.equal(await a.resolveAuthorization(scope), undefined);
  assert.equal(tokenCalls, 0);
  await assert.rejects(a.replaceGrant(scope, null, { ...grant, patientId: undefined }), /Invalid incident device grant/u);
  const initial = await a.replaceGrant(scope, null, grant);
  assert.ok(initial);
  const saved = await first.collection(`${namespace}-grants`).get();
  assert.equal(saved.size, 1);
  const storedGrant = saved.docs[0].data();
  assert.equal(storedGrant.content, undefined);
  assert.equal(storedGrant.jwe !== undefined, true);
  assert.equal(JSON.stringify(storedGrant).includes(grant.patientId), false);
  assert.equal(await b.replaceGrant(scope, null, grant), undefined);
  const loaded = await b.resolveAuthorization(scope);
  assert.equal(loaded.revision, initial);
  assert.equal(loaded.access.deviceId, grant.deviceId);
  assert.equal(loaded.access.accessToken, 'synthetic-ephemeral-bearer');
  const audit = { request: scope, grantId: loaded.grantId, revision: initial,
    sourceId: grant.sourceId, observationId: 'synthetic-observation' };
  assert.equal(await b.authorizeAndRecordDisclosure(audit), true);

  const replacements = await Promise.all([a, b].map(store =>
    store.replaceGrant(scope, initial, { ...grant, deviceId: 'replacement-device' })));
  assert.equal(replacements.filter(Boolean).length, 1);
  const replacement = replacements.find(Boolean);
  assert.equal(await a.authorizeAndRecordDisclosure(audit), false);
  assert.equal(await b.revokeGrant(scope, initial), undefined);
  assert.ok(await b.revokeGrant(scope, replacement));
  assert.equal(await a.resolveAuthorization(scope), undefined);
  assert.equal(await a.authorizeAndRecordDisclosure({ ...audit, revision: replacement }), false);
  assert.equal(await a.resolveAuthorization({ ...scope, responderDid: 'did:web:example.invalid:foreign' }), undefined);
  assert.equal(tokenCalls, 1);

  const audits = await second.collection(`${namespace}-audits`).get();
  const grants = await first.collection(`${namespace}-grants`).get();
  assert.equal(audits.size, 1);
  assert.equal(grants.size, 1);
  const encryptedAudit = audits.docs[0].data();
  assert.equal(encryptedAudit.content, undefined);
  assert.equal(encryptedAudit.jwe !== undefined, true);
  const retained = JSON.stringify([encryptedAudit, grants.docs[0].data()]);
  for (const privateValue of [scope.subjectDid, scope.responderDid, scope.incidentId, grant.patientId,
    grant.deviceId, grant.sourceId, audit.observationId, loaded.access.accessToken]) {
    assert.equal(retained.includes(privateValue), false);
  }
  assert.equal((await kms.unprotectConfidentialData(encryptedAudit, vaultId)).observationId, audit.observationId);
});

test('shares captured observations between durable Gateway connections and stops reading after withdrawal', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^(?:127\.0\.0\.1|localhost):[1-9][0-9]+$/u);
  const projectId = process.env.INCIDENT_DEVICE_EMULATOR_PROJECT;
  assert.match(projectId ?? '', /^demo-[a-z0-9-]+$/u);
  const [{ createRegionalIncidentDeviceRuntime, regionalIncidentDeviceSourceId, bindIncidentDeviceTenantCollections },
    { createRegionalWearableSharingTrust }, { IncidentWearableLinkDirectory }, { createIncidentDeviceRouter }, { AppAuthorizationManager },
    { createIncidentDeviceSmartAuthentication }, { ReplayProtectionStoreFirestore }, { getEnvSectionId },
    { LICENSE_USER_CLASS_INDIVIDUAL }, { getClinicalCreatorBindingsSectionId }, { careCoordinationTriageStorageSection }, { GatewayClaim }] = await Promise.all([
    buildImport('bootstrap/incident-device-runtime.js'),
    buildImport('bootstrap/incident-wearable-trust.js'),
    buildImport('services/IncidentWearableLinkDirectory.js'),
    buildImport('routes/incident-device.js'),
    buildImport('managers/AppAuthorizationManager.js'),
    buildImport('services/IncidentDeviceSmartAuthentication.js'),
    buildImport('adapters/replay-protection-store-firestore.js'),
    buildImport('utils/section-env.js'),
    buildImport('constants/domain.js'),
    buildImport('utils/clinical-creator-binding.js'),
    buildImport('managers/CareCoordinationManager.js'),
    buildImport('shared/gateway-claim-contract.js'),
  ]);

  const first = new Firestore({ projectId });
  const second = new Firestore({ projectId });
  const namespace = `incident-device-capture-${randomBytes(8).toString('hex')}`;
  const patientKey = normalizeUuid(safe.resourceUuid);
  assert.ok(patientKey);
  const publicCardAlias = safe.subjectCardProviders.humanIndexDid;
  const scope = {
    tenantId: namespace, jurisdiction: 'CA-BC', sector: 'health-care',
    incidentId: 'synthetic-incident', responderDid: 'did:web:example.invalid:responder',
    subjectDid: `${safe.didWeb}:individual:multibase:${encodeMultibaseSha3(Buffer.from(patientKey, 'hex'), 384)}`,
  };
  const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
  const collectionName = `${namespace}-subject-index`;
  const replayCollection = `${namespace}-replay`;
  const sourceId = regionalIncidentDeviceSourceId;
  const binding = { patientId: safe.resourceUuid, deviceId: randomUUID() };
  const keyVault = new VaultMemRepository();
  const tenants = new TenantsCacheManager(keyVault, () => kms, safe.tenantId);
  const cryptography = new CryptographyService(new AdapterCryptoSdkNode());
  const kms = new KmsService(cryptography, tenants);
  t.after(async () => {
    await Promise.all([vaultId, collectionName, replayCollection, `${namespace}-grants`, `${namespace}-audits`]
      .map(name => first.recursiveDelete(first.collection(name))));
    await Promise.all([first.terminate(), second.terminate()]);
    kms.destroy();
    keyVault.clear();
  });
  await kms.init();
  await kms.provisionKeys(vaultId);

  const writerVault = new FirestoreVaultRepository(first, safe.tenantId);
  const readerVault = new FirestoreVaultRepository(second, safe.tenantId);
  const registeredCollection = async candidate => candidate === vaultId ? collectionName : undefined;
  const writerRepository = bindIncidentDeviceTenantCollections(writerVault, registeredCollection);
  const readerRepository = bindIncidentDeviceTenantCollections(readerVault, registeredCollection);
  const options = { namespace, kms, getCustodianAccessToken: async () => null };
  const management = new IncidentDeviceAuthorityFirestore(first, options, writerVault, registeredCollection);
  const authority = new IncidentDeviceAuthorityFirestore(second, options, readerVault, registeredCollection);
  const publishScope = {
    tenantId: scope.tenantId, jurisdiction: scope.jurisdiction, sector: scope.sector,
    subjectDid: scope.subjectDid, deviceId: binding.deviceId,
    actorDid: `${scope.subjectDid}:member:${encodeMultibaseSha3(safe.individualEmail, 384)}:${HealthcareActorRoles.Controller}`,
    clientId: 'synthetic-personal-client',
  };
  const responderClientId = 'synthetic-professional-client';
  const licenceId = 'synthetic-personal-licence';
  const protect = async (id, content) => kms.protectConfidentialData({ id, status: 'active', sequence: 0, content }, vaultId);
  await writerVault.put(collectionName, [await protect(patientKey, { claims: {
    [GatewayClaim.OrganizationDid]: scope.subjectDid,
    [SchemaOrgOrganizationClaim.SameAs]: publicCardAlias,
  } })], getEnvSectionId('individual'));
  await writerVault.put(vaultId, [await protect(publishScope.clientId, {
    clientId: publishScope.clientId, actorDid: publishScope.actorDid, authorizedSubjectDid: scope.subjectDid,
    licenseId: licenceId, authenticatedSubject: 'synthetic-firebase-account',
  })], getEnvSectionId('device-profiles'));
  await writerVault.put(vaultId, [await protect(licenceId, {
    id: licenceId, status: 'active', userClass: LICENSE_USER_CLASS_INDIVIDUAL,
    exp: Math.floor(Date.now() / 1000) + 600, subjectId: binding.patientId, authorizedSubjectDid: scope.subjectDid,
    issuedToRole: HealthcareActorRoles.Controller, issuedToEmail: safe.individualEmail,
    deviceBindings: [{ clientId: publishScope.clientId, status: 'active' }],
  })], getEnvSectionId('device-licenses'));
  const assignmentId = `urn:uuid:${safe.organizationScopedResources.departmentUuid}`;
  await writerVault.put(vaultId, [{
    id: assignmentId, kind: 'professional', authorIdentifier: assignmentId,
    actorDids: [scope.responderDid], dcrClientIds: [responderClientId],
  }], getClinicalCreatorBindingsSectionId());
  const task = buildServiceRequestTriageTaskFlatEntry({
    entryId: scope.incidentId, identifier: `urn:uuid:${safe.organizationScopedResources.serviceUuid}`,
    serviceRequestReference: 'ServiceRequest/synthetic-request', subjectReference: `Patient/${binding.patientId}`,
    requesterReference: `Patient/${binding.patientId}`,
    ownerReference: buildPractitionerRoleReferenceFromAssignmentIdentifier(assignmentId), authoredAt: new Date().toISOString(),
  });
  async function writeTask(status) {
    const claims = Object.fromEntries(Object.entries({ ...task.claims, [TaskClaim.Status]: status })
      .map(([name, value]) => [name, Array.isArray(value) ? value : [value]]));
    await writerVault.put(collectionName, [await protect(task.entryId, { claims })], careCoordinationTriageStorageSection);
  }
  await writeTask('requested');
  function instance(repository, currentAuthority, physical, database) {
    return createRegionalIncidentDeviceRuntime({
      repository, kms, authority: currentAuthority,
      sharing: createRegionalWearableSharingTrust({
        repository: physical, tenantCollection: registeredCollection, kms,
        tenantProviderDid: async candidate => candidate === vaultId ? safe.didWeb : undefined,
        replay: new ReplayProtectionStoreFirestore(database, { collectionName: replayCollection }),
      }),
    });
  }
  const writer = instance(writerRepository, management, writerVault, first);
  const reader = instance(readerRepository, authority, readerVault, second);

  const credentialVerifier = new AppAuthorizationManager(writerVault, {
    verify: async () => { throw new Error('This route requires the custodian-signed SMART path.'); },
  }, kms, cryptography);
  const signingKey = await kms.getPublicVerificationKey(vaultId, undefined, 'comm_sig');
  assert.ok(signingKey?.kid);
  const token = (actorDid, clientId, permission) => {
    const issuedAt = Math.floor(Date.now() / 1000);
    const filters = new URLSearchParams({
      subject: permission === 'r' ? publicCardAlias : scope.subjectDid,
      section: HealthcareCoreSections.VitalSigns.attributeValue,
    });
    return kms.createCompactJws({
      iss: safe.didWeb, aud: safe.didWeb, sub: actorDid, client_id: clientId,
      scope: `organization/Composition.${permission}?${filters}`, ledger_verified: permission === 'r',
      ...(permission === 'c' && {
        acr: 'urn:antifraud:acr:openid4vp:individual', amr: ['dcr', 'private_key_jwt', 'individual_controller'],
      }),
      iat: issuedAt, nbf: issuedAt, exp: issuedAt + 90,
    }, signingKey.kid, vaultId, 'comm_sig', { typ: 'JWT' });
  };
  const personalToken = await token(publishScope.actorDid, publishScope.clientId, 'c');
  const professionalToken = await token(scope.responderDid, responderClientId, 'r');
  const gateway = express();
  gateway.use(express.json());
  gateway.use(createIncidentDeviceRouter({
    authenticate: createIncidentDeviceSmartAuthentication({
      resolveTenant: async route => route.tenantId === scope.tenantId
        && route.jurisdiction === scope.jurisdiction && route.sector === scope.sector
        ? { vaultId, issuer: safe.didWeb } : undefined,
      verify: async (bearer, candidateVault) =>
        (await credentialVerifier.verifySmartAccessToken(bearer, { vaultId: candidateVault })).payload,
      requireLedgerVerification: true,
    }),
    capture: writer.capture,
    link: writer.link,
    share: writer.share,
    withdraw: writer.withdraw,
    latest: reader.latest,
  }));
  const capturePath = buildIncidentDeviceGatewayPath(scope, IncidentDeviceObservationActions.Capture);
  const latestPath = buildIncidentDeviceGatewayPath(scope, IncidentDeviceObservationActions.Latest);
  const capture = resource => request(gateway).post(capturePath).auth(personalToken, { type: 'bearer' })
    .send({ subjectDid: scope.subjectDid, deviceId: binding.deviceId, resource });
  const latest = () => request(gateway).post(latestPath).auth(professionalToken, { type: 'bearer' })
    .send({ subjectDid: publicCardAlias, incidentId: scope.incidentId });
  const share = requestId => request(gateway).patch(capturePath).auth(personalToken, { type: 'bearer' }).send({
    subjectDid: scope.subjectDid, deviceId: binding.deviceId, incidentId: scope.incidentId, requestId,
  });

  const professionalLinks = new IncidentWearableLinkDirectory({ repository: readerRepository, kms });
  const observationResource = (id, measuredAt, pulse) => ({
    resourceType: 'Observation',
    id,
    meta: { claims: buildVitalSignObservation({
      entryId: id, kind: 'heart-rate', status: 'preliminary', measuredAt,
      subjectReference: `Patient/${binding.patientId}`, deviceReference: `Device/${binding.deviceId}`,
      value: pulse,
    }).primary.claims },
  });
  await capture(observationResource('synthetic-unlinked', new Date().toISOString(), 74)).expect(403);
  await request(gateway).put(capturePath).auth(personalToken, { type: 'bearer' })
    .send({ subjectDid: scope.subjectDid, deviceId: binding.deviceId, label: 'Synthetic heart-rate sensor' }).expect(204);
  assert.equal((await professionalLinks.resolve(scope, binding.deviceId))?.target.reference, scope.subjectDid);
  assert.equal(await professionalLinks.resolve({ ...scope, subjectDid: `${scope.subjectDid}-foreign` }, binding.deviceId), undefined);
  await share(randomUUID()).expect(403);
  await writeTask('in-progress');
  const approvedRequest = randomUUID();
  await share(approvedRequest).expect(204);
  const initial = observationResource('synthetic-initial', new Date().toISOString(), 74);
  await capture(initial).expect(204);
  const current = observationResource('synthetic-current', new Date().toISOString(), 77);
  await capture(current).expect(204);
  await capture(initial).expect(204);
  const accepted = await latest().expect(200);
  assert.equal(accepted.body.sourceId, sourceId);
  assert.equal(accepted.body.resource.meta.claims[ObservationClaim.ValueQuantityNumber], '77');
  assert.equal(accepted.body.resource.meta.claims[ObservationClaim.EffectiveDateTime],
    current.meta.claims[ObservationClaim.EffectiveDateTime]);

  assert.equal((await readerVault.getAllSections(vaultId)).length, 3);
  const sections = await readerVault.getAllSections(collectionName);
  const records = (await Promise.all(sections.map(section => readerRepository.getContainersInSection(vaultId, section)))).flat();
  assert.equal(records.length, 6);
  assert.ok(records.every(record => record.jwe && !record.content));
  assert.equal(JSON.stringify(records).includes(binding.deviceId), false);
  await request(gateway).delete(capturePath).auth(professionalToken, { type: 'bearer' })
    .send({ subjectDid: scope.subjectDid, deviceId: binding.deviceId }).expect(403);
  await writeTask('completed');
  await latest().expect(403);
  await request(gateway).delete(capturePath).auth(personalToken, { type: 'bearer' })
    .send({ subjectDid: scope.subjectDid, deviceId: binding.deviceId }).expect(204);
  await capture(current).expect(403);
  await latest().expect(403);
  await share(approvedRequest).expect(409);
  assert.equal((await first.collection(`${namespace}-audits`).get()).size, 1);
});
