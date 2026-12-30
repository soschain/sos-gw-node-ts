// Flow contract:
// 1. Open an active incident with one assigned responder installation, a linked wearable and a current disclosure revision.
// 2. Authenticate the exact responder and card on the shared Observation GET. Return 204 for no valid sample and only the most recent in-window claims on success.
// 3. Refuse wrong incident, patient, installation, scope and mixed queries. Keep the routine device history independent.
// 4. Reassign the Task, expire the sample window, revoke clinical consent and stop the grant. Recheck current authority before returning any reading.
import { createHmac } from 'node:crypto';
import { jest } from '@jest/globals';
import { encodeMultibaseSha3, normalizeUuid } from 'antifraud-data-utils-ts';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import express from 'express';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { buildServiceRequestTriageTaskFlatEntry } from 'fhir-data-utils-ts/care-emergency-alert';
import { buildVitalSignObservation } from 'fhir-data-utils-ts/vital-sign-observations';
import { SignJWT, jwtVerify } from 'jose';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import request from 'supertest';
import { AsyncResponseStoreMem } from '../../adapters/async-response-store.mem';
import { IncidentDeviceAuthorityMem } from '../../adapters/incident-device-authority-mem';
import { ReplayProtectionStoreMem } from '../../adapters/replay-protection-store';
import { bindIncidentDeviceTenantCollections, createRegionalIncidentDeviceRuntime } from '../../bootstrap/incident-device-runtime';
import type { createPatientDeviceAssociationRuntime } from '../../bootstrap/patient-device-association-runtime';
import { createRegionalWearableSharingTrust } from '../../bootstrap/incident-wearable-trust';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { EntityLifecycleStatus } from '../../gdc-backend-utils-node/models/enums';
import { careCoordinationTriageStorageSection } from '../../managers/CareCoordinationManager';
import { createApiRouter } from '../../routes/api';
import { createIncidentDeviceSmartAuthentication } from '../../services/IncidentDeviceSmartAuthentication';
import { IncidentDeviceVaultSource } from '../../services/IncidentDeviceVaultSource';
import { GatewayClaim } from '../../shared/gateway-claim-contract';
import { getClinicalCreatorBindingsSectionId } from '../../utils/clinical-creator-binding';
import { getEnvSectionId } from '../../utils/section-env';
import { getTenantVaultId } from '../../utils/tenant';
import { mockKmsService } from '../mocks/kms.mock';

const tenant = { tenantId: example.tenantId, sector: 'health-care', jurisdiction: 'CA-BC' };
const path = `/${tenant.tenantId}/cds-${tenant.jurisdiction}/v1/${tenant.sector}/individual/org.hl7.fhir.api/Observation/_patient-device`;
const deviceId = example.organizationScopedResources.serviceUuid;
const patientId = example.resourceUuid;
const patientKey = normalizeUuid(patientId)!;
const responder = 'did:web:example.invalid:responder';
const installation = 'synthetic-responder-installation';
const subjectDid = `${example.didWeb}:individual:multibase:${encodeMultibaseSha3(Buffer.from(patientKey, 'hex'), 384)}`;
const query = { incidentId: 'synthetic-incident', subjectDid: example.subjectCardProviders.humanIndexDid };
const scope = { ...tenant, ...query, subjectDid, responderDid: responder };
const clinicalScope = (subject: string) => `organization/Composition.r?${new URLSearchParams({
  subject, section: HealthcareCoreSections.VitalSigns.attributeValue,
})}`;
const deviceReference = `urn:uuid:${deviceId}`;

async function fixture(catalogue = true) {
  const vault = new VaultMemRepository();
  const replay = new ReplayProtectionStoreMem();
  const vaultId = getTenantVaultId(tenant.sector, tenant.tenantId);
  const collection = 'incident-canonical-read-fixture';
  const tenantCollection = async () => collection;
  const kms = { ...mockKmsService, getHmacBase64Url: async (value: string, key: string) =>
    createHmac('sha256', key).update(value).digest('base64url') };
  const started = Date.parse('2026-12-03T08:00:00.000Z');
  let now = started - 1_000;
  let consent = true;
  const clock = () => new Date(now);
  const authority = new IncidentDeviceAuthorityMem(vault, {
    namespace: collection, kms, now: () => now, getCustodianAccessToken: async () => null,
  });
  const audit = jest.spyOn(authority, 'authorizeAndRecordDisclosure');
  const put = async (id: string, section: string, content: NonNullable<ConfidentialStorageDoc['content']>, sequence = 0) => {
    await vault.put(collection, [
      await kms.protectConfidentialData({ id, status: EntityLifecycleStatus.Active, sequence, content }, vaultId),
    ], section);
  };
  const assignmentId = example.organizationScopedResources.departmentUuid;
  const task = buildServiceRequestTriageTaskFlatEntry({
    identifier: `urn:uuid:${assignmentId}`, entryId: scope.incidentId, serviceRequestReference: 'ServiceRequest/synthetic-request',
    subjectReference: `Patient/${patientId}`, requesterReference: `Patient/${patientId}`,
    ownerReference: `PractitionerRole/${assignmentId}`, authoredAt: new Date(started).toISOString(),
  });
  const storeTask = (owner: string, sequence: number) => put(scope.incidentId, careCoordinationTriageStorageSection, {
    claims: Object.fromEntries(Object.entries({ ...task.claims, [TaskClaim.Status]: 'accepted', [TaskClaim.Owner]: owner })
      .map(([key, value]) => [key, [value]])),
  }, sequence);
  await put(patientKey, getEnvSectionId('individual'), { claims: {
    [GatewayClaim.OrganizationDid]: subjectDid, [SchemaOrgOrganizationClaim.SameAs]: query.subjectDid,
  } });
  await storeTask(`PractitionerRole/${assignmentId}`, 0);
  await vault.put(vaultId, [{
    id: assignmentId, kind: 'professional', authorIdentifier: `urn:uuid:${assignmentId}`,
    actorDids: [responder], dcrClientIds: [installation],
  }], getClinicalCreatorBindingsSectionId());

  const repository = bindIncidentDeviceTenantCollections(vault, tenantCollection);
  const runtime = createRegionalIncidentDeviceRuntime({
    clock, authority, repository, kms,
    sharing: createRegionalWearableSharingTrust({
      repository: vault, kms, tenantCollection, tenantProviderDid: async () => example.didWeb, replay,
    }),
  });
  await runtime.link({ ...tenant, subjectDid, actorDid: 'did:web:example.invalid:controller', clientId: 'controller-installation' },
    { deviceId, label: 'Synthetic monitor' });
  now = started + 5_000;
  const revision = await authority.replaceGrant(scope, null, {
    sourceId: 'regional-vault', patientId, deviceId,
    measuredSince: new Date(started).toISOString(), validUntil: new Date(started + 15 * 60_000).toISOString(),
  });
  if (!revision) throw new Error('The fixture must open the exact disclosure grant.');

  const key = new Uint8Array(32).fill(7);
  const token = (claims: Record<string, unknown> = {}) => new SignJWT({
    sub: responder, client_id: installation, scope: clinicalScope(query.subjectDid), ledger_verified: true,
    consent_ids: ['synthetic-clinical-consent'], ...claims,
  }).setProtectedHeader({ alg: 'HS256' }).setIssuer(example.didWeb).setAudience(example.didWeb).setExpirationTime('5m').sign(key);
  const authenticate = createIncidentDeviceSmartAuthentication({
    requireLedgerVerification: true,
    resolveTenant: async selection => selection.tenantId === tenant.tenantId && selection.sector === tenant.sector
      && selection.jurisdiction === tenant.jurisdiction ? { vaultId, issuer: example.didWeb } : undefined,
    verify: async bearer => (await jwtVerify(bearer, key, { issuer: example.didWeb, algorithms: ['HS256'] }).catch(() => undefined))?.payload ?? {},
    verifyCurrentReadConsent: async () => consent,
  });
  const routine = jest.fn(async () => ({ observations: [] }));
  const associations = { listDeviceObservations: routine } as unknown as ReturnType<typeof createPatientDeviceAssociationRuntime>;
  const gateway = express();
  gateway.use(express.json());
  gateway.use(createApiRouter(
    { addJob: jest.fn(async () => { throw new Error('The synchronous read must not enqueue work.'); }) },
    {} as Parameters<typeof createApiRouter>[1], kms, new AsyncResponseStoreMem(),
    vault, new CryptographyService(new AdapterCryptoSdkNode()), example.httpsBaseUrl,
    undefined, replay, undefined, undefined, false, undefined, undefined, [], { ...runtime, authenticate },
    catalogue ? associations : undefined,
  ));
  const api = request(gateway);
  const source = new IncidentDeviceVaultSource({ repository, kms, vaultId, clock });
  const record = async (entryId: string, timeOffset: number) => {
    const reading = buildVitalSignObservation({
      kind: 'heart-rate', status: 'preliminary', entryId, value: 76, measuredAt: new Date(started + timeOffset).toISOString(),
      subjectReference: `Patient/${patientId}`, deviceReference: `Device/${deviceId}`,
    });
    await source.record({ patientId, deviceId }, reading);
    return { resourceType: 'Observation', id: entryId, meta: { claims: reading.primary.claims } };
  };
  return {
    api, token, routine, audit, record, revision,
    clockAt: (offset: number) => { now = started + offset; },
    reassign: () => storeTask(`PractitionerRole/${example.wearableUuid}`, 1),
    restore: () => storeTask(`PractitionerRole/${assignmentId}`, 2),
    revokeConsent: () => { consent = false; },
    restoreConsent: () => { consent = true; },
    revoke: () => authority.revokeGrant(scope, revision),
  };
}

it('returns only the latest audited in-window sample without entering ordinary observation history', async () => {
  const test = await fixture();
  const authorization = `Bearer ${await test.token()}`;
  const read = () => test.api.get(path).query(query).set('Authorization', authorization);
  await test.record('before-grant', -500);
  await read().expect(204).expect('Cache-Control', 'no-store');
  expect(test.audit).toHaveBeenLastCalledWith(expect.objectContaining({ request: scope, revision: test.revision }));
  await test.record('first-reading', 1_000);
  const latest = await test.record('latest-reading', 4_000);
  await read().expect(200, { sourceId: 'regional-vault', resource: latest }).expect('Cache-Control', 'no-store');
  expect(test.audit).toHaveBeenLastCalledWith(expect.objectContaining({ request: scope, revision: test.revision, observationId: latest.id }));
  test.clockAt(125_000);
  await read().expect(204);
  expect(test.routine).not.toHaveBeenCalled();
  await test.api.get(path).query({ subjectDid: query.subjectDid, deviceReference }).set('Authorization', authorization)
    .expect(200, { resourceType: 'Bundle', type: 'searchset', entry: [] });
  expect(test.routine).toHaveBeenCalledTimes(1);
});

it('rejects mixed queries and grants for a different incident, patient, installation or scope', async () => {
  const test = await fixture();
  const read = (authorization: string, selection: Record<string, unknown> = query) =>
    test.api.get(path).query(selection).set('Authorization', `Bearer ${authorization}`);
  const valid = await test.token();
  await test.api.get(path).query(query).expect(401);
  await read(valid, { ...query, deviceReference }).expect(400);
  await read(valid, { ...query, sources: 'true' }).expect(400);
  await read(valid, { ...query, after: 'foreign-cursor' }).expect(400);
  await read(valid, { ...query, incidentId: [query.incidentId, 'other-incident'] }).expect(400);
  await read(valid, { ...query, incidentId: 'other-incident' }).expect(403);
  await read(valid, { ...query, subjectDid: example.subjectCardProviders.animalIndexDid }).expect(403);
  await read(await test.token({ sub: 'did:web:example.invalid:another-responder' })).expect(403);
  await read(await test.token({ client_id: 'another-installation' })).expect(403);
  await read(await test.token({ scope: 'organization/Observation.r' })).expect(403);
  await read(await test.token({ emergency: true, break_glass_incident_id: 'other-incident' })).expect(403);
  await read(await test.token({ emergency: true, break_glass_incident_id: query.incidentId,
    scope: `organization/Composition.r?${new URLSearchParams({ subject: query.subjectDid, section: '*' })}` })).expect(403);
  expect(test.audit).not.toHaveBeenCalled();
  expect(test.routine).not.toHaveBeenCalled();
});

it('keeps the incident route available without an inventory and stops disclosure after reassignment or withdrawal', async () => {
  const test = await fixture(false);
  const authorization = `Bearer ${await test.token()}`;
  const read = () => test.api.get(path).query(query).set('Authorization', authorization);
  const latest = await test.record('latest-reading', 4_000);
  await read().expect(200, { sourceId: 'regional-vault', resource: latest });
  await test.reassign();
  await read().expect(403);
  await test.restore();
  test.revokeConsent();
  await read().expect(403);
  test.restoreConsent();
  expect(await test.revoke()).toBeTruthy();
  await read().expect(403);
  expect(test.audit).toHaveBeenCalledTimes(1);
});
