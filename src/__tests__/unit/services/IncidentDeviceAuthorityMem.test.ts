// Flow contract: device sharing uses the exact grant revision for disclosures and capture. A sample already committed before withdrawal remains in the source, and a capture delayed until after withdrawal is denied without writing its sample.
import { createHmac } from 'node:crypto';
import { jest } from '@jest/globals';
import { encodeMultibaseSha3, normalizeUuid } from 'antifraud-data-utils-ts';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import { buildServiceRequestTriageTaskFlatEntry } from 'fhir-data-utils-ts/care-emergency-alert';
import { IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { buildVitalSignObservation, ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { IncidentDeviceAuthorityMem } from '../../../adapters/incident-device-authority-mem';
import { bindIncidentDeviceTenantCollections, configureRegionalIncidentDeviceAuthority, createRegionalIncidentDeviceRuntime } from '../../../bootstrap/incident-device-runtime';
import { createRegionalWearableSharingTrust } from '../../../bootstrap/incident-wearable-trust';
import { careCoordinationTriageStorageSection } from '../../../managers/CareCoordinationManager';
import { EntityLifecycleStatus } from '../../../gdc-backend-utils-node/models/enums';
import { GatewayClaim } from '../../../shared/gateway-claim-contract';
import { getClinicalCreatorBindingsSectionId } from '../../../utils/clinical-creator-binding';
import { getEnvSectionId } from '../../../utils/section-env';
import { getTenantVaultId } from '../../../utils/tenant';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { IncidentDevicePublisherDirectory } from '../../../services/IncidentDevicePublisherDirectory';
import { IncidentDeviceVaultSource } from '../../../services/IncidentDeviceVaultSource';
import { IncidentWearableLinkDirectory } from '../../../services/IncidentWearableLinkDirectory';
import { openIncidentWearableSharing } from '../../../services/IncidentWearableSharing';

const scope = {
  tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
  incidentId: 'synthetic-incident', responderDid: 'did:web:example.invalid:responder',
  subjectDid: 'did:web:example.invalid:individual:subject',
};
const grant = {
  patientId: example.resourceUuid, deviceId: 'synthetic-monitor', sourceId: 'regional-vault',
  measuredSince: '2026-12-03T08:00:00Z', validUntil: '2026-12-03T08:10:00Z',
};

function fixture() {
  const vault = new VaultMemRepository();
  const encrypted = new Map<string, unknown>();
  const hmac = (value: string, namespace: string) => createHmac('sha256', namespace).update(value).digest('base64url');
  const options = {
    namespace: 'incident-device-test',
    now: () => Date.parse('2026-12-03T08:00:05Z'),
    getCustodianAccessToken: async () => null,
    kms: {
      getHmacBase64Url: async (value: string, namespace: string) => hmac(value, namespace),
      protectConfidentialData: async ({ content, ...doc }: ConfidentialStorageDoc, namespace: string) => {
        const ciphertext = hmac(JSON.stringify(content), namespace);
        encrypted.set(ciphertext, content);
        return { ...doc, jwe: { ciphertext } };
      },
      unprotectConfidentialData: async <T>(doc: ConfidentialStorageDoc): Promise<T> =>
        encrypted.get(String(doc.jwe?.ciphertext)) as T,
    },
  };
  const authority = new IncidentDeviceAuthorityMem(vault, options);
  return { authority, vault, options };
}

it('allows one revision, resolves in-process access without supplying a bearer, and refuses a withdrawn revision', async () => {
  const { authority } = fixture();
  const candidates = await Promise.all([
    authority.replaceGrant(scope, null, grant),
    authority.replaceGrant(scope, null, grant),
  ]);
  expect(candidates.filter(Boolean)).toHaveLength(1);
  const current = await authority.resolveAuthorization(scope);
  expect(current?.revision).toBe(candidates.find(Boolean));
  expect(current?.access).toEqual({
    patientId: grant.patientId, deviceId: grant.deviceId, measuredSince: grant.measuredSince,
  });
  const audit = { request: scope, grantId: current!.grantId, revision: current!.revision, sourceId: grant.sourceId };
  await expect(authority.authorizeAndRecordDisclosure(audit)).resolves.toBe(true);
  await expect(authority.revokeGrant(scope, current!.revision)).resolves.toBeTruthy();
  await expect(authority.authorizeAndRecordDisclosure(audit)).resolves.toBe(false);
  await expect(authority.resolveAuthorization(scope)).resolves.toBeUndefined();
});

it('does not issue authority to a different responder or incident', async () => {
  const { authority } = fixture();
  await authority.replaceGrant(scope, null, grant);
  await expect(authority.resolveAuthorization({ ...scope, responderDid: 'did:web:example.invalid:other-responder' })).resolves.toBeUndefined();
  await expect(authority.resolveAuthorization({ ...scope, incidentId: 'other-incident' })).resolves.toBeUndefined();
});

it('opens the same vault authority for all-local and requires durable storage for Test Network', async () => {
  const { vault, options } = fixture();
  const config = {
    namespace: options.namespace, repository: vault, kms: options.kms,
    now: options.now, networkMode: 'test' as const, dbProvider: 'memory' as const,
    getFirestore: () => { throw new Error('Local browser gates must use their existing memory vault.'); },
  };
  expect(configureRegionalIncidentDeviceAuthority({ ...config, namespace: '' })).toBeUndefined();
  const authority = configureRegionalIncidentDeviceAuthority(config);
  expect(await authority?.replaceGrant(scope, null, grant)).toBeTruthy();
  expect((await authority?.resolveAuthorization(scope))?.access.deviceId).toBe(grant.deviceId);
  expect(() => configureRegionalIncidentDeviceAuthority({ ...config, networkMode: 'test-network' })).toThrow(/Firestore/u);
});

it('opens a publication only after the exact controller and assigned incident are resolved', async () => {
  const { authority, vault, options } = fixture();
  const publisher = { ...scope, actorDid: 'did:web:example.invalid:controller', clientId: 'synthetic-controller-client', deviceId: grant.deviceId };
  const links = { resolve: async () => ({ deviceReference: `urn:uuid:${example.resourceUuid}`,
    target: { kind: 'person' as const, reference: scope.subjectDid }, effectiveFrom: grant.measuredSince }) };
  const publishers = new IncidentDevicePublisherDirectory({
    repository: vault, kms: options.kms, authority, links, sourceId: grant.sourceId,
  });
  const deps = {
    authority, publishers, sourceId: grant.sourceId, links, now: options.now,
    resolveControllerPatient: async () => grant.patientId,
    resolveAssignedCase: async () => ({ responderDid: scope.responderDid }),
  };
  await expect(openIncidentWearableSharing(publisher, scope.incidentId, {
    ...deps, resolveAssignedCase: async () => undefined,
  })).resolves.toBe(false);
  await expect(publishers.resolve(publisher)).resolves.toBeUndefined();
  await expect(openIncidentWearableSharing(publisher, scope.incidentId, deps)).resolves.toBe(true);
  await expect(publishers.resolve(publisher)).resolves.toMatchObject({ binding: { deviceId: grant.deviceId, patientId: grant.patientId } });
  await publishers.withdraw(publisher);
  await expect(authority.resolveAuthorization(scope)).resolves.toBeUndefined();
  await expect(openIncidentWearableSharing(publisher, scope.incidentId, deps)).resolves.toBe(true);
});

it('does not persist an authorized capture delayed until after its controller stops sharing', async () => {
  const { vault, options } = fixture();
  const deviceId = example.wearableUuid;
  const publication = {
    tenantId: scope.tenantId, jurisdiction: scope.jurisdiction, sector: scope.sector, subjectDid: scope.subjectDid,
    deviceId, actorDid: 'did:web:example.invalid:controller', clientId: 'synthetic-controller-client',
  };
  const binding = { patientId: grant.patientId, deviceId };
  const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
  const collection = async (id: string) => id === vaultId ? 'capture-stop-fixture' : undefined;
  const repository = bindIncidentDeviceTenantCollections(vault, collection);
  let now = options.now();
  const clock = () => new Date(now);
  const authority = new IncidentDeviceAuthorityMem(vault, { ...options, now: () => now }, collection);
  const delayedId = 'capture-paused-before-storage';
  let markPrepared!: () => void;
  let resumeCapture!: () => void;
  const samplePrepared = new Promise<void>(resolve => { markPrepared = resolve; });
  const waitForStop = new Promise<void>(resolve => { resumeCapture = resolve; });
  const kms = {
    ...options.kms,
    async protectConfidentialData(document: ConfidentialStorageDoc, namespace: string) {
      const claims = document.content?.claims as Record<string, unknown> | undefined;
      if (claims?.[ObservationClaim.Identifier] === delayedId) {
        markPrepared();
        await waitForStop;
      }
      return options.kms.protectConfidentialData(document, namespace);
    },
  };
  const links = new IncidentWearableLinkDirectory({ repository, kms, clock });
  const publishers = new IncidentDevicePublisherDirectory({ repository, kms, authority, links, sourceId: grant.sourceId });
  const runtime = createRegionalIncidentDeviceRuntime({ repository, kms, clock, authority });
  await runtime.link(publication, { deviceId, label: 'Synthetic monitor' });
  await expect(openIncidentWearableSharing(publication, scope.incidentId, {
    authority, links, publishers, sourceId: grant.sourceId, now: () => now,
    resolveControllerPatient: async () => binding.patientId,
    resolveAssignedCase: async () => ({ responderDid: scope.responderDid }),
  })).resolves.toBe(true);
  const current = await authority.resolveAuthorization(scope);
  expect(current).toMatchObject({ access: binding });

  const sample = (entryId: string, value: number) => ({
    resourceType: ResourceTypesFhirR4.Observation,
    id: entryId,
    meta: { claims: buildVitalSignObservation({
      entryId, kind: 'heart-rate', status: 'final', value, measuredAt: clock().toISOString(),
      subjectReference: `Patient/${binding.patientId}`, deviceReference: `Device/${deviceId}`,
    }).primary.claims },
  });
  const prior = sample('capture-before-stop', 75);
  await runtime.capture(publication, prior);
  now += 1_000;
  const capture = runtime.capture(publication, sample(delayedId, 76)).then(
    () => ({ result: 'stored' }),
    (error: unknown) => ({ result: 'rejected', code: error instanceof ManagerError ? error.code : String(error) }),
  );
  try {
    await expect(Promise.race([
      samplePrepared.then(() => 'prepared'),
      capture.then(({ result }) => result),
    ])).resolves.toBe('prepared');
    await runtime.withdraw(publication);
    await expect(authority.resolveAuthorization(scope)).resolves.toBeUndefined();
    await expect(authority.currentRevision(scope)).resolves.not.toBe(current?.revision);
  } finally {
    resumeCapture();
    await capture;
  }

  const source = new IncidentDeviceVaultSource({ repository, kms, vaultId, clock });
  const latest = await source.readLatest({ ...binding, measuredSince: grant.measuredSince });
  expect({ outcome: await capture, latest: latest?.primary.claims[ObservationClaim.Identifier] }).toEqual({
    outcome: { result: 'rejected', code: IssueType.Forbidden },
    latest: prior.id,
  });
});

it('checks the canonical grant when Professional reads using the verified card alias', async () => {
  const { authority, vault, options } = fixture();
  const patientKey = normalizeUuid(grant.patientId)!;
  const providerDid = example.didWeb;
  const alias = example.subjectCardProviders.humanIndexDid;
  const canonical = `${providerDid}:individual:multibase:${encodeMultibaseSha3(Buffer.from(patientKey, 'hex'), 384)}`;
  const target = { ...scope, subjectDid: canonical };
  const audit = jest.spyOn(authority, 'authorizeAndRecordDisclosure');
  const deviceId = example.organizationScopedResources.serviceUuid;
  const assignmentId = example.organizationScopedResources.departmentUuid;
  const owner = `PractitionerRole/${assignmentId}`;
  const clientId = 'synthetic-registered-responder';
  const collectionName = 'wearable-patient-fixture';
  const tenantCollection = async () => collectionName;
  const tenantVaultId = getTenantVaultId(scope.sector, scope.tenantId);
  const task = buildServiceRequestTriageTaskFlatEntry({ identifier: `urn:uuid:${assignmentId}`,
    entryId: target.incidentId, serviceRequestReference: 'ServiceRequest/synthetic-request',
    subjectReference: `Patient/${grant.patientId}`, requesterReference: `Patient/${grant.patientId}`,
    ownerReference: owner, authoredAt: grant.measuredSince });
  const put = async (id: string, section: string, content: NonNullable<ConfidentialStorageDoc['content']>) => {
    const stored = await options.kms.protectConfidentialData({ id, sequence: 0, status: EntityLifecycleStatus.Active, content }, tenantVaultId);
    await vault.put(collectionName, [stored], section);
  };
  await put(patientKey, getEnvSectionId('individual'), { claims: {
    [GatewayClaim.OrganizationDid]: canonical, [SchemaOrgOrganizationClaim.SameAs]: alias,
  } });
  await put(target.incidentId, careCoordinationTriageStorageSection, { claims: Object.fromEntries(
    Object.entries({ ...task.claims, [TaskClaim.Status]: 'accepted' }).map(([name, value]) => [name, [value]])),
  });
  await vault.put(tenantVaultId, [{ id: assignmentId, kind: 'professional', authorIdentifier: `urn:uuid:${assignmentId}`,
    actorDids: [target.responderDid], dcrClientIds: [clientId] }], getClinicalCreatorBindingsSectionId());
  const trust = { repository: vault, kms: options.kms as never,
    tenantCollection, tenantProviderDid: async () => providerDid, replay: new ReplayProtectionStoreMem() };
  const runtime = createRegionalIncidentDeviceRuntime({ authority, kms: options.kms,
    clock: () => new Date(options.now()), repository: bindIncidentDeviceTenantCollections(vault, tenantCollection),
    sharing: createRegionalWearableSharingTrust(trust),
  });
  await runtime.link({ ...target, actorDid: 'did:web:example.invalid:controller', clientId: 'synthetic-controller' }, { deviceId, label: 'Test heart-rate sensor' });
  await authority.replaceGrant(target, null, { ...grant, deviceId });
  await expect(runtime.latest({ ...target, subjectDid: alias }, clientId)).resolves.toBeUndefined();
  expect(audit).toHaveBeenCalledWith(expect.objectContaining({ request: target }));
  await expect(runtime.latest({ ...target, subjectDid: example.subjectCardProviders.animalIndexDid }, clientId)).rejects.toThrow(/not authorized/u);
  await expect(runtime.latest({ ...target, subjectDid: alias }, 'other-installation')).rejects.toThrow(/not authorized/u);
  expect(audit).toHaveBeenCalledTimes(1);
});
