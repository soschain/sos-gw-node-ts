// Flow contract: authenticated organization workflows store Encounter, ServiceRequest, triage Task, CommunicationRequest and DocumentReference as encrypted flat claims only; public requests require current publishing authority and retain an explicit dataset routing claim and an atomic public version receipt, protected Markdown and protected history readable only by the scoped public publisher, attachment bytes are never indexed, and native FHIR fields fail before persistence.
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { describe, expect, it, jest } from '@jest/globals';
import {
  CommunicationRequestClaim,
  DocumentReferenceClaim,
  EncounterClaim,
  HealthcareServiceClaim,
  ServiceRequestClaim,
  TaskClaim,
} from 'fhir-data-utils-ts/claims';
import { PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import { CareCoordinationManager, type CareCoordinationResourceType } from '../../../managers/CareCoordinationManager';
import { GATEWAY_PROFILE_TEST_SUBJECTS } from '../../../config/gateway-capability-profile';

describe('CareCoordinationManager', () => {
  it.each([
    ['Encounter', EncounterClaim.Identifier, encounterClaims()],
    ['ServiceRequest', ServiceRequestClaim.Identifier, serviceRequestClaims()],
    ['Task', TaskClaim.Identifier, taskClaims()],
    ['CommunicationRequest', CommunicationRequestClaim.Identifier, communicationRequestClaims()],
    ['DocumentReference', DocumentReferenceClaim.Identifier, documentReferenceClaims()],
    ['HealthcareService', HealthcareServiceClaim.Identifier, healthcareServiceClaims()],
  ] as const)('stores and searches %s through claims-only encrypted persistence', async (resourceType, identifierClaim, claims) => {
    let stored: any;
    const repository = {
      get: jest.fn(async () => undefined),
      put: jest.fn(async (_collection: string, records: any[]) => { stored = records[0]; return true; }),
      transactVaultDocuments: (_collection: string, _addresses: unknown[], apply: (transaction: any) => Promise<unknown>) =>
        apply({read: () => undefined, write: (_address: unknown, document: unknown) => { stored = document; }}),
      listContainersInSection: jest.fn(async () => stored ? [stored] : []),
    } as any;
    const kms = {
      protectAttributesNameAndValue: jest.fn(async (attributes: any[]) => attributes.map(attribute => ({ ...attribute, name: `p:${attribute.name}`, value: `p:${attribute.value}` }))),
      protectConfidentialData: jest.fn(async (document: any) => document),
      unprotectConfidentialData: jest.fn(async (document: any) => document.content),
    } as any;
    const manager = new CareCoordinationManager({
      resourceType: resourceType as CareCoordinationResourceType,
      repository,
      kms,
      tenantManager: tenantManager(),
    });

    const written = await manager.process(job(resourceType, '_batch', resource(resourceType, 'record-one', claims)));
    expect((written.body as any).data[0].response.status).toBe('201');
    expect(kms.protectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({
      content: { claims: expect.objectContaining({ [identifierClaim]: ['urn:uuid:record-one'] }) },
    }), 'animal-care_clinic');
    expect(stored.content).toEqual({ claims: expect.any(Object) });
    expect(stored.content.resource).toBeUndefined();
    expect(stored.indexed.attributes.every((attribute: any) => attribute.name.startsWith('p:') && attribute.value.startsWith('p:'))).toBe(true);

    const searched = await manager.process(job(resourceType, '_search', resource(resourceType, 'search', {
      [identifierClaim]: 'urn:uuid:record-one',
    })));
    expect((searched.body as any).data[0].resource).toEqual({
      resourceType,
      id: 'record-one',
      meta: { claims: expect.objectContaining({
        [identifierClaim]: ['urn:uuid:record-one'],
        [`${resourceType}.meta.versionId`]: [expect.stringMatching(/^z/)],
      }) },
    });
  });

  it('requires the authoritative weak ETag when a triage Task is replaced', async () => {
    let stored: any;
    const repository = {
      get: jest.fn(async () => stored),
      put: jest.fn(async (_collection: string, records: any[]) => { stored = records[0]; return true; }),
      listContainersInSection: jest.fn(async () => stored ? [stored] : []),
    } as any;
    const kms = {
      protectAttributesNameAndValue: jest.fn(async (attributes: any[]) => attributes),
      protectConfidentialData: jest.fn(async (document: any) => document),
      unprotectConfidentialData: jest.fn(async (document: any) => document.content),
    } as any;
    const manager = new CareCoordinationManager({
      resourceType: 'Task', repository, kms, tenantManager: tenantManager(),
    });

    await manager.process(job('Task', '_batch', resource('Task', 'record-one', taskClaims())));
    const currentVersion = stored.content.claims['Task.meta.versionId'][0];
    const acceptedTask = resource('Task', 'record-one', {
      ...taskClaims(),
      [TaskClaim.Status]: 'accepted',
      [TaskClaim.Owner]: 'PractitionerRole/responder-one',
      [TaskClaim.LastModified]: '2026-09-26T18:01:00.000Z',
      'Task.meta.versionId': currentVersion,
    });
    const staleJob = job('Task', '_batch', acceptedTask);
    staleJob.content.body.data[0].request = {
      method: 'PUT', url: 'Task/record-one', ifMatch: 'W/"stale-version"',
    };
    const stale = await manager.process(staleJob);
    expect((stale.body as any).data[0].response.status).toBe('412');
    expect(repository.put).toHaveBeenCalledTimes(1);

    const updateJob = job('Task', '_batch', acceptedTask);
    updateJob.content.body.data[0].request = {
      method: 'PUT', url: 'Task/record-one', ifMatch: `W/"${currentVersion}"`,
    };
    const updated = await manager.process(updateJob);
    expect((updated.body as any).data[0].response).toMatchObject({
      status: '200', etag: expect.stringMatching(/^W\/"z.+"$/),
    });
    expect(stored.content.claims['Task.meta.versionId'][0]).not.toBe(currentVersion);
    expect(repository.put).toHaveBeenCalledTimes(2);
  });

  it('rejects native FHIR state and unknown claims before encryption', async () => {
    const protectConfidentialData = jest.fn();
    const manager = new CareCoordinationManager({
      resourceType: 'Encounter', repository: { put: jest.fn() } as any,
      kms: { protectConfidentialData, protectAttributesNameAndValue: jest.fn() } as any,
      tenantManager: tenantManager(),
    });
    const native = { ...resource('Encounter', 'record-one', encounterClaims()), status: 'in-progress' };
    const nativeResult = await manager.process(job('Encounter', '_batch', native));
    const unknownResult = await manager.process(job('Encounter', '_batch', resource('Encounter', 'record-one', {
      ...encounterClaims(), 'Encounter.private-note': 'not-governed',
    })));
    expect((nativeResult.body as any).data[0].response.status).toBe('400');
    expect((unknownResult.body as any).data[0].response.status).toBe('400');
    expect(protectConfidentialData).not.toHaveBeenCalled();
  });

  it('rejects a public appeal when its requester is different from the current authorized publisher', async () => {
    const put = jest.fn(async () => true);
    const authorizePublicPublisher = jest.fn(async (_job: unknown) => 'PractitionerRole/another-publisher');
    const dependencies = {
      resourceType: 'CommunicationRequest' as const,
      repository: {get: jest.fn(async () => undefined), put} as any,
      kms: {
        protectAttributesNameAndValue: jest.fn(async (attributes: unknown[]) => attributes),
        protectConfidentialData: jest.fn(async (document: unknown) => document),
      } as any,
      tenantManager: tenantManager(),
      authorizePublicPublisher,
    };
    const request = job('CommunicationRequest', '_batch',
      resource('CommunicationRequest', 'request-one', publicCommunicationRequestClaims()));
    const denied = await new CareCoordinationManager(dependencies).process(request);
    expect((denied.body as any).data[0].response.status).toBe('403');
    expect(put).not.toHaveBeenCalled();
    expect(authorizePublicPublisher).toHaveBeenCalledWith(request);
  });

  it('denies management searches for another publisher before reading the tenant vault', async () => {
    const listContainersInSection = jest.fn(async () => []);
    const manager = new CareCoordinationManager({
      resourceType: 'CommunicationRequest',
      repository: {listContainersInSection} as any,
      kms: {protectAttributesNameAndValue: jest.fn(async (attributes: unknown[]) => attributes)} as any,
      tenantManager: tenantManager(),
      authorizePublicPublisher: async () => 'PractitionerRole/publisher-one',
    });
    const filters = {
      [PublicAlertOperationalClaim.DatasetName]: publicCommunicationRequestClaims()[PublicAlertOperationalClaim.DatasetName],
      [CommunicationRequestClaim.Requester]: 'PractitionerRole/another-publisher',
    };
    await expect(manager.process(job('CommunicationRequest', '_search', resource('CommunicationRequest', 'search', filters))))
      .rejects.toThrow('authorized PractitionerRole');
    expect(listContainersInSection).not.toHaveBeenCalled();
  });

  it('withdraws an existing public appeal without rewriting its audience or allowing it to be reopened', async () => {
    const repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: jest.fn(async (attributes: unknown[]) => attributes),
      protectConfidentialData: jest.fn(async (document: unknown) => document),
      unprotectConfidentialData: jest.fn(async (document: any) => document.content),
    } as any;
    const manager = new CareCoordinationManager({
      resourceType: 'CommunicationRequest', repository, kms, tenantManager: tenantManager(),
      authorizePublicPublisher: async () => 'PractitionerRole/publisher-one',
    });
    const original = publicCommunicationRequestClaims();
    const submit = async (claims: Record<string, unknown>, ifMatch?: string) => {
      const request = job('CommunicationRequest', '_batch', resource('CommunicationRequest', 'request-one', claims));
      if (ifMatch) Object.assign(request.content.body.data[0].request, {method: 'PUT', ifMatch});
      return ((await manager.process(request)).body as any).data[0];
    };
    await seedPublicMarkdown(repository, kms);
    const created = await submit(original);
    expect(created.response.status).toBe('201');
    const withdrawn = {...original, [CommunicationRequestClaim.Status]: 'revoked'};
    const substituted = {...withdrawn, [CommunicationRequestClaim.PayloadReference]: 'DocumentReference/changed'};
    expect((await submit(substituted, created.response.etag)).response.status).toBe('400');
    const attempts = await Promise.all([submit(withdrawn, created.response.etag), submit(withdrawn, created.response.etag)]);
    expect(attempts.map(result => result.response.status).sort()).toEqual(['200', '412']);
    const saved = attempts.find(result => result.response.status === '200')!;
    expect(saved.response.status).toBe('200');
    expect(saved.response.etag).not.toBe(created.response.etag);
    expect(saved.resource.meta.claims).toEqual(expect.objectContaining({
      [CommunicationRequestClaim.Status]: ['revoked'],
      [PublicAlertOperationalClaim.DatasetName]: [original[PublicAlertOperationalClaim.DatasetName]],
      [CommunicationRequestClaim.PayloadReference]: [original[CommunicationRequestClaim.PayloadReference]],
    }));
    expect((await submit(withdrawn, created.response.etag)).response.status).toBe('412');
    expect((await submit(original, saved.response.etag)).response.status).toBe('409');
  });

  it('allocates public version seconds atomically while retaining the notice identifier and authored time', async () => {
    const clock = jest.spyOn(Date, 'now').mockReturnValue(1798500000123);
    try {
      const repository = new VaultMemRepository();
      const kms = {
        protectAttributesNameAndValue: async (attributes: unknown[]) => attributes,
        protectConfidentialData: async (document: unknown) => document,
        unprotectConfidentialData: async (document: any) => document.content,
      } as any;
      const manager = new CareCoordinationManager({
        resourceType: 'CommunicationRequest', repository, kms, tenantManager: tenantManager(),
        authorizePublicPublisher: async () => 'PractitionerRole/publisher-one',
      });
      const submit = async (id: string, note: string, ifMatch?: string) => {
        const request = job('CommunicationRequest', '_batch', resource('CommunicationRequest', id, {
          ...publicCommunicationRequestClaims(),
          [CommunicationRequestClaim.Identifier]: `urn:uuid:${id}`,
          [CommunicationRequestClaim.Note]: note,
        }));
        if (ifMatch) Object.assign(request.content.body.data[0].request, {method: 'PUT', ifMatch});
        return ((await manager.process(request)).body as any).data[0];
      };
      await seedPublicMarkdown(repository, kms);
      const [one, another] = await Promise.all([submit('first', 'First'), submit('second', 'Second')]);
      const read = (id: string) => repository.get<any>('tenant-collection', id, 'care-communication-requests');
      expect([one.response.status, another.response.status]).toEqual(['201', '201']);
      const initial = await read('first');
      expect([initial.publicationSecond, (await read('second')).publicationSecond].sort()).toEqual([1798500000, 1798500001]);
      const replay = await submit('first', 'First');
      expect(replay.response.status).toBe('200');
      expect(replay.meta?.publicNoticeCommit).toBeUndefined();
      expect(one.meta?.publicNoticeCommit).toEqual({
        action: 'publish', sequence: 0, publicationSecond: initial.publicationSecond, changedAt: '2026-12-28T23:20:00.123Z',
      });
      expect((await read('first')).publicationSecond).toBe(initial.publicationSecond);
      const revised = await submit('first', 'Updated', one.response.etag);
      expect(revised.response.status).toBe('200');
      expect(revised.resource.id).toBe('first');
      expect(revised.meta?.publicNoticeCommit).toEqual({
        action: 'update', sequence: 1, publicationSecond: 1798500002, changedAt: '2026-12-28T23:20:00.123Z',
      });
      expect((await read('first')).publicationSecond).toBe(1798500002);
      expect(revised.resource.meta.claims[CommunicationRequestClaim.AuthoredOn]).toEqual(
        initial.content.claims[CommunicationRequestClaim.AuthoredOn],
      );
      expect((await submit('fourth', 'No slot')).response.status).toBe('409');
      expect(await read('fourth')).toBeUndefined();
    } finally {
      clock.mockRestore();
    }
  });

  it('retains each authorized publication revision and its actor and time without exposing it in a broad care search', async () => {
    const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-10-21T19:00:00Z'));
    try {
      const repository = new VaultMemRepository();
      const kms = {
        protectAttributesNameAndValue: async (attributes: unknown[]) => attributes,
        protectConfidentialData: async ({content, ...document}: any) => ({
          ...document, jwe: {ciphertext: JSON.stringify(content)},
        }),
        unprotectConfidentialData: async (document: any) => JSON.parse(document.jwe.ciphertext),
      } as any;
      const authorizePublicPublisher = jest.fn(async () => 'PractitionerRole/publisher-one');
      const manager = new CareCoordinationManager({
        resourceType: 'CommunicationRequest', repository, kms, tenantManager: tenantManager(), authorizePublicPublisher,
      });
      const original = publicCommunicationRequestClaims();
      const submit = async (claims: Record<string, unknown>, ifMatch?: string) => {
        const request = job('CommunicationRequest', '_batch', resource('CommunicationRequest', 'request-one', claims));
        if (ifMatch) Object.assign(request.content.body.data[0].request, {method: 'PUT', ifMatch});
        return ((await manager.process(request)).body as any).data[0];
      };
      const vault = 'tenant-collection';
      const revisions = async () => (await repository.listContainersInSection<any>(vault, 'public-notice-revisions'))
        .sort((a, b) => a.sequence - b.sequence);
      await seedPublicMarkdown(repository, kms);
      const created = await submit(original);
      expect(created.response.status).toBe('201');
      expect((await submit(original)).response.status).toBe('200');
      expect((await submit(original, created.response.etag)).response.status).toBe('200');
      expect((await revisions()).map(row => row.id)).toEqual(['request-one.0']);
      // Simulate an existing notice written before revision archival was enabled.
      expect(await repository.delete(vault, 'request-one.0', 'public-notice-revisions')).toBe(true);
      clock.mockReturnValue(Date.parse('2026-10-21T19:01:00Z'));
      const update = {...original, [CommunicationRequestClaim.Note]: 'Updated collection notice'};
      expect((await submit({...update, [CommunicationRequestClaim.Identifier]: 'urn:uuid:another-notice'}, created.response.etag)).response.status).toBe('400');
      expect((await submit({...update, [CommunicationRequestClaim.AuthoredOn]: '2026-10-21T18:30:00.000Z'}, created.response.etag)).response.status).toBe('400');
      const revised = await submit(update, created.response.etag);
      expect(revised.response.status).toBe('200');
      clock.mockReturnValue(Date.parse('2026-10-21T19:02:00Z'));
      const withdrawn = {...update, [CommunicationRequestClaim.Status]: 'revoked'};
      const attempts = await Promise.all([submit(withdrawn, revised.response.etag), submit(withdrawn, revised.response.etag)]);
      expect(attempts.map(result => result.response.status).sort()).toEqual(['200', '412']);
      expect(attempts.find(result => result.response.status === '200')?.meta?.publicNoticeCommit)
        .toEqual({action: 'withdraw', sequence: 2, publicationSecond: 1792609260, changedAt: '2026-10-21T19:02:00.000Z'});
      expect(attempts.find(result => result.response.status === '412')?.meta?.publicNoticeCommit).toBeUndefined();
      const stored = await revisions();
      expect(stored.map(row => row.id)).toEqual(['request-one.0', 'request-one.1', 'request-one.2']);
      expect(stored.map(row => row.audit.updated)).toEqual([
        '2026-10-21T19:00:00.000Z', '2026-10-21T19:01:00.000Z', '2026-10-21T19:02:00.000Z',
      ]);
      expect(stored.every(row => !row.content && !row.indexed && row.jwe)).toBe(true);
      const history = await Promise.all(stored.map(row => kms.unprotectConfidentialData(row)));
      expect(history.map(row => row.claims[CommunicationRequestClaim.Status])).toEqual([['active'], ['active'], ['revoked']]);
      expect(history.map(row => row.claims[CommunicationRequestClaim.Requester])).toEqual(
        Array(3).fill([original[CommunicationRequestClaim.Requester]]),
      );
      expect(stored[2].publicationSecond).toBe(stored[1].publicationSecond);
      const broadSearch = job('CommunicationRequest', '_search', resource('CommunicationRequest', 'search', {}));
      expect(((await manager.process(broadSearch)).body as any).data).toEqual([]);
      expect(await revisions()).toHaveLength(3);
    } finally {
      clock.mockRestore();
    }
  });

  it('pages an exact notice history behind the current publisher grant even after withdrawal', async () => {
    const repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: async (attributes: unknown[]) => attributes,
      protectConfidentialData: async (document: unknown) => document,
      unprotectConfidentialData: async (document: any) => document.content,
    } as any;
    let member: string | undefined = 'PractitionerRole/publisher-one';
    const manager = new CareCoordinationManager({
      resourceType: 'CommunicationRequest', repository, kms, tenantManager: tenantManager(),
      authorizePublicPublisher: async () => member as string,
    });
    const original = publicCommunicationRequestClaims();
    const id = 'request-one';
    const submit = async (claims: Record<string, unknown>, ifMatch?: string) => {
      const request = job('CommunicationRequest', '_batch', resource('CommunicationRequest', id, claims));
      if (ifMatch) Object.assign(request.content.body.data[0].request, {method: 'PUT', ifMatch});
      return ((await manager.process(request)).body as any).data[0];
    };
    await seedPublicMarkdown(repository, kms);
    const created = await submit(original);
    const withdrawn = await submit({...original, [CommunicationRequestClaim.Status]: 'revoked'}, created.response.etag);
    expect(withdrawn.response.status).toBe('200');
    const search = (publicationId: string, topic: unknown, beforeSequence?: unknown) => {
      const request = job('CommunicationRequest', '_search', resource('CommunicationRequest', publicationId, {
        [CommunicationRequestClaim.Requester]: member || original[CommunicationRequestClaim.Requester],
        ...(topic === undefined ? {} : {[PublicAlertOperationalClaim.DatasetName]: topic}),
      }));
      request.content.body.publicNoticeHistory = beforeSequence === undefined ? {} : {beforeSequence};
      return manager.process(request);
    };
    const dataset = original[PublicAlertOperationalClaim.DatasetName];
    const page = (await search(id, dataset)).body as any;
    expect(page.data.map((row: any) => ({
      id: row.resource.id, status: row.resource.meta.claims[CommunicationRequestClaim.Status], sequence: row.meta.publicNoticeRevision.sequence,
    }))).toEqual([
      {id, status: ['revoked'], sequence: 1},
      {id, status: ['active'], sequence: 0},
    ]);
    expect(page.data[0].meta.publicNoticeRevision.recordedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/u);
    expect(page.publicNoticeHistory).toEqual({hasUnarchivedHistory: false});
    const previous = (await search(id, dataset, 1)).body as any;
    expect(previous.data.map((row: any) => row.meta.publicNoticeRevision.sequence)).toEqual([0]);
    const empty = (await search(id, dataset, 0)).body as any;
    expect(empty.data).toEqual([]);
    // Seed a longer retained history to exercise the exclusive page boundary.
    const current = await repository.get<any>('tenant-collection', id, 'care-communication-requests');
    await repository.put('tenant-collection', [{...current, sequence: 21}], 'care-communication-requests');
    await repository.put('tenant-collection', Array.from({length: 20}, (_, index) => {
      const sequence = index + 2;
      return {...current, id: `${id}.${sequence}`, sequence};
    }), 'public-notice-revisions');
    const firstPage = (await search(id, dataset)).body as any;
    expect(firstPage.data).toHaveLength(20);
    expect(firstPage.publicNoticeHistory).toEqual({hasUnarchivedHistory: false, nextBeforeSequence: 2});
    const secondPage = (await search(id, dataset, firstPage.publicNoticeHistory.nextBeforeSequence)).body as any;
    expect(secondPage.data.map((row: any) => row.meta.publicNoticeRevision.sequence)).toEqual([1, 0]);
    expect(await repository.delete('tenant-collection', `${id}.0`, 'public-notice-revisions')).toBe(true);
    const oldHistory = (await search(id, dataset, 1)).body as any;
    expect(oldHistory.data).toEqual([]);
    expect(oldHistory.publicNoticeHistory).toEqual({hasUnarchivedHistory: true});
    await expect(search(id, undefined)).rejects.toThrow(/public dataset/u);
    await expect(search(id, dataset, '1')).rejects.toThrow(/history cursor/u);
    await expect(search(id, 'ca-bc_animal-care_public_blood-donation_cat_alert')).rejects.toThrow(/not found/u);
    member = 'PractitionerRole/another-publisher';
    await expect(search(id, dataset)).rejects.toThrow(/not found/u);
    member = undefined;
    await expect(search(id, dataset)).rejects.toThrow(/publishing authority/u);
  });

  it('keeps an addressed request separate from public notice history', async () => {
    const repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: async (attributes: unknown[]) => attributes,
      protectConfidentialData: async (document: unknown) => document,
      unprotectConfidentialData: async (document: any) => document.content,
    } as any;
    const manager = new CareCoordinationManager({
      resourceType: 'CommunicationRequest', repository, kms, tenantManager: tenantManager(),
      authorizePublicPublisher: async () => 'PractitionerRole/publisher-one',
    });
    const id = 'addressed-request';
    const addressed = job('CommunicationRequest', '_batch', resource('CommunicationRequest', id, communicationRequestClaims()));
    const created = ((await manager.process(addressed)).body as any).data[0];
    expect(created.response.status).toBe('201');
    const promotion = job('CommunicationRequest', '_batch', resource('CommunicationRequest', id, publicCommunicationRequestClaims()));
    Object.assign(promotion.content.body.data[0].request, {method: 'PUT', ifMatch: created.response.etag});
    expect(((await manager.process(promotion)).body as any).data[0].response.status).toBe('400');
    expect(await repository.listContainersInSection('tenant-collection', 'public-notice-revisions')).toEqual([]);
    const retained = await repository.get<any>('tenant-collection', id, 'care-communication-requests');
    expect(retained.content.claims[PublicAlertOperationalClaim.DatasetName]).toBeUndefined();
  });

  it('rejects a human donation publication by a tenant without a matching catalogued collection service', async () => {
    const put = jest.fn(async () => true);
    const repository = {get: jest.fn(async () => undefined), put, listContainersInSection: jest.fn(async () => [])} as any;
    const kms = {
      protectAttributesNameAndValue: jest.fn(async (attributes: any[]) => attributes),
      protectConfidentialData: jest.fn(async (document: any) => document),
      unprotectConfidentialData: jest.fn(async (document: any) => document.content),
    } as any;
    const registry = {...tenantManager(), getDidDocument: jest.fn(async () => ({id: 'did:web:publisher.example.invalid'}))};
    const manager = new CareCoordinationManager({
      resourceType: 'CommunicationRequest', repository, kms, tenantManager: registry,
      authorizePublicPublisher: async () => 'PractitionerRole/publisher-one',
    });
    const publication = resource('CommunicationRequest', 'blood-appeal', {
      ...publicCommunicationRequestClaims(),
      [PublicAlertOperationalClaim.DatasetName]: 'ca-bc_health-care_public_blood-donation_whole-blood_o-rh-negative',
      [CommunicationRequestClaim.AuthoredOn]: new Date(Date.now() - 60000).toISOString(),
      [CommunicationRequestClaim.OccurrencePeriodStart]: new Date(Date.now() - 60000).toISOString(),
      [CommunicationRequestClaim.OccurrencePeriodEnd]: new Date(Date.now() + 60000).toISOString(),
    });
    const attempted = await manager.process({...job('CommunicationRequest', '_batch', publication), sector: 'health-care'});
    expect((attempted.body as any).data[0].response).toMatchObject({status: '403', outcome: {issue: [expect.objectContaining({diagnostics: expect.stringContaining('current published collection service')})]}});
    expect(put).not.toHaveBeenCalled();
  });

  it('binds a published version to protected Markdown and denies a missing or unrelated document', async () => {
    const repository = new VaultMemRepository();
    const kms = {
      protectAttributesNameAndValue: async (attributes: unknown[]) => attributes,
      protectConfidentialData: async ({content, ...document}: any) => ({...document, jwe:{ciphertext:JSON.stringify(content)}}),
      unprotectConfidentialData: async (document: any) => JSON.parse(document.jwe.ciphertext),
    } as any;
    const documentManager = new CareCoordinationManager({resourceType:'DocumentReference', repository, kms, tenantManager:tenantManager()});
    const requestManager = new CareCoordinationManager({
      resourceType:'CommunicationRequest', repository, kms, tenantManager:tenantManager(),
      authorizePublicPublisher:async () => 'PractitionerRole/publisher-one',
    });
    const submit = async (claims = publicCommunicationRequestClaims(), ifMatch?: string) => {
      const request = job('CommunicationRequest', '_batch', resource('CommunicationRequest', 'request-one', claims));
      if (ifMatch) Object.assign(request.content.body.data[0].request, {method:'PUT', ifMatch});
      return ((await requestManager.process(request)).body as any).data[0];
    };
    const writePayload = async (claims = documentReferenceClaims()) => ((await documentManager.process(
      job('DocumentReference', '_batch', resource('DocumentReference', 'content-one', claims)),
    )).body as any).data[0];
    const vault = 'tenant-collection';
    const readNotice = () => repository.get<any>(vault, 'request-one', 'care-communication-requests');
    expect((await submit()).response.status).toBe('404');
    expect(await readNotice()).toBeUndefined();
    expect((await writePayload({...documentReferenceClaims(), [DocumentReferenceClaim.Subject]:'Group/another-audience'})).response.status).toBe('201');
    expect((await submit()).response.status).toBe('400');
    await repository.delete(vault, 'content-one', 'organization-document-references');
    expect((await writePayload()).response.status).toBe('201');
    const published = await submit();
    expect(published.response.status).toBe('201');
    expect((await readNotice()).payloadRetained).toBe(true);
    expect(await repository.delete(vault, 'content-one', 'organization-document-references')).toBe(true);
    const snapshot = await repository.get<any>(vault, 'request-one.0', 'public-notice-payload-revisions');
    expect(snapshot?.content).toBeUndefined();
    expect(snapshot?.indexed).toBeUndefined();
    expect((await kms.unprotectConfidentialData(snapshot)).claims[DocumentReferenceClaim.ContentData]).toEqual(['SGVsbG8=']);
    const withdrawn = await submit({...publicCommunicationRequestClaims(), [CommunicationRequestClaim.Status]:'revoked'}, published.response.etag);
    expect(withdrawn.response.status).toBe('200');
    expect(await repository.get(vault, 'request-one.0', 'public-notice-payload-revisions')).toEqual(snapshot);

  });
});

function tenantManager() {
  return {
    tenantExists: jest.fn(async () => true),
    getCollectionName: jest.fn(async () => 'tenant-collection'),
    getTenantJurisdiction: jest.fn(async () => 'CA-BC'),
  } as any;
}

function job(resourceType: string, action: '_batch' | '_search', resourceValue: any) {
  return {
    tenantId: 'clinic', jurisdiction: 'CA-BC', sector: 'animal-care', section: 'organization',
    format: 'org.hl7.fhir.r5', action,
    content: { thid: `${resourceType}-${action}`, body: { data: [{ request: { method: 'POST', url: `${resourceType}/${resourceValue.id}` }, resource: resourceValue }] } },
  } as any;
}

function resource(resourceType: string, id: string, claims: Record<string, unknown>) {
  return { resourceType, id, meta: { claims } };
}

function encounterClaims() {
  return {
    [EncounterClaim.Identifier]: 'urn:uuid:record-one', [EncounterClaim.Status]: 'planned',
    [EncounterClaim.Subject]: GATEWAY_PROFILE_TEST_SUBJECTS.veterinary, [EncounterClaim.ServiceProvider]: 'Organization/clinic',
    [EncounterClaim.PeriodStart]: '2026-09-26T18:00:00.000Z', [EncounterClaim.Location]: 'Location/admission',
    [EncounterClaim.Appointment]: 'Appointment/appointment-one',
  };
}

function serviceRequestClaims() {
  return {
    [ServiceRequestClaim.Identifier]: 'urn:uuid:record-one', [ServiceRequestClaim.Status]: 'active',
    [ServiceRequestClaim.Intent]: 'order', [ServiceRequestClaim.Code]: 'http://snomed.info/sct|225358003',
    [ServiceRequestClaim.Subject]: GATEWAY_PROFILE_TEST_SUBJECTS.veterinary, [ServiceRequestClaim.Requester]: 'RelatedPerson/controller-one',
    [ServiceRequestClaim.Performer]: 'HealthcareService/emergency-one', [ServiceRequestClaim.AuthoredOn]: '2026-09-26T18:00:00.000Z',
  };
}

function taskClaims() {
  return {
    [TaskClaim.Identifier]: 'urn:uuid:record-one', [TaskClaim.Status]: 'requested', [TaskClaim.Intent]: 'order',
    [TaskClaim.Code]: 'triage', [TaskClaim.For]: GATEWAY_PROFILE_TEST_SUBJECTS.veterinary, [TaskClaim.Requester]: 'RelatedPerson/controller-one',
    [TaskClaim.Owner]: 'Group/dispatch-one', [TaskClaim.Focus]: 'ServiceRequest/request-one',
    [TaskClaim.AuthoredOn]: '2026-09-26T18:00:00.000Z',
  };
}

function communicationRequestClaims() {
  return {
    [CommunicationRequestClaim.Identifier]: 'urn:uuid:record-one', [CommunicationRequestClaim.Status]: 'active',
    [CommunicationRequestClaim.Intent]: 'order',
    [CommunicationRequestClaim.Category]: 'http://terminology.hl7.org/CodeSystem/communication-category|notification',
    [CommunicationRequestClaim.Subject]: 'Group/cohort-one', [CommunicationRequestClaim.Requester]: 'Organization/blood-bank-one',
    [CommunicationRequestClaim.AuthoredOn]: '2026-09-26T18:00:00.000Z',
    [CommunicationRequestClaim.ReasonReference]: 'ResearchStudy/study-one',
  };
}

function documentReferenceClaims() {
  return {
    [DocumentReferenceClaim.Identifier]: 'urn:uuid:record-one',
    [DocumentReferenceClaim.Subject]: 'Group/public-audience-one',
    [DocumentReferenceClaim.Author]: 'PractitionerRole/publisher-one',
    [DocumentReferenceClaim.ContentType]: 'text/markdown',
    [DocumentReferenceClaim.ContentData]: 'SGVsbG8=',
    [DocumentReferenceClaim.ContentHash]: '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969',
  };
}

async function seedPublicMarkdown(repository: VaultMemRepository, kms: any) {
  const manager = new CareCoordinationManager({resourceType:'DocumentReference', repository, kms, tenantManager:tenantManager()});
  const response = await manager.process(job('DocumentReference', '_batch', resource('DocumentReference', 'content-one', documentReferenceClaims())));
  expect((response.body as any).data[0].response.status).toBe('201');
}

function publicCommunicationRequestClaims() {
  return {
    [CommunicationRequestClaim.Identifier]: 'urn:uuid:request-one',
    [CommunicationRequestClaim.Status]: 'active', [CommunicationRequestClaim.Intent]: 'order',
    [CommunicationRequestClaim.Category]: 'http://terminology.hl7.org/CodeSystem/communication-category|notification',
    [CommunicationRequestClaim.Subject]: 'Group/public-audience-one',
    [CommunicationRequestClaim.Requester]: 'PractitionerRole/publisher-one',
    [CommunicationRequestClaim.Recipient]: 'Endpoint/public-topic-one',
    [CommunicationRequestClaim.InformationProvider]: 'Organization/clinic',
    [CommunicationRequestClaim.AuthoredOn]: '2026-10-21T18:00:00.000Z',
    [CommunicationRequestClaim.OccurrencePeriodStart]: '2026-10-21T18:00:00.000Z',
    [CommunicationRequestClaim.OccurrencePeriodEnd]: '2026-10-22T18:00:00.000Z',
    [CommunicationRequestClaim.PayloadReference]: 'DocumentReference/content-one',
    [PublicAlertOperationalClaim.DatasetName]: 'ca-bc_animal-care_public_blood-donation_dog_alert',
  };
}

function healthcareServiceClaims() {
  return {
    [HealthcareServiceClaim.Identifier]: 'urn:uuid:record-one',
    [HealthcareServiceClaim.Active]: 'true',
    [HealthcareServiceClaim.Organization]: 'Organization/preventive-care',
    [HealthcareServiceClaim.Name]: 'Vaccination',
    [HealthcareServiceClaim.Location]: 'Location/main-clinic',
  };
}
