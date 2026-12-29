// Flow contract: a tenant registers an exact R5 topic/subscription, only committed public writes with their authoritative revision enter a governed outbox, and the admitted BFF rest-hook receives notices only while its exact service and subscription remain active.
import { CommunicationRequestClaim } from 'fhir-data-utils-ts/claims';
import { PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import { SubscriptionManager } from '../../managers/SubscriptionManager';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { mockKmsService } from '../mocks/kms.mock';
import { getEnvSectionId } from '../../utils/section-env';
import { getTenantVaultId } from '../../utils/tenant';

describe('SubscriptionManager', () => {
  it('persists an encrypted tenant/BFF FHIR R5 rest-hook Subscription', async () => {
    const vaultRepository = new VaultMemRepository();
    const vaultId = getTenantVaultId('health-care', 'tenant.example');
    await vaultRepository.createNewVault({ id: vaultId });
    const fetchFn = jest.fn(async () => ({ ok: true, status: 200 }));
    const manager = new SubscriptionManager({
      vaultRepository,
      kmsService: mockKmsService,
      tenantsCacheManager: { tenantExists: jest.fn(async () => true) } as any,
      fetchFn,
    });
    await manager.process({
      tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'health-care',
      section: 'entity', format: 'org.hl7.fhir.r5', resourceType: 'SubscriptionTopic', action: '_batch',
      content: { body: { entry: [{ resource: {
        resourceType: 'SubscriptionTopic', id: 'new-data-topic', status: 'active',
        url: 'https://profiles.example/SubscriptionTopic/new-data',
        resourceTrigger: [{ resource: 'Observation' }],
        canFilterBy: [{ resourceType: 'Observation', filterParameter: 'patient', comparator: ['eq'] }],
      } }] } },
    } as any);
    const result = await manager.process({
      tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'health-care',
      section: 'entity', format: 'org.hl7.fhir.r5', resourceType: 'Subscription', action: '_batch',
      content: { body: { resourceType: 'Bundle', type: 'batch', entry: [{ resource: {
        resourceType: 'Subscription', id: 'new-data', status: 'requested',
        topic: 'https://profiles.example/SubscriptionTopic/new-data',
        channelType: { code: 'rest-hook' }, endpoint: 'https://bff.example/fhir/subscriptions',
        filterBy: [{ resourceType: 'Observation', filterParameter: 'patient', value: 'Patient/123' }],
      } }] } },
    } as any);

    expect((result.body as any).data[0].response.status).toBe('201');
    const stored = await vaultRepository.get<any>(vaultId, 'new-data', getEnvSectionId('fhir-r5-subscriptions'));
    expect(stored?.jwe).toBeDefined();
    expect((result.body as any).data[0].resource.status).toBe('active');

    await manager.captureEvents({
      tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'health-care',
      section: 'individual', format: 'org.hl7.fhir.r5', resourceType: 'Observation', action: '_batch',
      content: { body: { entry: [{ resource: {
        resourceType: 'Observation', id: 'obs-1', subject: { reference: 'Patient/123' }, status: 'final',
      } }] } },
    } as any);
    expect(fetchFn).toHaveBeenCalledTimes(2);
    const outbox = await vaultRepository.getContainersInSection<any>(vaultId, getEnvSectionId('fhir-r5-subscription-notifications'));
    expect(outbox).toHaveLength(1);
  });

  it('rejects an individual Subscription without an exact subject filter', async () => {
    const manager = new SubscriptionManager({
      vaultRepository: new VaultMemRepository(), kmsService: mockKmsService,
      tenantsCacheManager: { tenantExists: jest.fn(async () => true) } as any,
    });
    const result = await manager.process({
      tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'health-care',
      section: 'individual', format: 'org.hl7.fhir.r5', resourceType: 'Subscription', action: '_batch',
      content: { body: { entry: [{ resource: {
        resourceType: 'Subscription', id: 'too-broad', status: 'requested',
        topic: 'https://profiles.example/SubscriptionTopic/new-data',
        channelType: { code: 'rest-hook' }, endpoint: 'https://bff.example/events',
      } }] } },
    } as any);
    expect((result.body as any).data[0].response.status).toBe('400');
  });

  it('notifies the BFF when DataConv writes an export-completion Communication', async () => {
    const vaultRepository = new VaultMemRepository();
    const vaultId = getTenantVaultId('onehealth-research', 'tenant.example');
    await vaultRepository.createNewVault({ id: vaultId });
    const fetchFn = jest.fn(async () => ({ ok: true, status: 200 }));
    const manager = new SubscriptionManager({
      vaultRepository, kmsService: mockKmsService,
      tenantsCacheManager: { tenantExists: jest.fn(async () => true) } as any, fetchFn,
    });
    const base = { tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'onehealth-research', section: 'entity', format: 'org.hl7.fhir.r5', action: '_batch' };
    await manager.process({ ...base, resourceType: 'SubscriptionTopic', content: { body: { entry: [{ resource: {
      resourceType: 'SubscriptionTopic', id: 'research-export-ready', status: 'active',
      url: 'https://profiles.example/SubscriptionTopic/research-export-ready',
      resourceTrigger: [{ resource: 'Communication' }],
    } }] } } } as any);
    await manager.process({ ...base, resourceType: 'Subscription', content: { body: { entry: [{ resource: {
      resourceType: 'Subscription', id: 'research-export-ready', status: 'requested',
      topic: 'https://profiles.example/SubscriptionTopic/research-export-ready',
      channelType: { code: 'rest-hook' }, endpoint: 'https://bff.example/fhir/subscriptions',
    } }] } } } as any);

    await manager.captureEvents({ ...base, resourceType: 'Communication', content: { body: { entry: [{ resource: {
      resourceType: 'Communication', id: 'job-terminal-export-1', status: 'completed',
      subject: { reference: 'ResearchStudy/study-one' },
      payload: [{ contentReference: { reference: 'Task/export-1' } }],
    } }] } } } as any);

    expect(fetchFn).toHaveBeenCalledTimes(2);
    const outbox = await vaultRepository.getContainersInSection<any>(vaultId, getEnvSectionId('fhir-r5-subscription-notifications'));
    expect(outbox).toHaveLength(1);
  });
});

describe('SubscriptionManager independent R5 notification boundary', () => {
  async function fixture(topicFilter: Record<string, unknown>) {
    const vaultRepository = new VaultMemRepository();
    const vaultId = getTenantVaultId('health-care', 'tenant.example');
    await vaultRepository.createNewVault({ id: vaultId });
    const fetchFn = jest.fn(async () => ({ ok: true, status: 200 }));
    const manager = new SubscriptionManager({ vaultRepository, kmsService: mockKmsService,
      tenantsCacheManager: { tenantExists: jest.fn(async () => true) } as any, fetchFn });
    const base = { tenantId: 'tenant.example', jurisdiction: 'ES', sector: 'health-care', section: 'entity', format: 'org.hl7.fhir.r5', action: '_batch' };
    const topic = { resourceType: 'SubscriptionTopic', id: 'new-data', url: 'https://profiles.example/SubscriptionTopic/new-data',
      status: 'active', resourceTrigger: [{ resource: 'Communication' }], canFilterBy: [topicFilter] };
    const topicResult = await manager.process({ ...base, resourceType: 'SubscriptionTopic', content: { body: { entry: [{ resource: topic }] } } } as any);
    return { manager, vaultRepository, vaultId, fetchFn, base, topic, topicResult };
  }

  it.each(['legacy', 'canonical'])('projects %s topic filter metadata without rewriting persisted records', async variant => {
    const filter = { ...(variant === 'legacy' ? { resourceType: 'Communication' } : { resource: 'http://hl7.org/fhir/StructureDefinition/Communication' }),
      filterParameter: 'status', comparator: ['eq'] };
    const f = await fixture(filter);
    expect((f.topicResult.body as any).data[0].response.status).toBe('201');
    const subscriptionResult = await f.manager.process({ ...f.base, resourceType: 'Subscription', content: { body: { entry: [{ resource: {
      resourceType: 'Subscription', id: 'new-data', status: 'requested', topic: f.topic.url,
      filterBy: [{ resourceType: 'Communication', filterParameter: 'status', comparator: 'eq', value: 'completed' }],
      channelType: { code: 'rest-hook' }, endpoint: 'https://bff.example/events', content: 'full-resource',
    } }] } } } as any);
    expect((subscriptionResult.body as any).data[0].response.status).toBe('201');
    const resource = { resourceType: 'Communication', id: 'event-1', status: 'completed' };
    await f.manager.captureEvents({ ...f.base, resourceType: 'Communication', content: { body: { entry: [{ resource }] } } } as any);
    expect(f.fetchFn).toHaveBeenCalledTimes(2);
    const handshake = JSON.parse((f.fetchFn.mock.calls[0] as unknown as [string, RequestInit])[1].body as string);
    expect(handshake.entry[0].fullUrl).toMatch(/^urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i);
    const notification = JSON.parse((f.fetchFn.mock.calls[1] as unknown as [string, RequestInit])[1].body as string);
    expect(notification.entry).toHaveLength(2);
    for (const entry of notification.entry) expect(entry.fullUrl).toMatch(/^urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i);
    expect(new Set(notification.entry.map((entry: any) => entry.fullUrl)).size).toBe(2);
    const status = notification.entry[0].resource;
    expect(status.eventsSinceSubscriptionStart).toBe('1');
    expect(status.notificationEvent[0].eventNumber).toBe('1');
    expect(status.notificationEvent[0].focus.reference).toBe(`${resource.resourceType}/${resource.id}`);
    expect(notification.entry[1].resource).toEqual(resource);
    const topics = await f.vaultRepository.getContainersInSection<any>(f.vaultId, getEnvSectionId('fhir-r5-subscription-topics'));
    expect(topics).toHaveLength(1);
    const stored = await mockKmsService.unprotectConfidentialData<any>(topics[0], f.vaultId);
    expect(stored.resource.canFilterBy).toEqual([filter]);
    expect(f.topic.canFilterBy).toEqual([filter]);
  });

  it('rejects contradictory legacy and canonical topic resource fields', async () => {
    const f = await fixture({ resource: 'Communication', resourceType: 'Observation', filterParameter: 'status', comparator: ['eq'] });
    expect((f.topicResult.body as any).data[0].response.status).toBe('400');
    const topics = await f.vaultRepository.getContainersInSection<any>(f.vaultId, getEnvSectionId('fhir-r5-subscription-topics'));
    expect(topics).toHaveLength(0);
  });

  it('does not deliver from a contradictory stored topic or silently rewrite it', async () => {
    const f = await fixture({ resourceType: 'Communication', filterParameter: 'status', comparator: ['eq'] });
    await f.manager.process({ ...f.base, resourceType: 'Subscription', content: { body: { entry: [{ resource: {
      resourceType: 'Subscription', id: 'new-data', status: 'requested', topic: f.topic.url,
      filterBy: [{ resourceType: 'Communication', filterParameter: 'status', comparator: 'eq', value: 'completed' }],
      channelType: { code: 'rest-hook' }, endpoint: 'https://bff.example/events', content: 'full-resource',
    } }] } } } as any);
    const section = getEnvSectionId('fhir-r5-subscription-topics');
    const original = (await f.vaultRepository.getContainersInSection<any>(f.vaultId, section))[0];
    const stored = await mockKmsService.unprotectConfidentialData<any>(original, f.vaultId);
    stored.resource.canFilterBy[0].resource = 'Observation';
    const contradictory = await mockKmsService.protectConfidentialData({
      id: original.id, status: original.status, sequence: Number(original.sequence) + 1, content: stored,
    } as any, f.vaultId);
    await f.vaultRepository.put(f.vaultId, [contradictory], section);
    const before = structuredClone(await f.vaultRepository.getContainersInSection<any>(f.vaultId, section));
    await f.manager.captureEvents({ ...f.base, resourceType: 'Communication', content: { body: { entry: [{ resource: {
      resourceType: 'Communication', id: 'event-1', status: 'completed',
    } }] } } } as any);
    expect(f.fetchFn).toHaveBeenCalledTimes(1);
    expect(await f.vaultRepository.getContainersInSection<any>(f.vaultId, section)).toEqual(before);
  });
});

describe('public institutional notice rest-hook', () => {
  it('checks the admitted receiver before registration and before each public delivery', async () => {
    const vaultRepository = new VaultMemRepository();
    const base = {tenantId:'synthetic-centre', sector:'health-care', jurisdiction:'CA-BC', section:'entity', format:'org.hl7.fhir.r5', action:'_batch'};
    const tenantVaultId = getTenantVaultId(base.sector, base.tenantId);
    await vaultRepository.createNewVault({id:tenantVaultId});
    await vaultRepository.createNewVault({id:'synthetic-host-vault'});
    await vaultRepository.put('synthetic-host-vault', [{id:'host'}, {id:tenantVaultId}], getEnvSectionId('tenants'));
    const serviceDid = 'did:web:receiver.example.invalid:bff';
    const endpoint = 'https://receiver.example.invalid/events';
    const resolve = jest.fn(async (_query: {serviceDid: string; endpoint: string; sector: string; jurisdiction: string}) => true);
    resolve.mockImplementation(async query => query.serviceDid === serviceDid && query.endpoint === endpoint
      && query.sector === base.sector && query.jurisdiction === base.jurisdiction);
    const fetchFn = jest.fn(async (_url: string | URL, _options?: RequestInit) => ({ok:true, status:202}));
    const signature = {body:'{"jsonapi":{"version":"1.1"},"data":[]}',proof:'header..signature',keyThumbprint:'key'};
    const signer = {sign:jest.fn(async () => signature),isAuthorized:jest.fn(async () => true)};
    const readPublication = jest.fn(async () => ({data:[{id:'appeal'}]}));
    const manager = new SubscriptionManager({vaultRepository, kmsService:mockKmsService, fetchFn, authorizePublicationReceiver:resolve,
      ...({publicationSigning:{signer, readPublication}} as any)});
    const dataset = 'ca-bc_health-care_public_blood-donation_whole-blood_o-rh-negative';
    const filterParameter = PublicAlertOperationalClaim.DatasetName;
    const topic = 'https://publisher.example.invalid/SubscriptionTopic/approved-receiver';
    const register = async (resource: any) => ((await manager.process({
      ...base, resourceType:resource.resourceType, content:{body:{entry:[{resource}]}},
    } as any)).body as any).data[0].response.status;
    expect(await register({
      resourceType:'SubscriptionTopic', id:'publication', url:topic, status:'active',
      resourceTrigger:[{resource:'CommunicationRequest'}],
      canFilterBy:[{resource:'CommunicationRequest', filterParameter, comparator:['eq']}],
    })).toBe('201');
    const subscription = (url: string, withIdentity = true) => ({
      resourceType:'Subscription', id:'receiver', status:'requested', topic, endpoint:url,
      channelType:{code:'rest-hook'}, content:'id-only', contentType:'application/vnd.api+json',
      filterBy:[{resourceType:'CommunicationRequest', filterParameter, comparator:'eq', value:dataset}],
      ...(withIdentity ? {extension:[{url:'urn:antifraud:subscription:receiver-service:v1',valueReference:{reference:serviceDid}}]} : {}),
    });
    expect(await register(subscription(endpoint, false))).toBe('400');
    expect(await register(subscription('https://receiver.example.invalid/wrong'))).toBe('400');
    expect(fetchFn).not.toHaveBeenCalled();
    expect(await register(subscription(endpoint))).toBe('201');
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const resource = {resourceType:'CommunicationRequest', id:'appeal', meta:{claims:{
      [filterParameter]:[dataset], [CommunicationRequestClaim.Status]:['active'],
      [CommunicationRequestClaim.Intent]:['order'], [CommunicationRequestClaim.InformationProvider]:[`Organization/${base.tenantId}`],
      [CommunicationRequestClaim.AuthoredOn]:[new Date(Date.now() - 60_000).toISOString()],
      [CommunicationRequestClaim.OccurrencePeriodEnd]:[new Date(Date.now() + 60_000).toISOString()],
    }}};
    const request = {
      ...base, section:'organization', resourceType:'CommunicationRequest',
      content:{body:{data:[{request:{method:'POST'},resource}]}},
    } as any;
    const changedAt = new Date().toISOString();
    const accepted = {...resource, meta:{claims:{...resource.meta.claims, 'CommunicationRequest.meta.versionId':['version-1']}}};
    const commit = {action:'publish',sequence:0,publicationSecond:Math.floor(Date.parse(changedAt) / 1000),changedAt};
    const receipt = {response:{status:'201',etag:'W/"version-1"'},resource:accepted,meta:{publicNoticeCommit:commit}};
    const notify = (result = receipt) => manager.captureEvents(request, {body:{data:[result]}} as any);
    await manager.captureEvents(request);
    await notify({...receipt, meta:{} as typeof receipt.meta});
    await notify({...receipt, resource:{...accepted,id:'different-notice'}});
    await notify({...receipt, response:{...receipt.response,etag:'W/"some-other-version"'}});
    expect(fetchFn).toHaveBeenCalledTimes(1);
    await notify();
    const outboxRows = await vaultRepository.getContainersInSection<any>(tenantVaultId, getEnvSectionId('fhir-r5-subscription-notifications'));
    const outboxContents = await Promise.all(outboxRows.map(row => mockKmsService.unprotectConfidentialData(row, tenantVaultId)));
    expect(outboxContents).toEqual([expect.objectContaining({publicationCommit:{...commit,versionId:'version-1'}})]);
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(fetchFn).toHaveBeenLastCalledWith(endpoint, expect.objectContaining({
      body:signature.body, headers:{'content-type':'application/vnd.api+json','x-publication-signature':signature.proof},
    }));
    expect(readPublication).toHaveBeenCalledTimes(1);
    resolve.mockResolvedValue(false);
    await notify();
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(resolve).toHaveBeenLastCalledWith({serviceDid,endpoint,jurisdiction:base.jurisdiction,sector:base.sector});
    jest.useFakeTimers();
    try {
      resolve.mockResolvedValue(true);
      fetchFn.mockResolvedValueOnce({ok:false, status:503});
      await notify();
      expect(fetchFn).toHaveBeenCalledTimes(3);
      const firstAttempt = fetchFn.mock.calls[2]![1];
      await jest.advanceTimersByTimeAsync(2100);
      expect(fetchFn).toHaveBeenCalledTimes(4);
      expect(fetchFn.mock.calls[3]?.[1]?.body).toBe(firstAttempt?.body);
      expect(fetchFn.mock.calls[3]?.[1]?.headers).toEqual(firstAttempt?.headers);
      expect(signer.sign).toHaveBeenCalledTimes(2);
      expect(signer.isAuthorized).toHaveBeenCalledTimes(3);
      signer.isAuthorized.mockResolvedValue(false);
      await notify();
      expect(fetchFn).toHaveBeenCalledTimes(4);
    } finally {
      jest.useRealTimers();
    }
  });

  it('sends id-only signals for a publication and committed withdrawal on the subscribed dataset', async () => {
    const vaultRepository = new VaultMemRepository();
    const tenantId = 'synthetic-blood-centre';
    const sector = 'health-care';
    const jurisdiction = 'CA-BC';
    const vaultId = getTenantVaultId(sector, tenantId);
    await vaultRepository.createNewVault({ id: vaultId });
    await vaultRepository.createNewVault({ id: 'synthetic-host-vault' });
    await vaultRepository.put('synthetic-host-vault', [{id: 'host'}, {id: vaultId}], getEnvSectionId('tenants'));
    const sent: unknown[] = [];
    const manager = new SubscriptionManager({ vaultRepository, kmsService: mockKmsService,
      fetchFn: async (_url, init) => {
        sent.push(JSON.parse(String(init?.body)));
        return {ok: true, status: 202};
      },
    });
    const base = {tenantId, sector, jurisdiction, section: 'entity', format: 'org.hl7.fhir.r5', action: '_batch'};
    const topic = 'https://publisher.example.invalid/SubscriptionTopic/institutional-notices';
    const dataset = 'ca-bc_health-care_public_blood-donation_whole-blood_o-rh-negative';
    const filterParameter = PublicAlertOperationalClaim.DatasetName;
    const register = (resource: any) => manager.process({
      ...base, resourceType: resource.resourceType, content: {body: {entry: [{resource}]}},
    } as any);
    const topicResult = await register({resourceType: 'SubscriptionTopic', id: 'public-notices', url: topic, status: 'active',
      resourceTrigger: [{resource: 'CommunicationRequest'}],
      canFilterBy: [{resource: 'CommunicationRequest', filterParameter, comparator: ['eq']}],
    });
    const subscriptionResult = await register({resourceType: 'Subscription', id: 'o-negative', status: 'requested', topic,
      filterBy: [{resourceType: 'CommunicationRequest', filterParameter, comparator: 'eq', value: dataset}],
      channelType: {code: 'rest-hook'}, endpoint: 'https://bff.example.invalid/subscription-events', content: 'id-only',
    });
    expect((topicResult.body as any).data[0].response.status).toBe('201');
    expect((subscriptionResult.body as any).data[0].response.status).toBe('201');
    const full = await register({resourceType: 'Subscription', id: 'reject-full', status: 'requested', topic,
      filterBy: [{resourceType: 'CommunicationRequest', filterParameter, comparator: 'eq', value: dataset}],
      channelType: {code: 'rest-hook'}, endpoint: 'https://bff.example.invalid/subscription-events', content: 'full-resource',
    });
    expect((full.body as any).data[0].response.status).toBe('400');
    expect(sent).toHaveLength(1);
    const now = Date.now();
    const claims = {
      [PublicAlertOperationalClaim.DatasetName]: [dataset],
      [CommunicationRequestClaim.Status]: ['active'],
      [CommunicationRequestClaim.Intent]: ['order'],
      [CommunicationRequestClaim.InformationProvider]: [`Organization/${tenantId}`],
      [CommunicationRequestClaim.AuthoredOn]: [new Date(now - 60000).toISOString()],
      [CommunicationRequestClaim.OccurrencePeriodEnd]: [new Date(now + 60000).toISOString()],
    };
    const resources = [
      {id: 'private-request', meta: {claims: {}}},
      {id: 'other-group', meta: {claims: {...claims, [PublicAlertOperationalClaim.DatasetName]: [dataset.replace('o-rh-negative','a-rh-positive')]}}},
      {id: 'unverified', meta: {claims: {...claims, [CommunicationRequestClaim.InformationProvider]: ['Organization/another-centre']}}},
      {id: 'expired', meta: {claims: {...claims, [CommunicationRequestClaim.OccurrencePeriodEnd]: [new Date(now - 1000).toISOString()]}}},
      {id: 'accepted-publication', meta: {claims}},
    ].map(resource => ({resourceType: 'CommunicationRequest', ...resource}));
    const privateEnvelope = {
      ...base, section:'organization', resourceType:'CommunicationRequest',
      content:{body:{organizationPublication:{document:{data:[]}}, data:[{resource:resources.at(-1)}]}},
    };
    await manager.captureEvents(privateEnvelope as any);
    expect(sent).toHaveLength(1);
    await manager.captureEvents({ ...base, section: 'organization', resourceType: 'CommunicationRequest',
      content: { body: { data: resources.map(resource => ({resource})) } },
    } as any);
    expect(sent).toHaveLength(2);
    const event = sent[1] as {entry: Array<{resource: {[key: string]: unknown}}>};
    expect(event.entry).toHaveLength(1);
    expect(event.entry[0].resource).toMatchObject({type: 'event-notification', topic,
      notificationEvent: [{focus: {reference: 'CommunicationRequest/accepted-publication'}}],
    });
    expect(JSON.stringify(event)).not.toContain(dataset);
    await manager.captureEvents({ ...base, section: 'organization', resourceType: 'CommunicationRequest',
      content: { body: { data: [{request: {method: 'POST'}, resource: resources.find(resource => resource.id === 'accepted-publication')}] } },
    } as any, {body: {data: [{response: {status: '200'}}]}} as any);
    expect(sent).toHaveLength(2);

    const savedPublication = resources.find(resource => resource.id === 'accepted-publication')!;
    const withdrawal = {...savedPublication, meta: {claims: {...claims, [CommunicationRequestClaim.Status]: ['revoked']}}};
    const withdrawalJob = {
      ...base, section: 'organization', resourceType: 'CommunicationRequest',
      content: {body: {data: [{request: {method: 'PUT'}, resource: withdrawal}]}},
    } as any;
    await manager.captureEvents(withdrawalJob);
    await manager.captureEvents(withdrawalJob, {body: {data: [{response: {status: '412'}}]}} as any);
    await manager.captureEvents(withdrawalJob, {body: {data: [
      {response: {status: '200'}, resource: {...withdrawal, id: 'another-notice'}},
    ]}} as any);
    expect(sent).toHaveLength(2);
    await manager.captureEvents(withdrawalJob, {body: {data: [
      {response: {status: '200'}, resource: withdrawal},
    ]}} as any);
    expect(sent).toHaveLength(3);
    expect((sent[2] as typeof event).entry[0].resource).toMatchObject({
      notificationEvent: [{focus: {reference: 'CommunicationRequest/accepted-publication'}}],
    });
    expect(JSON.stringify(sent[2])).not.toContain(dataset);
  });
});
