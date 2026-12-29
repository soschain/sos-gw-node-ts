import { ResourceTypesFhirR5 } from 'fhir-data-utils-ts';
import { HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';
import { CommunicationRequestClaim } from 'fhir-data-utils-ts/claims';
import { assertPublicNotificationDatasetName, PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import type { createPublicNoticeEventReader, PublicNoticeEventSelection } from '../services/PublicNoticeEventSource';
import type { PublicationSourceSigner, SignedPublicationEvent } from '../services/IcaPublicationReceiver';
import type { PublicNoticeCommit } from '../services/PublicNoticeVersion';
import { isOrganizationPublicationEnvelope } from '../services/OrganizationPublicationOperations';
import { publicationReceiverExtension, type AuthorizePublicationReceiver, type PublicationReceiver } from '../services/IcaPublicationReceiver';
import { randomUUID } from 'crypto';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import { IssueLevel, IssueType } from 'fhir-data-utils-ts/operation-outcome';
import {
  buildSubscriptionNotificationR5,
  matchesSubscriptionEventR5,
} from 'fhir-data-utils-ts/subscription-r5';
import type { SubscriptionEventTopicR5 } from 'fhir-data-utils-ts/subscription-r5';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { SUBJECT_SECTION_INDIVIDUAL } from '../constants/domain';
import { createOperationOutcome } from '../utils/outcome';
import { getEnvSectionId } from '../utils/section-env';
import { getTenantVaultId } from '../utils/tenant';
import type { ITenantsManager } from './ITenantsManager';
import type { ISubscriptionProcessor } from './registry';

type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Pick<Response, 'ok' | 'status'>>;
type TopicFilter = NonNullable<SubscriptionEventTopicR5['canFilterBy']>[number];
type StoredTopic = Omit<SubscriptionEventTopicR5, 'canFilterBy'> & {
  canFilterBy?: readonly (TopicFilter & { resourceType?: string })[];
};

/** Project the historical persisted topic spelling at this versioned R5 boundary only. */
function notificationTopic(topic: StoredTopic): SubscriptionEventTopicR5 | undefined {
  if (topic.canFilterBy === undefined) return topic;
  if (!Array.isArray(topic.canFilterBy)) return undefined;
  const filters: TopicFilter[] = [];
  for (const filter of topic.canFilterBy) {
    if (!filter || typeof filter !== 'object') return undefined;
    const { resourceType, ...canonical } = filter;
    if (resourceType !== undefined && (typeof resourceType !== 'string'
      || (canonical.resource !== undefined && canonical.resource !== resourceType))) return undefined;
    filters.push({ ...canonical, ...(resourceType === undefined ? {} : { resource: resourceType }) });
  }
  return { ...topic, canFilterBy: filters };
}

export interface SubscriptionManagerDeps {
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  tenantsCacheManager?: ITenantsManager;
  fetchFn?: FetchLike;
  authorizePublicationReceiver?: AuthorizePublicationReceiver;
  publicationSigning?: Readonly<{signer: PublicationSourceSigner; readPublication: ReturnType<typeof createPublicNoticeEventReader>}>;
}

type CommittedPublicationRevision = PublicNoticeCommit & Readonly<{versionId: string}>;
type BoundPublicationReceiver = PublicationReceiver & Readonly<{dataset: string; topic: string}>;
const TOPICS_SECTION = 'fhir-r5-subscription-topics';
const SUBSCRIPTIONS_SECTION = 'fhir-r5-subscriptions';
const signedPublicationMediaType = 'application/vnd.api+json';
const OUTBOX_SECTION = 'fhir-r5-subscription-notifications';

/** Owns FHIR R5 SubscriptionTopic registration, matching and durable rest-hook delivery. */
export class SubscriptionManager implements ISubscriptionProcessor {
  private readonly fetchFn: FetchLike;
  private readonly scheduledOutboxIds = new Set<string>();

  constructor(private readonly deps: SubscriptionManagerDeps) {
    this.fetchFn = deps.fetchFn || globalThis.fetch.bind(globalThis);
  }

  public async process(job: JobRequest): Promise<IDecodedDidcommPayload> {
    if (String(job.format).toLowerCase() !== 'org.hl7.fhir.r5' || job.action !== '_batch') {
      throw new Error('SubscriptionManager supports only org.hl7.fhir.r5 _batch registration.');
    }
    if (!['entity', SUBJECT_SECTION_INDIVIDUAL].includes(String(job.section))) {
      throw new Error('FHIR R5 subscriptions must use the entity or individual section.');
    }
    if (!job.tenantId || !job.sector) throw new Error('Missing tenantId or sector.');

    const vaultId = getTenantVaultId(job.sector as string, job.tenantId);
    const tenantExists = this.deps.tenantsCacheManager
      ? await this.deps.tenantsCacheManager.tenantExists(vaultId)
      : await this.deps.vaultRepository.vaultExists(vaultId);
    const entries = Array.isArray((job.content?.body as any)?.entry) ? (job.content?.body as any).entry : [];
    const responseEntries: any[] = [];

    for (const entry of entries) {
      const resource = entry?.resource;
      try {
        if (!tenantExists) throw new Error(`Tenant vault not found: ${vaultId}`);
        if (resource?.resourceType === 'SubscriptionTopic') {
          this.validateTopic(resource);
          await this.store(vaultId, TOPICS_SECTION, resource.id, resource.status, { resource });
        } else {
          this.validateSubscription(resource, String(job.section));
          const publicDataset = hasPublicDatasetFilter(resource) ? publicDatasetFilter(resource, job.section, job) : undefined;
          if (resource.contentType === signedPublicationMediaType && (!publicDataset || !this.deps.publicationSigning
            || !this.deps.authorizePublicationReceiver || resource.parameter?.length)) {
            throw new Error('Signed publication subscriptions require one admitted dataset and a configured source signer.');
          }
          const topic = await this.findTopic(vaultId, resource.topic);
          if (!topic || topic.status !== 'active') throw new Error(`Active SubscriptionTopic not found: ${resource.topic}`);
          this.validateFilters(resource, topic);
          if (publicDataset && resource.status !== 'off') {
            const receiver = this.publicationReceiver(resource, job, publicDataset);
            if (receiver && !await this.deps.authorizePublicationReceiver?.(receiverQuery(receiver))) {
              throw new Error('The publication receiver has no current ICA approval for this endpoint.');
            }
          }
          const activated = resource.status !== 'off' && await this.sendHandshake(resource, topic);
          resource.status = resource.status === 'off' ? 'off' : activated ? 'active' : 'requested';
          await this.store(vaultId, SUBSCRIPTIONS_SECTION, resource.id, resource.status, {
            resource, scope: job.section, createdAt: new Date().toISOString(), eventCount: 0,
          });
        }
        responseEntries.push({
          type: resource.resourceType,
          response: {
            status: String(HttpStatusCodes.Created),
            location: `/${job.tenantId}/cds-${job.jurisdiction}/v1/${job.sector}/${job.section}/org.hl7.fhir.r5/${resource.resourceType}/${resource.id}`,
          },
          resource: { resourceType: resource.resourceType, id: resource.id, status: resource.status },
        });
      } catch (error: any) {
        responseEntries.push({
          type: resource?.resourceType || 'Subscription',
          response: {
            status: error.message.includes('not found') ? '404' : '400',
            outcome: createOperationOutcome(IssueLevel.Error, IssueType.Invalid, error.message),
          },
        });
      }
    }

    return {
      jti: randomUUID(), type: 'transaction-response', thid: job.content?.thid as string,
      iss: job.content?.aud as string, aud: job.content?.iss as string,
      body: { resourceType: ResourceTypesFhirR4.Bundle, type: '_batch-response', data: responseEntries },
    };
  }

  /** Captures successful resource writes, matches active topics and delivers durable notifications. */
  public async captureEvents(job: JobRequest, result?: IDecodedDidcommPayload): Promise<void> {
    if (!job.tenantId || !job.sector) return;
    if (isOrganizationPublicationEnvelope(job.content?.body)) return;
    if (String(job.resourceType) === 'Subscription' || String(job.resourceType) === 'SubscriptionTopic') return;
    const responses = (result?.body as any)?.data || [];
    const entries = this.readEntries(job).map((entry, index) => ({
      entry, responseStatus: responses[index] ? String(responses[index]?.response?.status || '') : undefined,
      committedResource: responses[index]?.resource,
      committedEntry: responses[index],
    })).filter(({responseStatus}) => responseStatus === undefined || /^2\d\d$/.test(responseStatus));
    if (!entries.length) return;
    const vaultId = getTenantVaultId(job.sector as string, job.tenantId);
    await this.retryPending(vaultId);
    const subscriptions = await this.readSection(vaultId, SUBSCRIPTIONS_SECTION);
    const topics = await this.readSection(vaultId, TOPICS_SECTION);

    for (const {entry, responseStatus, committedResource, committedEntry} of entries) {
      const resource = entry?.resource;
      if (!resource?.resourceType || !resource.id) continue;
      for (const stored of subscriptions) {
        const subscription = stored.resource;
        if (subscription?.status !== 'active') continue;
        const topic = topics.find((candidate) => candidate.resource?.url === subscription.topic)?.resource;
        if (!topic) continue;
        let matchingTopic: SubscriptionEventTopicR5 | undefined;
        try { matchingTopic = notificationTopic(this.projectTopicFilterResources(topic)); }
        catch {
          console.warn('[SubscriptionManager] Unsupported topic filters; delivery denied.');
          continue;
        }
        const publicDatasetSubscription = hasPublicDatasetFilter(subscription);
        if (publicDatasetSubscription && responseStatus === '200' && String(entry?.request?.method || '').toUpperCase() === 'POST') continue;
        const publicationCommit = publicDatasetSubscription && this.deps.authorizePublicationReceiver
          ? committedPublicationRevision(entry, committedEntry) : undefined;
        if (publicDatasetSubscription && this.deps.authorizePublicationReceiver && !publicationCommit) continue;
        const withdrawn = publicDatasetSubscription && (publicationCommit
          ? publicationCommit.action === 'withdraw' : publicNoticeClaim(resource, CommunicationRequestClaim.Status) === 'revoked');
        if (withdrawn && (responseStatus !== '200' || String(entry?.request?.method || '').toUpperCase() !== HttpRequestMethods.Put
          || committedResource?.id !== resource.id || committedResource?.resourceType !== resource.resourceType
          || publicNoticeClaim(committedResource, CommunicationRequestClaim.Status) !== 'revoked')) continue;
        const eventSelection = publicDatasetSubscription
          ? publicDatasetEventSelection(publicationCommit || withdrawn ? committedResource : resource, subscription, stored.scope, job, withdrawn)
          : resource;
        if (!matchingTopic || !eventSelection || !matchesSubscriptionEventR5(subscription, matchingTopic, eventSelection)) continue;
        let publicationReceiver: BoundPublicationReceiver | undefined;
        if (publicDatasetSubscription) {
          try { publicationReceiver = this.publicationReceiver(subscription, job, publicDatasetFilter(subscription, stored.scope, job)); }
          catch { continue; }
        }
        const signedProfile = subscription.contentType === signedPublicationMediaType;
        if (signedProfile && (!publicationReceiver || !publicationCommit || publicationCommit.sequence === undefined)) continue;
        const signedPublicationSelection: PublicNoticeEventSelection | undefined = signedProfile && publicationReceiver && publicationCommit ? {
          tenantId:job.tenantId, publicationId:resource.id, commit:publicationCommit,
          sector:publicationReceiver.sector, jurisdiction:publicationReceiver.jurisdiction, dataset:publicationReceiver.dataset,
        } : undefined;
        const eventNumber = Number(stored.eventCount || 0) + 1;
        const notification = this.buildNotification(subscription, topic, resource, eventNumber);
        stored.eventCount = eventNumber;
        await this.store(vaultId, SUBSCRIPTIONS_SECTION, subscription.id, 'active', stored);
        const outboxId = randomUUID();
        const outbox = {
          id: outboxId, subscriptionId: subscription.id, endpoint: subscription.endpoint,
          parameters: subscription.parameter || [], notification, serializedNotification: JSON.stringify(notification), status: 'pending', attempts: 0,
          publicPublication: publicDatasetSubscription,
          ...(publicationReceiver ? {publicationReceiver} : {}),
          ...(publicationCommit ? {publicationCommit} : {}),
          ...(signedPublicationSelection ? {signedPublicationSelection} : {}),
          createdAt: new Date().toISOString(), nextAttemptAt: Date.now(),
        };
        await this.store(vaultId, OUTBOX_SECTION, outboxId, 'pending', outbox);
        await this.deliver(vaultId, outbox);
      }
    }
  }

  private readEntries(job: JobRequest): any[] {
    const body = job.content?.body as any;
    return (Array.isArray(body?.entry) && body.entry) || (Array.isArray(body?.data) && body.data) || [];
  }

  private async store(vaultId: string, section: string, id: string, status: string, content: any): Promise<void> {
    const existing = await this.deps.vaultRepository.get<ConfidentialStorageDoc>(vaultId, id, getEnvSectionId(section));
    const doc: ConfidentialStorageDoc = { id, status, sequence: Number(existing?.sequence ?? -1) + 1, content };
    const protectedDoc = await this.deps.kmsService.protectConfidentialData(doc, vaultId);
    await this.deps.vaultRepository.put(vaultId, [protectedDoc], getEnvSectionId(section));
  }

  private async readSection(vaultId: string, section: string): Promise<any[]> {
    const docs = await this.deps.vaultRepository.getContainersInSection<ConfidentialStorageDoc>(vaultId, getEnvSectionId(section));
    return Promise.all(docs.map((doc) => this.deps.kmsService.unprotectConfidentialData<any>(doc, vaultId)));
  }

  private async findTopic(vaultId: string, url: string): Promise<any | undefined> {
    return (await this.readSection(vaultId, TOPICS_SECTION)).find((item) => item.resource?.url === url)?.resource;
  }

  private validateTopic(topic: any): void {
    if (!topic?.id || !topic.url || !['draft', 'active', 'retired', 'unknown'].includes(topic.status)) {
      throw new Error('SubscriptionTopic requires id, canonical url and valid status.');
    }
    if (!Array.isArray(topic.resourceTrigger) || !topic.resourceTrigger.some((trigger: any) => trigger.resource)) {
      throw new Error('SubscriptionTopic requires at least one resourceTrigger.resource.');
    }
    this.projectTopicFilterResources(topic);
  }

  /** Reads historical topic filter spelling without rewriting the stored native configuration. */
  private projectTopicFilterResources(topic: any): any {
    if (topic.canFilterBy === undefined) return topic;
    if (!Array.isArray(topic.canFilterBy)) throw new Error('SubscriptionTopic.canFilterBy must be an array.');
    return { ...topic, canFilterBy: topic.canFilterBy.map((filter: any) => {
      if (!filter || typeof filter !== 'object' || Array.isArray(filter)) throw new Error('SubscriptionTopic filter definition must be an object.');
      const { resourceType: historicalResource, resource: standardResource, ...definition } = filter;
      const legacy = this.resourceDefinitionKind(historicalResource);
      const canonical = this.resourceDefinitionKind(standardResource);
      if (legacy !== undefined && canonical !== undefined && legacy !== canonical) {
        throw new Error('SubscriptionTopic filter resource fields contradict each other.');
      }
      const resource = canonical ?? legacy;
      return { ...definition, ...(resource !== undefined ? { resource } : {}) };
    }) };
  }

  private resourceDefinitionKind(value: unknown): string | undefined {
    if (value === undefined) return undefined;
    if (typeof value !== 'string' || !value.trim()) throw new Error('Subscription filter resource must be a nonempty URI.');
    return value.trim().replace(/^http:\/\/hl7\.org\/fhir\/StructureDefinition\//, '');
  }

  private validateSubscription(resource: any, section: string): void {
    if (!resource || resource.resourceType !== 'Subscription') throw new Error('Expected FHIR R5 Subscription resource.');
    if (!String(resource.id || '').trim()) throw new Error('Subscription.id is required.');
    if (!['requested', 'off'].includes(String(resource.status))) throw new Error('Subscription.status must be requested or off.');
    if (!String(resource.topic || '').trim()) throw new Error('Subscription.topic is required.');
    if (resource.channelType?.code !== 'rest-hook') throw new Error('The current profile requires channelType rest-hook.');
    let endpoint: URL;
    try { endpoint = new URL(String(resource.endpoint || '')); } catch { throw new Error('Subscription.endpoint must be HTTPS.'); }
    if (endpoint.protocol !== 'https:') throw new Error('Subscription.endpoint must be HTTPS.');
    this.assertEndpointAllowed(endpoint);
    if (section === SUBJECT_SECTION_INDIVIDUAL) {
      const exact = Array.isArray(resource.filterBy) && resource.filterBy.some((filter: any) =>
        ['patient', 'subject'].includes(String(filter?.filterParameter || '').toLowerCase())
        && String(filter?.value || '').trim() && !String(filter.value).includes('*') && !String(filter.value).includes(','));
      if (!exact) throw new Error('An individual Subscription requires an exact patient or subject filter.');
    }
  }

  private assertEndpointAllowed(endpoint: URL): void {
    if (process.env.NODE_ENV !== 'production') return;
    const allowed = String(process.env.FHIR_SUBSCRIPTION_ENDPOINT_HOSTS || '').split(',').map((v) => v.trim().toLowerCase()).filter(Boolean);
    if (!allowed.includes(endpoint.hostname.toLowerCase())) throw new Error('Subscription endpoint host is not allowlisted.');
  }

  private validateFilters(subscription: any, topic: any): void {
    const matchingTopic = this.projectTopicFilterResources(topic);
    for (const filter of subscription.filterBy || []) {
      const resource = this.resourceDefinitionKind(filter.resourceType);
      const allowed = (matchingTopic.canFilterBy || []).find((candidate: any) =>
        candidate.filterParameter === filter.filterParameter
        && (!candidate.resource || !resource || candidate.resource === resource));
      if (!allowed) throw new Error(`SubscriptionTopic does not allow filter '${filter.filterParameter}'.`);
      const comparator = filter.comparator || 'eq';
      if (filter.modifier !== undefined || !['eq', 'ne'].includes(comparator)) {
        throw new Error('The current Subscription filter profile supports eq/ne without modifiers.');
      }
      if ((filter.comparator && !allowed.comparator?.includes(comparator))
        || (allowed.comparator?.length && !allowed.comparator.includes(comparator))) {
        throw new Error(`SubscriptionTopic does not allow comparator '${comparator}'.`);
      }
    }
  }

  private async sendHandshake(subscription: any, topic: any): Promise<boolean> {
    const bundle = this.buildStatusBundle(subscription, topic, 'handshake');
    try { return (await this.post(subscription.endpoint, subscription.parameter || [], bundle)).ok; } catch { return false; }
  }

  private buildNotification(subscription: any, topic: any, resource: any, eventNumber: number): any {
    return buildSubscriptionNotificationR5({
      subscriptionReference: `Subscription/${subscription.id}`,
      topic: topic.url,
      eventNumber,
      eventsSinceSubscriptionStart: eventNumber,
      timestamp: new Date().toISOString(),
      statusFullUrl: `urn:uuid:${randomUUID()}`,
      focusReference: `${resource.resourceType}/${resource.id}`,
      ...(subscription.content === 'full-resource' ? {
        focusResource: resource,
        focusFullUrl: `urn:uuid:${randomUUID()}`,
      } : {}),
    });
  }

  private buildStatusBundle(subscription: any, topic: any, type: string, eventNumber?: number, focus?: string): any {
    const timestamp = new Date().toISOString();
    return { resourceType: ResourceTypesFhirR4.Bundle, type: 'subscription-notification', timestamp, entry: [{ fullUrl: `urn:uuid:${randomUUID()}`, resource: {
      resourceType: ResourceTypesFhirR5.SubscriptionStatus, status: subscription.status === 'requested' ? 'requested' : 'active', type,
      subscription: { reference: `Subscription/${subscription.id}` }, topic: topic.url,
      ...(eventNumber ? { eventsSinceSubscriptionStart: String(eventNumber), notificationEvent: [{ eventNumber: String(eventNumber), timestamp, focus: { reference: focus } }] } : {}),
    } }] };
  }

  private async post(endpoint: string, parameters: any[], body: any, serializedBody?: string): Promise<Pick<Response, 'ok' | 'status'>> {
    const headers: Record<string, string> = { 'content-type': 'application/fhir+json' };
    for (const parameter of parameters) headers[String(parameter.name).toLowerCase()] = String(parameter.value);
    return this.fetchFn(endpoint, { method: HttpRequestMethods.Post, redirect: 'error', headers, body: serializedBody ?? JSON.stringify(body), signal: AbortSignal.timeout(5000) });
  }

  private publicationReceiver(subscription: any, job: JobRequest, dataset: string): BoundPublicationReceiver | undefined {
    const identity = receiverIdentity(subscription);
    if (identity === undefined && !this.deps.authorizePublicationReceiver) return undefined;
    if (!identity || !this.deps.authorizePublicationReceiver) throw new Error('An ICA-verified publication receiver DID is required.');
    return {serviceDid:identity, endpoint:subscription.endpoint, jurisdiction:String(job.jurisdiction), sector:String(job.sector),
      topic:subscription.topic, dataset};
  }

  private async canDeliver(vaultId: string, outbox: any): Promise<boolean> {
    const receiver: BoundPublicationReceiver | undefined = outbox.publicationReceiver;
    if (!this.deps.authorizePublicationReceiver) return !receiver;
    const document = await this.deps.vaultRepository.get<ConfidentialStorageDoc>(
      vaultId, outbox.subscriptionId, getEnvSectionId(SUBSCRIPTIONS_SECTION),
    );
    if (!document || document.status !== 'active') return false;
    const {resource:subscription, scope} = await this.deps.kmsService.unprotectConfidentialData<any>(document, vaultId);
    if (!subscription || subscription.status !== 'active' || subscription.endpoint !== outbox.endpoint) return false;
    if (!receiver) return !outbox.publicPublication && !hasPublicDatasetFilter(subscription);
    let dataset: string;
    try { dataset = publicDatasetFilter(subscription, scope, receiver); }
    catch { return false; }
    if (!outbox.publicationCommit || Boolean(outbox.signedPublicationSelection) !== (subscription.contentType === signedPublicationMediaType)) return false;
    return receiver.topic === subscription.topic && receiver.dataset === dataset && receiver.serviceDid === receiverIdentity(subscription)
      && await this.deps.authorizePublicationReceiver(receiverQuery(receiver));
  }

  private async deliver(vaultId: string, outbox: any): Promise<void> {
    try {
      if (!await this.canDeliver(vaultId, outbox)) {
        outbox.status = 'failed';
        outbox.lastError = 'delivery-authorization-inactive';
      } else {
        const response = outbox.signedPublicationSelection
          ? await this.postSignedPublication(vaultId,outbox)
          : await this.post(outbox.endpoint, outbox.parameters, outbox.notification, outbox.serializedNotification);
        outbox.attempts += 1;
        outbox.status = response?.ok ? 'delivered' : !response || outbox.attempts >= 5 ? 'failed' : 'retryable';
        if (response) outbox.lastStatus = response.status;
        else outbox.lastError = 'publication-source-authorization-inactive';
      }
    } catch (error: any) {
      outbox.attempts += 1;
      outbox.status = outbox.attempts >= 5 ? 'failed' : 'retryable';
      outbox.lastError = String(error?.message || error);
    }
    outbox.updatedAt = new Date().toISOString();
    const retryDelay = Math.min(60_000, 1000 * (2 ** outbox.attempts));
    outbox.nextAttemptAt = Date.now() + retryDelay;
    await this.store(vaultId, OUTBOX_SECTION, outbox.id, outbox.status, outbox);
    if (outbox.status === 'retryable') this.scheduleRetry(vaultId, outbox, retryDelay);
  }

  private async postSignedPublication(vaultId: string, outbox: any) {
    const selection: PublicNoticeEventSelection = outbox.signedPublicationSelection;
    const signing = this.deps.publicationSigning;
    if (!signing) return undefined;
    let message: SignedPublicationEvent | undefined = outbox.signedPublication;
    if (!message) {
      const document = await signing.readPublication(vaultId,selection);
      if (!document) return undefined;
      message = await signing.signer.sign(document,{
        id:outbox.id, audience:outbox.publicationReceiver.serviceDid,
        subscription:outbox.subscriptionId, issuedAt:outbox.createdAt,
      });
      if (!message) return undefined;
      outbox.signedPublication = message;
      await this.store(vaultId,OUTBOX_SECTION,outbox.id,outbox.status,outbox);
    }
    if (!await signing.signer.isAuthorized(selection,message.keyThumbprint)) return undefined;
    return this.fetchFn(outbox.endpoint,{
      method:HttpRequestMethods.Post, redirect:'error', signal:AbortSignal.timeout(5000),
      headers:{'content-type':signedPublicationMediaType,'x-publication-signature':message.proof}, body:message.body,
    });
  }

  private async retryPending(vaultId: string): Promise<void> {
    const pending = await this.readSection(vaultId, OUTBOX_SECTION).catch(() => []);
    for (const outbox of pending) {
      if (outbox.status === 'retryable'
        && !this.scheduledOutboxIds.has(outbox.id)
        && Number(outbox.nextAttemptAt || 0) <= Date.now()) await this.deliver(vaultId, outbox);
    }
  }

  private scheduleRetry(vaultId: string, outbox: any, delay: number): void {
    if (this.scheduledOutboxIds.has(outbox.id)) return;
    this.scheduledOutboxIds.add(outbox.id);
    const timer = setTimeout(() => {
      this.scheduledOutboxIds.delete(outbox.id);
      void this.deliver(vaultId, outbox).catch((error) =>
        console.error(`[FHIR Subscription] retry failed for ${outbox.id}:`, error));
    }, delay);
    timer.unref?.();
  }
}

function receiverIdentity(subscription: any): string | undefined {
  const candidates = Array.isArray(subscription.extension)
    ? subscription.extension.filter((extension: any) => extension?.url === publicationReceiverExtension) : [];
  if (candidates.length === 0) return undefined;
  const value = candidates[0]?.valueReference?.reference;
  if (candidates.length !== 1 || typeof value !== 'string' || !/^did:web:[a-z0-9.-]+(?:%3A[0-9]{1,5})?(?::[A-Za-z0-9._-]+)*$/u.test(value)
    || value.length > 256) throw new Error('The publication receiver DID is invalid.');
  return value;
}

function receiverQuery({serviceDid, endpoint, jurisdiction, sector}: BoundPublicationReceiver): PublicationReceiver {
  return {serviceDid, endpoint, jurisdiction, sector};
}


function hasPublicDatasetFilter(subscription: any): boolean {
  return Array.isArray(subscription?.filterBy) && subscription.filterBy.some(
    (filter: any) => filter?.filterParameter === PublicAlertOperationalClaim.DatasetName,
  );
}

/** A public dataset filter is an exact, tenant-scoped id-only signal. */
function publicDatasetFilter(subscription: any, scope: unknown, job: Pick<JobRequest, 'jurisdiction' | 'sector'>): string {
  const [filter] = subscription.filterBy;
  if (scope !== 'entity' || subscription.content !== 'id-only' || subscription.filterBy.length !== 1
    || !['CommunicationRequest', 'http://hl7.org/fhir/StructureDefinition/CommunicationRequest'].includes(filter.resourceType)
    || (filter.comparator ?? 'eq') !== 'eq' || filter.modifier !== undefined) {
    throw new TypeError('Public dataset subscriptions require one exact CommunicationRequest filter and id-only delivery.');
  }
  const dataset = assertPublicNotificationDatasetName(filter.value);
  const prefix = `${String(job.jurisdiction || '').toLowerCase()}_${job.sector}${job.sector === 'public-health' ? '_' : '_public_'}`;
  if (!dataset.startsWith(prefix)) throw new TypeError('Public dataset is outside the publishing tenant scope.');
  return dataset;
}

function publicNoticeClaim(resource: any, claim: string): string | undefined {
  const value = resource?.meta?.claims?.[claim];
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && value.length === 1 && typeof value[0] === 'string') return value[0];
  return undefined;
}

/** The worker supplies a manager result. A caller-supplied entry can only identify the expected resource. */
function committedPublicationRevision(requestEntry: any, committedEntry: any): CommittedPublicationRevision | undefined {
  const resource = committedEntry?.resource;
  if (resource?.resourceType !== 'CommunicationRequest' || resource.id !== requestEntry.resource?.id) return undefined;
  const versionId = publicNoticeClaim(resource, 'CommunicationRequest.meta.versionId');
  if (!versionId || committedEntry.response?.etag !== `W/"${versionId}"`) return undefined;
  const commit = committedEntry.meta?.publicNoticeCommit;
  if (!commit || !['publish', 'update', 'withdraw'].includes(commit.action)) return undefined;
  const isPublish = commit.action === 'publish';
  if (String(requestEntry.request?.method || '').toUpperCase() !== (isPublish ? 'POST' : 'PUT')
    || String(committedEntry.response?.status) !== (isPublish ? '201' : '200')) return undefined;
  const {publicationSecond, changedAt, sequence} = commit;
  if (typeof changedAt !== 'string' || !Number.isFinite(Date.parse(changedAt))
    || (publicationSecond !== undefined && (!Number.isSafeInteger(publicationSecond) || publicationSecond < 1))
    || (publicationSecond === undefined && commit.action !== 'withdraw')
    || (sequence !== undefined && (!Number.isSafeInteger(sequence) || sequence < 0))) return undefined;
  return {action:commit.action, changedAt, versionId, ...(sequence === undefined ? {} : {sequence}), ...(publicationSecond === undefined ? {} : {publicationSecond})};
}

function publicDatasetEventSelection(resource: any, subscription: any, scope: unknown, job: JobRequest, withdrawn: boolean) {
  if (resource.resourceType !== 'CommunicationRequest' || job.section !== 'organization') return undefined;
  let dataset: string;
  try { dataset = publicDatasetFilter(subscription, scope, job); }
  catch { return undefined; }
  const one = (claim: string) => publicNoticeClaim(resource, claim);
  const now = Date.now();
  if (one(PublicAlertOperationalClaim.DatasetName) !== dataset
    || one(CommunicationRequestClaim.InformationProvider) !== `Organization/${job.tenantId}`
    || one(CommunicationRequestClaim.Intent) !== 'order' || one(CommunicationRequestClaim.Status) !== (withdrawn ? 'revoked' : 'active')
    || !(Date.parse(one(CommunicationRequestClaim.AuthoredOn) ?? '') <= now
      && now < Date.parse(one(CommunicationRequestClaim.OccurrencePeriodEnd) ?? ''))) return undefined;
  // Match the flat routing claim without adding fields to the persisted resource or the rest-hook payload.
  const [resourceType, field] = PublicAlertOperationalClaim.DatasetName.split('.');
  return { resourceType: resource.resourceType, id: resource.id, [resourceType]: { [field]: dataset } };
}
