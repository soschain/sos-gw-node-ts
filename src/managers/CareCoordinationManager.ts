import { createHash, randomUUID } from 'node:crypto';
import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IssueLevel, IssueType, type IssueTypeCode } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { buildOperationalClaimsContentCid } from '../utils/operational-claims-content-cid';
import {
  CommunicationRequestClaim,
  DocumentReferenceClaim,
  EncounterClaim,
  HealthcareServiceClaim,
  ServiceRequestClaim,
  TaskClaim,
} from 'fhir-data-utils-ts/claims';
import { assertPublicNotificationDatasetName, PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import {
  buildClaimsOnlyResource,
  claimsOnlyContent,
  flatClaimsEqual,
  flatClaimsToIndexedAttributes,
  normalizeGovernedFlatClaims,
  readClaimsOnlyContent,
  requireClaimsOnlyResourceShape,
  type FlatClaims,
} from '../utils/fhir-flat-claims';
import { donationServiceTypeForDataset, publishedDonationServiceTypes } from '../services/PublishedDonationServiceAuthority';
import { createOperationOutcome } from '../utils/outcome';
import { getTenantVaultId } from '../utils/tenant';
import type { IJobProcessor } from './registry';
import { isOrganizationPublicationEnvelope, type OrganizationPublicationOperations } from '../services/OrganizationPublicationOperations';
import {
  publicNoticePayloadRevisionAddress, publicNoticeRevisionAddress, publicNoticeVersionAddress,
  retainPublicNoticeRevision, type PublicNoticeCommit, type PublicNoticeVersionDocument,
} from '../services/PublicNoticeVersion';

export type CareCoordinationResourceType = 'Encounter' | 'ServiceRequest' | 'Task' | 'CommunicationRequest' | 'DocumentReference' | 'HealthcareService';

type TenantRegistry = Readonly<{
  tenantExists(vaultId: string): Promise<boolean>;
  getCollectionName(vaultId: string): Promise<string | undefined>;
  getTenantJurisdiction(vaultId: string): Promise<string | undefined>;
  getDidDocument(vaultId: string): Promise<Readonly<{id: string}> | undefined>;
}>;

export type CareCoordinationManagerDependencies = Readonly<{
  resourceType: CareCoordinationResourceType;
  repository: IVaultRepository;
  kms: IKmsService;
  tenantManager: TenantRegistry;
  authorizePublicPublisher?: (job: JobRequest) => Promise<string>;
  organizationPublications?: OrganizationPublicationOperations;
}>;

const format = 'org.hl7.fhir.r5';
const routeSection = 'organization';
export const careCoordinationTriageStorageSection = 'care-triage-tasks';
const config = Object.freeze({
  Encounter: {
    section: 'care-encounters', claims: new Set(Object.values(EncounterClaim)),
    required: [EncounterClaim.Identifier, EncounterClaim.Status, EncounterClaim.Subject, EncounterClaim.ServiceProvider, EncounterClaim.PeriodStart, EncounterClaim.Location],
    identifier: EncounterClaim.Identifier,
  },
  ServiceRequest: {
    section: 'care-service-requests', claims: new Set(Object.values(ServiceRequestClaim)),
    required: [ServiceRequestClaim.Identifier, ServiceRequestClaim.Status, ServiceRequestClaim.Intent, ServiceRequestClaim.Code, ServiceRequestClaim.Subject, ServiceRequestClaim.Requester, ServiceRequestClaim.Performer, ServiceRequestClaim.AuthoredOn],
    identifier: ServiceRequestClaim.Identifier,
  },
  Task: {
    section: careCoordinationTriageStorageSection, claims: new Set(Object.values(TaskClaim)),
    required: [TaskClaim.Identifier, TaskClaim.Status, TaskClaim.Intent, TaskClaim.Code, TaskClaim.For, TaskClaim.Requester, TaskClaim.Owner, TaskClaim.Focus, TaskClaim.AuthoredOn],
    identifier: TaskClaim.Identifier,
  },
  CommunicationRequest: {
    section: 'care-communication-requests', claims: new Set([...Object.values(CommunicationRequestClaim), PublicAlertOperationalClaim.DatasetName]),
    required: [CommunicationRequestClaim.Identifier, CommunicationRequestClaim.Status, CommunicationRequestClaim.Category, CommunicationRequestClaim.Subject, CommunicationRequestClaim.Requester, CommunicationRequestClaim.AuthoredOn],
    identifier: CommunicationRequestClaim.Identifier,
  },
  DocumentReference: {
    section: 'organization-document-references', claims: new Set(Object.values(DocumentReferenceClaim)),
    indexed: new Set(Object.values(DocumentReferenceClaim).filter(claim => claim !== DocumentReferenceClaim.ContentData)),
    required: [DocumentReferenceClaim.Identifier, DocumentReferenceClaim.Subject, DocumentReferenceClaim.Author, DocumentReferenceClaim.ContentType, DocumentReferenceClaim.ContentData, DocumentReferenceClaim.ContentHash],
    identifier: DocumentReferenceClaim.Identifier,
  },
  HealthcareService: {
    section: 'healthcare-services', claims: new Set(Object.values(HealthcareServiceClaim)),
    required: [HealthcareServiceClaim.Identifier, HealthcareServiceClaim.Active, HealthcareServiceClaim.Organization, HealthcareServiceClaim.Name],
    identifier: HealthcareServiceClaim.Identifier,
  },
} satisfies Record<CareCoordinationResourceType, {
  section: string;
  claims: ReadonlySet<string>;
  required: readonly string[];
  identifier: string;
  indexed?: ReadonlySet<string>;
}>);

/**
 * Persists care-continuity and public-notification work resources as canonical
 * flat claims. Native FHIR is rejected at this operational boundary; only protected
 * standard SearchParameter claims are indexed and native R4/R5 resources may
 * be materialized later by an explicit projection adapter.
 */
export class CareCoordinationManager implements IJobProcessor {
  constructor(private readonly deps: CareCoordinationManagerDependencies) {}

  async process(job: JobRequest): Promise<IDecodedDidcommPayload> {
    const storage = await this.storage(job);
    if (isOrganizationPublicationEnvelope(job.content?.body)) {
      if (this.deps.resourceType !== 'CommunicationRequest' || !this.deps.organizationPublications) {
        throw new ManagerError('Organization publication is unavailable on this route.', IssueType.NotSupported);
      }
      return this.deps.organizationPublications.process(job, storage);
    }
    if (job.action === '_search') return this.search(job, storage);
    if (job.action !== '_batch') {
      throw new ManagerError(`Unsupported ${this.deps.resourceType} action.`, IssueType.NotSupported);
    }
    const data = [];
    for (const entry of entries(job)) {
      try { data.push(await this.write(job, entry, storage)); }
      catch (error) { data.push(errorEntry(this.deps.resourceType, error)); }
    }
    return response(job, 'batch-response', data);
  }

  private async storage(job: JobRequest) {
    if (!job.content?.thid || !job.tenantId || !job.sector || !job.jurisdiction) {
      throw new ManagerError(`${this.deps.resourceType} route is incomplete.`, IssueType.Required);
    }
    if (job.section !== routeSection || job.format !== format) {
      throw new ManagerError(`${this.deps.resourceType} requires the organization FHIR R5 route.`, IssueType.NotSupported);
    }
    const vaultId = getTenantVaultId(String(job.sector), String(job.tenantId));
    if (!(await this.deps.tenantManager.tenantExists(vaultId))) {
      throw new ManagerError('Care coordination tenant was not found.', IssueType.NotFound);
    }
    const jurisdiction = String(await this.deps.tenantManager.getTenantJurisdiction(vaultId) || '');
    if (!jurisdiction || jurisdiction.toUpperCase() !== String(job.jurisdiction).toUpperCase()) {
      throw new ManagerError('Care coordination tenant jurisdiction mismatch.', IssueType.Forbidden);
    }
    const collectionName = await this.deps.tenantManager.getCollectionName(vaultId);
    if (!collectionName) throw new ManagerError('Care coordination tenant collection was not found.', IssueType.NotFound);
    return { vaultId, collectionName };
  }

  private async write(job: JobRequest, entry: any, storage: Readonly<{ vaultId: string; collectionName: string }>) {
    const method = String(entry?.request?.method || '').toUpperCase();
    if (method !== 'POST' && method !== 'PUT') {
      throw new ManagerError(`Unsupported ${this.deps.resourceType} method.`, IssueType.NotSupported);
    }
    const normalized = this.normalize(entry?.resource);
    const isCommunicationRequest = this.deps.resourceType === 'CommunicationRequest';
    const publicDataset = isCommunicationRequest ? normalized.claims[PublicAlertOperationalClaim.DatasetName]?.[0] : undefined;
    const withdrawal = Boolean(publicDataset && method === 'PUT'
      && normalized.claims[CommunicationRequestClaim.Status]?.[0] === 'revoked');
    const publisher = publicDataset ? await this.requirePublicPublisher(job, normalized.claims) : undefined;
    if (publicDataset) {
      validatePublicDatasetRoute(job, normalized.claims, withdrawal);
      const serviceType = withdrawal ? undefined : donationServiceTypeForDataset(publicDataset);
      if (serviceType) {
        const issuerDid = (await this.deps.tenantManager.getDidDocument(storage.vaultId))?.id;
        const verifiedTypes = issuerDid ? await publishedDonationServiceTypes(this.deps.repository, this.deps.kms, {
          ...storage, issuerDid, jurisdiction: String(job.jurisdiction),
        }) : undefined;
        if (!verifiedTypes?.has(serviceType)) {
          throw new ManagerError('A current published collection service is required for this donation dataset.', IssueType.Forbidden);
        }
      }
    }
    if (entry?.request?.url && entry.request.url !== `${this.deps.resourceType}/${normalized.id}`) {
      throw new ManagerError(`${this.deps.resourceType} request URL does not match its resource.`, IssueType.Invalid);
    }
    const resourceConfig = config[this.deps.resourceType];
    const versionClaim = `${this.deps.resourceType}.meta.versionId`;
    const contentClaims = { ...normalized.claims };
    delete contentClaims[versionClaim];
    const versionId = buildOperationalClaimsContentCid(contentClaims);
    const versionedClaims: FlatClaims = { ...contentClaims, [versionClaim]: [versionId] };
    const current = await this.deps.repository.get<PublicNoticeVersionDocument>(storage.collectionName, normalized.id, resourceConfig.section);
    const currentClaims = current
      ? readClaimsOnlyContent(await this.deps.kms.unprotectConfidentialData<unknown>(current, storage.vaultId))
      : undefined;
    if (current && !currentClaims) {
      throw new ManagerError(`Historical ${this.deps.resourceType} requires an explicit recoverable migration.`, IssueType.Invalid);
    }
    if (isCommunicationRequest && currentClaims?.[PublicAlertOperationalClaim.DatasetName]?.length) {
      // Replacing a publication cannot bypass the grant by omitting the routing claim.
      this.assertPublicRequester(currentClaims, publisher ?? await this.requirePublicPublisher(job, normalized.claims));
    }
    if (current && method === 'POST') {
      if (!flatClaimsEqual(currentClaims!, versionedClaims)) {
        throw new ManagerError(`${this.deps.resourceType} already exists with different claims.`, IssueType.Conflict);
      }
      return successEntry(this.deps.resourceType, normalized.id, currentClaims!, HttpStatusCodes.Ok, false, versionId);
    }
    if (method === 'PUT') {
      if (!currentClaims) {
        return errorEntry(this.deps.resourceType, new Error(`${this.deps.resourceType} was not found.`), '404', IssueType.NotFound);
      }
      const expectedVersion = weakEtagVersion(entry?.request?.ifMatch);
      if (!expectedVersion) {
        return errorEntry(this.deps.resourceType, new Error(`${this.deps.resourceType} PUT requires a weak ETag in request.ifMatch.`));
      }
      if (currentClaims[versionClaim]?.[0] !== expectedVersion) {
        return errorEntry(this.deps.resourceType, new Error(`${this.deps.resourceType} version does not match request.ifMatch.`), '412', IssueType.Conflict);
      }
      if (isCommunicationRequest && (publicDataset || currentClaims[PublicAlertOperationalClaim.DatasetName]?.length)) {
        const previousDataset = currentClaims[PublicAlertOperationalClaim.DatasetName]?.[0];
        if (previousDataset && currentClaims[CommunicationRequestClaim.Status]?.[0] === 'revoked') {
          throw new ManagerError('A withdrawn public notice cannot be changed.', IssueType.Conflict);
        }
        if (previousDataset !== publicDataset) {
          throw new ManagerError('The public audience and dataset of a notice cannot be changed.', IssueType.Invalid);
        }
        if (previousDataset && [CommunicationRequestClaim.Identifier, CommunicationRequestClaim.AuthoredOn].some(
          (claim) => !flatClaimsEqual({ [claim]: currentClaims[claim] }, { [claim]: contentClaims[claim] }),
        )) {
          throw new ManagerError('A public notice keeps its original identifier and publication time.', IssueType.Invalid);
        }
        if (withdrawal) {
          const { [versionClaim]: _previousVersion, ...previousClaims } = currentClaims;
          const expectedClaims = { ...previousClaims, [CommunicationRequestClaim.Status]: ['revoked'] };
          if (!previousDataset || currentClaims[CommunicationRequestClaim.Status]?.[0] !== 'active'
            || !flatClaimsEqual(expectedClaims, contentClaims)) {
            throw new ManagerError('Withdrawal must preserve the currently active public notice and change only its status.', IssueType.Invalid);
          }
        }
      }
    }
    if (publicDataset && currentClaims?.[versionClaim]?.[0] === versionId) {
      return successEntry(this.deps.resourceType, normalized.id, currentClaims, HttpStatusCodes.Ok, false, versionId);
    }
    const writtenAt = Date.now();
    const indexableClaims = 'indexed' in resourceConfig ? resourceConfig.indexed : resourceConfig.claims;
    const attributes = flatClaimsToIndexedAttributes(versionedClaims, indexableClaims, resourceConfig.identifier);
    const protectedAttributes = await this.deps.kms.protectAttributesNameAndValue(attributes as any, storage.vaultId);
    const document: ConfidentialStorageDoc = {
      id: normalized.id,
      status: EntityLifecycleStatus.Active,
      sequence: Number(current?.sequence ?? -1) + 1,
      content: claimsOnlyContent(versionedClaims),
      indexed: { attributes: protectedAttributes },
      audit: { updated: new Date(writtenAt).toISOString() } as any,
    };
    const encrypted = await this.deps.kms.protectConfidentialData(document, storage.vaultId);
    let publicNoticeCommit: PublicNoticeCommit | undefined;
    if (isCommunicationRequest) {
      const address = { sectionId: resourceConfig.section, documentId: normalized.id };
      const newPublicVersion = Boolean(publicDataset && !withdrawal);
      const counter = publicNoticeVersionAddress;
      const publicationTime = Math.floor(writtenAt / 1000);
      const revision = publicDataset ? publicNoticeRevisionAddress(normalized.id, document.sequence) : undefined;
      const previousRevision = publicDataset && current
        ? publicNoticeRevisionAddress(normalized.id, current.sequence) : undefined;
      const payload = newPublicVersion ? {
        sectionId: config.DocumentReference.section,
        documentId: boundedId(contentClaims[CommunicationRequestClaim.PayloadReference]?.[0]?.slice('DocumentReference/'.length), 'Public Markdown'),
      } : undefined;
      const retainedPayload = payload ? publicNoticePayloadRevisionAddress(normalized.id, document.sequence) : undefined;
      const addresses = [address, ...(newPublicVersion ? [counter] : []),
        ...(revision ? [revision] : []), ...(previousRevision ? [previousRevision] : []),
        ...(payload && retainedPayload ? [payload, retainedPayload] : [])];
      const persisted = await this.deps.repository.transactVaultDocuments<PublicNoticeVersionDocument, false | {publicationSecond?: number}>(
        storage.collectionName, addresses, async transaction => {
          const latest = transaction.read(address);
          if (latest?.sequence !== current?.sequence || (revision && transaction.read(revision))
            || (retainedPayload && transaction.read(retainedPayload))) return false;
          if (payload && retainedPayload) {
            const source = transaction.read(payload);
            if (!source || source.status !== EntityLifecycleStatus.Active || source.id !== payload.documentId) {
              throw new ManagerError('Public Markdown DocumentReference was not found.', IssueType.NotFound);
            }
            const sourceClaims = readClaimsOnlyContent(await this.deps.kms.unprotectConfidentialData<unknown>(source, storage.vaultId));
            if (!sourceClaims || sourceClaims[DocumentReferenceClaim.ContentType]?.[0] !== 'text/markdown'
              || !flatClaimsEqual(
                {subject:sourceClaims[DocumentReferenceClaim.Subject], author:sourceClaims[DocumentReferenceClaim.Author]},
                {subject:contentClaims[CommunicationRequestClaim.Subject], author:contentClaims[CommunicationRequestClaim.Requester]},
              )) throw new ManagerError('Public Markdown must match the notice audience and publisher.', IssueType.Invalid);
            validateDocumentReferenceContent(sourceClaims);
            transaction.write(retainedPayload, retainPublicNoticeRevision(source, retainedPayload.documentId));
          }

          let publicationSecond = latest?.publicationSecond;
          if (newPublicVersion) {
            const previous = transaction.read(counter);
            publicationSecond = Math.max(publicationTime, (previous?.publicationSecond ?? 0) + 1);
            if (publicationSecond > publicationTime + 2) {
              throw new ManagerError('No public version second is available. Retry publication shortly.', IssueType.Conflict);
            }
            transaction.write(counter, {
              id: counter.documentId, status: EntityLifecycleStatus.Active,
              sequence: (previous?.sequence ?? -1) + 1, publicationSecond,
            });
          }
          const head: PublicNoticeVersionDocument = { ...encrypted,
            ...(publicationSecond === undefined ? {} : {publicationSecond}),
            ...(retainedPayload ? {payloadRetained:true} : {}),
          };
          transaction.write(address, head);
          // Preserve a pre-history head at its next change without inferring older versions.
          if (previousRevision && latest && !transaction.read(previousRevision)) {
            transaction.write(previousRevision, retainPublicNoticeRevision(latest, previousRevision.documentId));
          }
          if (revision) transaction.write(revision, retainPublicNoticeRevision(head, revision.documentId));
          return {publicationSecond};
        },
      );
      if (!persisted) {
        return errorEntry(this.deps.resourceType, new Error('The request changed during the write.'),
          method === 'PUT' ? '412' : '409', IssueType.Conflict);
      }
      if (publicDataset) {
        publicNoticeCommit = {
          action: withdrawal ? 'withdraw' : method === 'POST' ? 'publish' : 'update',
          changedAt: new Date(writtenAt).toISOString(),
          sequence: document.sequence,
          ...(persisted.publicationSecond === undefined ? {} : {publicationSecond: persisted.publicationSecond}),
        };
      }
    } else if (!(await this.deps.repository.put(storage.collectionName, [encrypted], resourceConfig.section))) {
      throw new ManagerError(`${this.deps.resourceType} could not be persisted.`, IssueType.NoStore);
    }
    const entryReceipt = successEntry(
      this.deps.resourceType,
      normalized.id,
      versionedClaims,
      method === 'POST' ? HttpStatusCodes.Created : HttpStatusCodes.Ok,
      false,
      versionId,
    );
    return publicNoticeCommit ? {...entryReceipt, meta:{publicNoticeCommit}} : entryReceipt;
  }

  private async requirePublicPublisher(job: JobRequest, claims: FlatClaims): Promise<string> {
    const publisher = await this.deps.authorizePublicPublisher?.(job);
    if (!publisher) {
      throw new ManagerError('Current organization public notification publishing authority is required.', IssueType.Forbidden);
    }
    this.assertPublicRequester(claims, publisher);
    return publisher;
  }

  private assertPublicRequester(claims: FlatClaims, publisher: string): void {
    const requester = claims[CommunicationRequestClaim.Requester];
    if (requester?.length !== 1 || requester[0] !== publisher) {
      throw new ManagerError('Public publication requester must match the authorized PractitionerRole.', IssueType.Forbidden);
    }
  }

  private async search(job: JobRequest, storage: Readonly<{ vaultId: string; collectionName: string }>) {
    const searchEntry = entries(job)[0];
    const normalized = this.normalize(searchEntry?.resource, false);
    const publicDataset = this.deps.resourceType === 'CommunicationRequest'
      ? normalized.claims[PublicAlertOperationalClaim.DatasetName]?.[0] : undefined;
    let publicPublisher: string | undefined;
    if (publicDataset) {
      requirePublicDatasetInScope(job, normalized.claims);
      publicPublisher = await this.requirePublicPublisher(job, normalized.claims);
    }
    const history = (job.content?.body as { publicNoticeHistory?: unknown })?.publicNoticeHistory;
    if (history !== undefined) {
      if (!publicDataset || !publicPublisher || entries(job).length !== 1
        || Object.keys(normalized.claims).some((claim) =>
          claim !== PublicAlertOperationalClaim.DatasetName && claim !== CommunicationRequestClaim.Requester)) {
        throw new ManagerError('Publication history requires the exact notice, public dataset and requester.', IssueType.Invalid);
      }
      return this.readPublicNoticeHistory(job, storage, normalized.id, publicDataset, publicPublisher, history);
    }
    const resourceConfig = config[this.deps.resourceType];
    const requested = flatClaimsToIndexedAttributes(normalized.claims, resourceConfig.claims);
    const protectedFilters = await this.deps.kms.protectAttributesNameAndValue(requested as any, storage.vaultId);
    const records = await this.deps.repository.listContainersInSection<ConfidentialStorageDoc>(storage.collectionName, resourceConfig.section);
    const matching = records.filter(record => protectedFilters.every(filter => record.indexed?.attributes?.some(attribute =>
      attribute.name === filter.name && attribute.value === filter.value)));
    const data = [];
    for (const record of matching) {
      const claims = readClaimsOnlyContent(await this.deps.kms.unprotectConfidentialData<unknown>(record, storage.vaultId));
      if (!claims) throw new ManagerError(`Historical ${this.deps.resourceType} requires an explicit recoverable migration.`, IssueType.Invalid);
      const recordDataset = claims[PublicAlertOperationalClaim.DatasetName]?.[0];
      if (recordDataset) {
        if (!publicPublisher || publicDataset !== recordDataset) continue;
        this.assertPublicRequester(claims, publicPublisher);
      }
      data.push(successEntry(this.deps.resourceType, record.id, claims, HttpStatusCodes.Ok, true));
    }
    return response(job, 'searchset', data);
  }

  private async readPublicNoticeHistory(
    job: JobRequest,
    { vaultId, collectionName }: Readonly<{ vaultId: string; collectionName: string }>,
    noticeId: string,
    dataset: string,
    requester: string,
    selector: unknown,
  ) {
    if (!selector || typeof selector !== 'object' || Array.isArray(selector)
      || Object.keys(selector).some((field) => field !== 'beforeSequence')) {
      throw new ManagerError('Invalid public notice history cursor.', IssueType.Invalid);
    }
    const { beforeSequence } = selector as { beforeSequence?: unknown };
    if (beforeSequence !== undefined && (typeof beforeSequence !== 'number' || !Number.isSafeInteger(beforeSequence) || beforeSequence < 0)) {
      throw new ManagerError('Invalid public notice history cursor.', IssueType.Invalid);
    }
    const head = await this.deps.repository.get<PublicNoticeVersionDocument>(
      collectionName, noticeId, config.CommunicationRequest.section,
    );
    const matchScope = (claims: FlatClaims | undefined) =>
      claims?.[PublicAlertOperationalClaim.DatasetName]?.length === 1
      && claims[PublicAlertOperationalClaim.DatasetName][0] === dataset
      && claims[CommunicationRequestClaim.Requester]?.length === 1
      && claims[CommunicationRequestClaim.Requester][0] === requester
      && claims[CommunicationRequestClaim.InformationProvider]?.length === 1
      && claims[CommunicationRequestClaim.InformationProvider][0] === `Organization/${job.tenantId}`;
    const headClaims = head && readClaimsOnlyContent(await this.deps.kms.unprotectConfidentialData<unknown>(head, vaultId));
    if (!head || head.status !== EntityLifecycleStatus.Active || !Number.isSafeInteger(head.sequence) || head.sequence < 0 || !matchScope(headClaims)) {
      throw new ManagerError('Public notice not found.', IssueType.NotFound);
    }

    const pageSize = 20;
    let sequence = Math.min(beforeSequence ?? head.sequence + 1, head.sequence + 1) - 1;
    const data = [];
    let hasUnarchivedHistory = false;
    for (; sequence >= 0 && data.length < pageSize; sequence--) {
      const address = publicNoticeRevisionAddress(noticeId, sequence);
      const archive = await this.deps.repository.get<PublicNoticeVersionDocument>(collectionName, address.documentId, address.sectionId);
      const revision = archive ?? (sequence === head.sequence ? head : undefined);
      if (!revision) {
        hasUnarchivedHistory = true;
        break;
      }
      const claims = revision === head
        ? headClaims : readClaimsOnlyContent(await this.deps.kms.unprotectConfidentialData<unknown>(revision, vaultId));
      if (!claims || !matchScope(claims) || revision.sequence !== sequence || revision.status !== EntityLifecycleStatus.Active
        || claims[CommunicationRequestClaim.Identifier]?.[0] !== headClaims?.[CommunicationRequestClaim.Identifier]?.[0]) {
        throw new ManagerError('Public notice revision not found.', IssueType.NotFound);
      }
      const recordedAt = revision.audit?.updated;
      data.push({
        ...successEntry('CommunicationRequest', noticeId, claims, HttpStatusCodes.Ok, true),
        meta: { publicNoticeRevision: {
          sequence,
          ...(typeof recordedAt === 'string' ? { recordedAt } : {}),
          ...(revision.publicationSecond === undefined ? {} : { publicationSecond: revision.publicationSecond }),
        } },
      });
    }
    const reply = response(job, 'searchset', data);
    return {
      ...reply,
      body: {
        ...reply.body as object,
        publicNoticeHistory: {
          hasUnarchivedHistory,
          ...(sequence >= 0 && !hasUnarchivedHistory ? { nextBeforeSequence: sequence + 1 } : {}),
        },
      },
    };
  }

  private normalize(resource: unknown, requireRequiredClaims = true): { id: string; claims: FlatClaims } {
    requireClaimsOnlyResourceShape(resource, this.deps.resourceType, this.deps.resourceType);
    const id = boundedId(resource.id, this.deps.resourceType);
    const resourceConfig = config[this.deps.resourceType];
    // The client may echo the version returned by search, but versioning is
    // server-owned metadata rather than an authorable FHIR SearchParameter.
    const rawClaims = { ...resource.meta.claims };
    delete rawClaims[`${this.deps.resourceType}.meta.versionId`];
    delete rawClaims[`org.hl7.fhir.r5.${this.deps.resourceType}.meta.versionId`];
    const claims = normalizeGovernedFlatClaims(
      rawClaims,
      resourceConfig.claims,
      this.deps.resourceType,
    );
    if (requireRequiredClaims) {
      for (const name of resourceConfig.required) {
        if (!claims[name]?.length) throw new ManagerError(`${name} is required.`, IssueType.Required);
      }
    }
    if (requireRequiredClaims && this.deps.resourceType === 'DocumentReference') validateDocumentReferenceContent(claims);
    return { id, claims };
  }
}

function requirePublicDatasetInScope(job: JobRequest, claims: FlatClaims): void {
  const datasets = claims[PublicAlertOperationalClaim.DatasetName];
  if (datasets?.length !== 1) throw new ManagerError('One public dataset is required.', IssueType.Invalid);
  const datasetName = assertPublicNotificationDatasetName(datasets[0]!);
  const sector = String(job.sector || '');
  const expectedPrefix = `${String(job.jurisdiction || '').toLowerCase()}_${sector}${sector === 'public-health' ? '_' : '_public_'}`;
  if (!datasetName.startsWith(expectedPrefix)) throw new ManagerError('Public dataset route does not match the tenant sector and jurisdiction.', IssueType.Forbidden);
}

function validatePublicDatasetRoute(job: JobRequest, claims: FlatClaims, withdrawal: boolean): void {
  requirePublicDatasetInScope(job, claims);
  const status = claims[CommunicationRequestClaim.Status];
  if (status?.length !== 1
    || status[0] !== (withdrawal ? 'revoked' : 'active') || claims[CommunicationRequestClaim.Intent]?.[0] !== 'order') {
    throw new ManagerError('Direct public publication requires an active order.', IssueType.Invalid);
  }
  if (claims[CommunicationRequestClaim.InformationProvider]?.[0] !== `Organization/${String(job.tenantId)}`) {
    throw new ManagerError('Public information provider must match the publishing tenant.', IssueType.Forbidden);
  }
  if (!claims[CommunicationRequestClaim.Requester]?.[0]?.startsWith('PractitionerRole/')) {
    throw new ManagerError('Public publication requester must be a PractitionerRole.', IssueType.Invalid);
  }
  if (!claims[CommunicationRequestClaim.Recipient]?.[0]?.startsWith('Endpoint/')) {
    throw new ManagerError('Public publication recipient must be a topic Endpoint.', IssueType.Invalid);
  }
  const authoredOn = Date.parse(claims[CommunicationRequestClaim.AuthoredOn]?.[0] || '');
  const validUntil = Date.parse(claims[CommunicationRequestClaim.OccurrencePeriodEnd]?.[0] || '');
  if (!Number.isFinite(authoredOn) || !Number.isFinite(validUntil) || validUntil <= authoredOn) {
    throw new ManagerError('Public publication validity period is invalid.', IssueType.Invalid);
  }
  if (!claims[CommunicationRequestClaim.PayloadReference]?.[0]?.startsWith('DocumentReference/')) {
    throw new ManagerError('Public publication Markdown DocumentReference is required.', IssueType.Required);
  }
}

function validateDocumentReferenceContent(claims: FlatClaims): void {
  const content = claims[DocumentReferenceClaim.ContentData]?.[0] || '';
  const bytes = Buffer.from(content, 'base64');
  if (!bytes.length || bytes.length > 10 * 1024 * 1024 || bytes.toString('base64') !== content) {
    throw new ManagerError('DocumentReference content data is invalid.', IssueType.Invalid);
  }
  const digest = claims[DocumentReferenceClaim.ContentHash]?.[0] || '';
  if (!/^[a-f0-9]{64}$/u.test(digest) || createHash('sha256').update(bytes).digest('hex') !== digest) {
    throw new ManagerError('DocumentReference content hash is invalid.', IssueType.Invalid);
  }
}

function boundedId(value: unknown, label: string): string {
  const id = String(value || '').trim();
  if (!/^[A-Za-z0-9.-]{1,64}$/.test(id)) throw new ManagerError(`${label} id is invalid.`, IssueType.Invalid);
  return id;
}

function entries(job: JobRequest): any[] {
  const body = job.content?.body as any;
  return Array.isArray(body?.data) ? body.data : [];
}

function successEntry(
  resourceType: string,
  id: string,
  claims: FlatClaims,
  status: number,
  search = false,
  versionId?: string,
) {
  return {
    type: search ? `${resourceType}-search-response-v5.0.0` : `${resourceType}-v5.0.0`,
    response: { status: String(status), ...(versionId ? { etag: `W/"${versionId}"` } : {}) },
    resource: buildClaimsOnlyResource(resourceType, id, claims),
  };
}

function response(job: JobRequest, type: string, data: unknown[]): IDecodedDidcommPayload {
  return {
    jti: randomUUID(), thid: String(job.content?.thid), type: `org.hl7.fhir.r5.${type}`,
    iss: job.content?.aud as string, aud: job.content?.iss as string,
    body: { resourceType: 'Bundle', type, total: data.length, data },
  };
}

function errorEntry(resourceType: string, error: unknown, status?: string, code?: IssueTypeCode) {
  return {
    type: `${resourceType}-v5.0.0`,
    response: {
      status: status || (error instanceof ManagerError ? error.status : String(HttpStatusCodes.BadRequest)),
      outcome: createOperationOutcome(
        IssueLevel.Error,
        code || (error instanceof ManagerError ? error.code : IssueType.Invalid),
        error instanceof Error ? error.message : String(error),
      ),
    },
  };
}

function weakEtagVersion(value: unknown): string | undefined {
  const match = /^W\/"([^"\r\n]+)"$/.exec(String(value || '').trim());
  return match?.[1];
}
