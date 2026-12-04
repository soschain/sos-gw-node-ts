import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { getEnvSectionId } from '../utils/section-env';
import { getTenantVaultId } from '../utils/tenant';
import type { IncidentDeviceAuthority } from './IncidentDeviceAuthority';
import type { IncidentDeviceUploadGrant, IncidentDeviceUploadScope } from './IncidentDeviceIngestService';
import type { IncidentDeviceReadScope } from './IncidentDeviceReadService';
import type { IncidentWearableLinkDirectory } from './IncidentWearableLinkDirectory';

type PublisherRegistration = Readonly<{
  publication: IncidentDeviceUploadScope;
  disclosure: IncidentDeviceReadScope;
  revision: string;
}>;

type Options = Readonly<{
  repository: Pick<IVaultRepository, 'put' | 'getContainersInSection'>;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
  authority: Pick<IncidentDeviceAuthority, 'resolveAuthorization' | 'revokeGrant'>;
  links: Pick<IncidentWearableLinkDirectory, 'resolve'>;
  isCurrentCase?(scope: IncidentDeviceReadScope, patientId: string): Promise<boolean>;
  sourceId: string;
}>;

const sharedFields = ['tenantId', 'jurisdiction', 'sector', 'subjectDid'] as const;
const publisherFields = [...sharedFields, 'actorDid', 'clientId', 'deviceId'] as const;
const namespace = 'incident-device-publishers';

/** A publisher is usable only while the exact server-adjudicated sharing revision remains active. */
export class IncidentDevicePublisherDirectory {
  constructor(private readonly options: Options) {}

  /** The trusted enrollment workflow supplies the verified controller and linked device. */
  async register(publication: IncidentDeviceUploadScope, disclosure: IncidentDeviceReadScope, revision: string): Promise<boolean> {
    const { kms, repository } = this.options;
    const context = await this.context(publication);
    if (!await this.resolveRegistration(publication, disclosure, revision)) return false;
    const id = await kms.getHmacBase64Url(JSON.stringify([
      namespace, disclosure.incidentId, disclosure.responderDid, revision,
    ]), context.vaultId);
    const content: PublisherRegistration = { publication, disclosure, revision };
    const protectedRecord = await kms.protectConfidentialData({
      id, status: EntityLifecycleStatus.Active, sequence: 0, content,
    }, context.vaultId);
    return repository.put(context.vaultId, [protectedRecord], context.sectionId);
  }

  async resolve(scope: IncidentDeviceUploadScope): Promise<Omit<IncidentDeviceUploadGrant, 'record'> | undefined> {
    for await (const { disclosure, revision } of this.registrations(scope)) {
      const permission = await this.resolveRegistration(scope, disclosure, revision);
      if (permission) return permission;
    }
    return undefined;
  }

  async withdraw(scope: IncidentDeviceUploadScope): Promise<void> {
    for await (const { disclosure, revision } of this.registrations(scope)) {
      if (sharedFields.every(field => scope[field] === disclosure[field])) await this.options.authority.revokeGrant(disclosure, revision);
    }
  }

  private async *registrations(scope: IncidentDeviceUploadScope): AsyncGenerator<PublisherRegistration> {
    const { kms, repository } = this.options;
    const context = await this.context(scope);
    const records = await repository.getContainersInSection<ConfidentialStorageDoc>(context.vaultId, context.sectionId);
    for (const record of records) {
      if (record.status !== EntityLifecycleStatus.Active) continue;
      if (!record.jwe || record.content !== undefined) throw new Error('Invalid protected incident publisher.');
      const registration = await kms.unprotectConfidentialData<PublisherRegistration>(record, context.vaultId);
      if (publisherFields.every(field => registration.publication[field] === scope[field])) yield registration;
    }
  }

  private async resolveRegistration(scope: IncidentDeviceUploadScope, disclosure: IncidentDeviceReadScope, revision: string) {
    if (!sharedFields.every(field => scope[field] === disclosure[field])) return undefined;
    const current = await this.options.authority.resolveAuthorization(disclosure);
    if (!current || current.revision !== revision || current.sourceId !== this.options.sourceId
      || current.access.deviceId !== scope.deviceId || !current.access.patientId) return undefined;
    const link = await this.options.links.resolve(scope, scope.deviceId);
    if (!link) return undefined;
    const { patientId, deviceId, measuredSince } = current.access;
    if (this.options.isCurrentCase && !await this.options.isCurrentCase(disclosure, patientId)) return undefined;
    const startsAt = Date.parse(link.effectiveFrom) > Date.parse(measuredSince) ? link.effectiveFrom : measuredSince;
    return { scope, binding: { patientId, deviceId }, startsAt, validUntil: current.validUntil };
  }

  private async context(scope: IncidentDeviceUploadScope) {
    const binding = publisherFields.map(field => scope[field]);
    if (!binding.every(value => typeof value === 'string' && value.trim() && value.length < 1024)) {
      throw new TypeError('Invalid incident publisher scope.');
    }
    const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
    const key = await this.options.kms.getHmacBase64Url(JSON.stringify([namespace, ...binding]), vaultId);
    return { vaultId, sectionId: getEnvSectionId(`${namespace}_${key}`) };
  }
}
