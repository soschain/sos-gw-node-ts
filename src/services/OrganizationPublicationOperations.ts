import { randomUUID } from 'node:crypto';
import type { JobRequest, IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { buildGroupMemberProjectionId, buildGroupMemberSectionId, GROUP_SECTION } from '../managers/GroupManager';
import { requireRegisteredOrganizationProfessional } from '../utils/individual-registration-admission';
import { requirePublicNotificationPublisher } from '../utils/public-notification-authority';
import { readClaimsOnlyContent } from '../utils/fhir-flat-claims';
import { OrganizationPublicationVault } from './OrganizationPublicationVault';

type Dependencies = Omit<Parameters<typeof requirePublicNotificationPublisher>[0], 'job'>;
type PublicationStorage = Readonly<{vaultId: string; collectionName: string}>;

export function isOrganizationPublicationEnvelope(body: unknown): body is {organizationPublication: unknown} {
  return !!body && typeof body === 'object' && Object.hasOwn(body, 'organizationPublication');
}

function object(input: unknown): Record<string, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ManagerError('A private publication operation must be an object.', IssueType.Invalid);
  }
  return input as Record<string, unknown>;
}

/** Uses a dedicated claims-first envelope and leaves ordinary care searches and event matching unmodified. */
export class OrganizationPublicationOperations {
  private readonly publications: OrganizationPublicationVault;
  constructor(private readonly deps: Dependencies) {
    this.publications = new OrganizationPublicationVault(deps.vaultRepository, deps.kmsService);
  }

  async process(job: JobRequest, storage: PublicationStorage): Promise<IDecodedDidcommPayload> {
    const body = object(job.content?.body);
    if (Object.keys(body).length !== 1) {
      throw new ManagerError('A private publication must be the only operation in the envelope.', IssueType.Invalid);
    }
    const operation = object(body.organizationPublication);
    const deps = { ...this.deps, job };
    const [publisher, organization] = await Promise.all([
      deps.tenantManager.getTenantDid(storage.vaultId),
      deps.tenantManager.getOrganizationIdentifierUrn(storage.vaultId),
    ]);
    const deny = (): never => {
      throw new ManagerError('A verified organization publication session is required.', IssueType.Forbidden);
    };
    if (!publisher || !organization) return deny();
    const scope = { publisher, organization, jurisdiction:String(job.jurisdiction), sector:String(job.sector) };
    const vault = { ...storage, ...scope };
    const at = new Date().toISOString();
    if (job.action === '_batch' && Object.keys(operation).length === 1 && Object.hasOwn(operation, 'document')) {
      const publisherActor = await requirePublicNotificationPublisher(deps);
      let receipt;
      try { receipt = await this.publications.commit({...vault, publisherActor}, operation.document, at); }
      catch (error) {
        if (!(error instanceof TypeError)) throw error;
        throw new ManagerError('The institutional publication claims are invalid.', IssueType.Invalid);
      }
      return this.response(job, receipt);
    }
    if (job.action === '_search' && Object.keys(operation).length === 1 && operation.scope === true) {
      await requireRegisteredOrganizationProfessional({...deps, deny});
      return this.response(job, { scope });
    }
    if (job.action !== '_search' || typeof operation.id !== 'string'
      || (operation.version !== undefined && typeof operation.version !== 'string')
      || Object.keys(operation).some(key => key !== 'id' && key !== 'version')) {
      throw new ManagerError('A private publication read requires an exact id and optional version.', IssueType.Invalid);
    }
    const professional = await requireRegisteredOrganizationProfessional({...deps, deny});
    const document = await this.publications.read(vault, {id:operation.id, version:operation.version, at}, async audience => {
      const recipients: string[] = [];
      for (const entry of audience) {
        if (entry === professional.practitioner || (entry.startsWith('Group/')
          && await this.includesPractitioner(storage, entry.slice(6), professional))) recipients.push(entry);
      }
      return {...vault, recipients};
    });
    if (!document) throw new ManagerError('Organization publication was not found.', IssueType.NotFound);
    return this.response(job, { document });
  }

  private async includesPractitioner(
    { vaultId, collectionName }: PublicationStorage,
    groupId: string,
    { organization, practitioner }: Pick<Awaited<ReturnType<typeof requireRegisteredOrganizationProfessional>>, 'organization' | 'practitioner'>,
  ): Promise<boolean> {
    const read = async (id: string, section: string) => {
      const record = await this.deps.vaultRepository.get<ConfidentialStorageDoc>(collectionName, id, section);
      return record?.status === EntityLifecycleStatus.Active
        ? readClaimsOnlyContent(await this.deps.kmsService.unprotectConfidentialData<unknown>(record, vaultId)) : undefined;
    };
    const group = await read(groupId, GROUP_SECTION);
    if (group?.['Group.type']?.[0] !== 'practitioner' || group['Group.membership']?.[0] !== 'enumerated'
      || group['Group.managing-entity']?.[0] !== organization || group['Group.active']?.includes('false')) return false;
    const member = await read(buildGroupMemberProjectionId(groupId, practitioner), buildGroupMemberSectionId(groupId));
    return member?.['Group.member']?.length === 1 && member['Group.member'][0] === practitioner;
  }

  private response(job: JobRequest, outcome: unknown): IDecodedDidcommPayload {
    return {jti:randomUUID(), thid:String(job.content?.thid), type:'application/api+json',
      iss:job.content?.aud as string, aud:job.content?.iss as string, body:{organizationPublication:outcome}};
  }
}
