import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import {
  assertInstitutionalPublicationTransition,
  buildInstitutionalPublication,
  readInstitutionalPublication,
  readOrganizationPublicationVersion,
  type InstitutionalPublicationDocument,
  type OrganizationPublicationAccess,
} from 'antifraud-data-utils-ts/institutional-publication';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';

type PublicationVault = Readonly<{
  collectionName: string; vaultId: string;
}> & Omit<OrganizationPublicationAccess, 'recipients'>;
type PublicationSelector = Readonly<{id: string; version?: string; at: string}>;
type PublicationClaims = InstitutionalPublicationDocument['data'][0]['meta']['claims'];
const headsSection = 'institutional-organization-publications';
const revisionsSection = 'institutional-organization-publication-revisions';
const idPattern = /^[A-Za-z0-9.-]{1,64}$/u;
const recipientPattern = /^(?:PractitionerRole|RelatedPerson|Group)\/[A-Za-z0-9.-]{1,64}$/u;

function revisionAddress(id: string, version: string) {
  const documentId = createHash('sha256').update(JSON.stringify([id, version])).digest('base64url');
  return {sectionId: revisionsSection, documentId};
}

function documentFromClaims(id: string, claims: PublicationClaims): InstitutionalPublicationDocument {
  return {jsonapi:{version:'1.1'}, data:[{type:'publication', id, meta:{claims}}]};
}

/** Persists private primary documents outside the sections used by public discovery and FHIR search. */
export class OrganizationPublicationVault {
  constructor(private readonly repository: IVaultRepository, private readonly kms: IKmsService) {}

  async commit(
    vault: PublicationVault & Readonly<{publisherActor: string}>,
    input: unknown,
    at: string,
  ) {
    const candidate = readInstitutionalPublication(input);
    if (candidate.audience.type !== 'organization' || candidate.actor !== vault.publisherActor
      || !idPattern.test(candidate.id) || candidate.publisher !== vault.publisher
      || candidate.organization !== vault.organization || candidate.jurisdiction !== vault.jurisdiction
      || candidate.sector !== vault.sector
      || !candidate.audience.recipients.every(recipient => recipientPattern.test(recipient))) {
      throw new ManagerError('Publication does not match the authorized organization publisher and audience.', IssueType.Forbidden);
    }
    if (Date.parse(candidate.changedAt) > Date.parse(at)) {
      throw new ManagerError('Publication revision time is in the future.', IssueType.Invalid);
    }
    const {id, version} = candidate;
    const normalized = buildInstitutionalPublication(candidate);
    const claims = normalized.data[0].meta.claims;
    const headAddress = {sectionId: headsSection, documentId: id};
    const revision = revisionAddress(id, version);
    const status = await this.repository.transactVaultDocuments<ConfidentialStorageDoc, 'created' | 'updated' | 'unchanged'>(
      vault.collectionName,
      [headAddress, revision],
      async transaction => {
        const current = transaction.read(headAddress);
        const existing = transaction.read(revision);
        if (existing) {
          const recorded = await this.open(vault.vaultId, id, existing);
          if (isDeepStrictEqual(recorded.data[0].meta.claims, claims)) return 'unchanged';
          throw new ManagerError('The publication version already has different claims.', IssueType.Conflict);
        }
        if (current) {
          const previous = await this.open(vault.vaultId, id, current);
          try { assertInstitutionalPublicationTransition(previous, normalized); }
          catch { throw new ManagerError('The publication does not extend the current revision.', IssueType.Conflict); }
        } else if (candidate.action !== 'publish') {
          throw new ManagerError('The preceding publication revision was not found.', IssueType.NotFound);
        }
        const record = {
          status: EntityLifecycleStatus.Active,
          sequence: (current?.sequence ?? -1) + 1,
          content: { claims },
          audit: { updated: at },
        };
        const head = await this.kms.protectConfidentialData({ ...record, id }, vault.vaultId);
        const archived = await this.kms.protectConfidentialData({ ...record, id: revision.documentId }, vault.vaultId);
        transaction.write(headAddress, head);
        transaction.write(revision, archived);
        return current ? 'updated' : 'created';
      },
    );
    return { id, version, status };
  }

  async read(
    vault: PublicationVault,
    { id, version, at }: PublicationSelector,
    resolveAccess: (audience: readonly string[]) => Promise<OrganizationPublicationAccess | undefined>,
  ): Promise<InstitutionalPublicationDocument | undefined> {
    if (!idPattern.test(id) || (version !== undefined && (!version || version.length > 512))) return undefined;
    const head = await this.repository.get<ConfidentialStorageDoc>(vault.collectionName, id, headsSection);
    if (!head) return undefined;
    const current = await this.open(vault.vaultId, id, head);
    const currentRecord = readInstitutionalPublication(current);
    if (currentRecord.audience.type !== 'organization' || currentRecord.publisher !== vault.publisher
      || currentRecord.organization !== vault.organization || currentRecord.jurisdiction !== vault.jurisdiction
      || currentRecord.sector !== vault.sector) return undefined;
    let selected = current;
    if (version !== undefined && version !== currentRecord.version) {
      const address = revisionAddress(id, version);
      const record = await this.repository.get<ConfidentialStorageDoc>(vault.collectionName, address.documentId, address.sectionId);
      if (!record || record.sequence >= head.sequence) return undefined;
      selected = await this.open(vault.vaultId, id, record);
    }
    const selectedRecord = readInstitutionalPublication(selected);
    if (selectedRecord.audience.type !== 'organization') return undefined;
    const audience = [...new Set([...currentRecord.audience.recipients, ...selectedRecord.audience.recipients])];
    const access = await resolveAccess(audience);
    const published = readOrganizationPublicationVersion({ current, selected, version: version ?? currentRecord.version, access, at });
    if (!published) return undefined;
    const latest = await this.repository.get<ConfidentialStorageDoc>(vault.collectionName, id, headsSection);
    return latest?.sequence === head.sequence ? buildInstitutionalPublication(published) : undefined;
  }

  private async open(vaultId: string, id: string, record: ConfidentialStorageDoc): Promise<InstitutionalPublicationDocument> {
    const value = await this.kms.unprotectConfidentialData<{claims: PublicationClaims}>(record, vaultId);
    return documentFromClaims(id, value.claims);
  }
}
