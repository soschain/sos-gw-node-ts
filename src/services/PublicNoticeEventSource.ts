import {buildInstitutionalPublication} from 'antifraud-data-utils-ts/institutional-publication';
import {CommunicationRequestClaim, DocumentReferenceClaim} from 'fhir-data-utils-ts/claims';
import {PublicAlertOperationalClaim} from 'sos-data-utils-ts/public-notifications';
import type {ConfidentialStorageDoc} from 'sos-data-utils-ts/confidential-storage';
import type {IVaultRepository} from '../database/repositories/vault/vault.repository';
import type {IKmsService} from '../gdc-backend-utils-node/models/IKmsService';
import type {ITenantsManager} from '../managers/ITenantsManager';
import {readClaimsOnlyContent, type FlatClaims} from '../utils/fhir-flat-claims';
import {publicNoticePayloadRevisionAddress, publicNoticeRevisionAddress,
  type PublicNoticeCommit, type PublicNoticeVersionDocument} from './PublicNoticeVersion';

export type PublicNoticeEventSelection = Readonly<{
  tenantId: string;
  jurisdiction: string;
  sector: string;
  dataset: string;
  publicationId: string;
  commit: PublicNoticeCommit & Readonly<{versionId: string}>;
}>;

function one(claims: FlatClaims | undefined, name: string): string | undefined {
  const value = claims?.[name];
  return value?.length === 1 ? value[0] : undefined;
}

/** Opens the committed public claims and retained Markdown for the institutional wire projection. */
export function createPublicNoticeEventReader(repository: IVaultRepository, kms: IKmsService, tenants: ITenantsManager) {
  return async (vaultId: string, selection: PublicNoticeEventSelection) => {
    const {commit, publicationId, tenantId, jurisdiction, sector, dataset} = selection;
    const sequence = commit.sequence;
    if (sequence === undefined || !Number.isSafeInteger(sequence) || sequence < 0
      || (commit.action === 'publish') !== (sequence === 0)) return undefined;
    const [collection, publisher, organization, registeredJurisdiction] = await Promise.all([
      tenants.getCollectionName(vaultId), tenants.getTenantDid(vaultId),
      tenants.getOrganizationIdentifierUrn(vaultId), tenants.getTenantJurisdiction(vaultId),
    ]);
    if (!collection || !publisher || !organization || registeredJurisdiction?.toUpperCase() !== jurisdiction.toUpperCase()) return undefined;
    const revision = async (at: number) => {
      const {sectionId,documentId} = publicNoticeRevisionAddress(publicationId, at);
      return repository.get<PublicNoticeVersionDocument>(collection,documentId,sectionId);
    };
    const claimsOf = async (document: ConfidentialStorageDoc) =>
      readClaimsOnlyContent(await kms.unprotectConfidentialData<unknown>(document,vaultId)) ?? undefined;
    const selected = await revision(sequence);
    if (!selected || selected.sequence !== sequence || selected.audit?.updated !== commit.changedAt
      || selected.publicationSecond !== commit.publicationSecond) return undefined;
    const claims = await claimsOf(selected);
    const status = commit.action === 'withdraw' ? 'revoked' : 'active';
    if (one(claims,'CommunicationRequest.meta.versionId') !== commit.versionId
      || one(claims,PublicAlertOperationalClaim.DatasetName) !== dataset
      || one(claims,CommunicationRequestClaim.InformationProvider) !== `Organization/${tenantId}`
      || one(claims,CommunicationRequestClaim.Status) !== status) return undefined;
    const previous = sequence === 0 ? undefined : await revision(sequence - 1);
    const payloadRevision = commit.action === 'withdraw' ? previous : selected;
    if (!payloadRevision?.payloadRetained || (sequence > 0 && previous?.publicationSecond === undefined)) return undefined;
    const {sectionId,documentId} = publicNoticePayloadRevisionAddress(publicationId,payloadRevision.sequence);
    const payload = await repository.get<ConfidentialStorageDoc>(collection,documentId,sectionId);
    const payloadClaims = payload ? await claimsOf(payload) : undefined;
    const body = one(payloadClaims,DocumentReferenceClaim.ContentData);
    const title = one(claims,CommunicationRequestClaim.Note);
    const actor = one(claims,CommunicationRequestClaim.Requester);
    const expiry = one(claims,CommunicationRequestClaim.OccurrencePeriodEnd);
    if (!body || !title || !actor || !expiry || one(payloadClaims,DocumentReferenceClaim.ContentType) !== 'text/markdown') return undefined;
    const initial = sequence === 0 ? selected : await revision(0);
    const publishedAt = initial?.audit?.updated ?? one(claims,CommunicationRequestClaim.AuthoredOn);
    const version = commit.action === 'withdraw' ? commit.versionId : String(selected.publicationSecond);
    if (!publishedAt || !Number.isFinite(Date.parse(publishedAt)) || !Number.isFinite(Date.parse(expiry))
      || (commit.action !== 'withdraw' && selected.publicationSecond === undefined)) return undefined;
    return buildInstitutionalPublication({
      id:publicationId, version, action:commit.action, publisher, organization, jurisdiction, sector, topic:dataset,
      ...(previous?.publicationSecond !== undefined ? {previousVersion:String(previous.publicationSecond)} : {}),
      audience:{type:'public'},title,text:Buffer.from(body,'base64').toString('utf8'),actor,
      publishedAt:new Date(publishedAt).toISOString(),changedAt:commit.changedAt,expiresAt:new Date(expiry).toISOString(),
    });
  };
}
