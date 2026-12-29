import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';

// Public routing metadata. Clinical claims and authoredOn stay inside the original notice.
export type PublicNoticeVersionDocument = ConfidentialStorageDoc & Readonly<{ publicationSecond?: number; payloadRetained?: true }>;

/** Internal bundle-entry receipt for a new committed public revision. */
export type PublicNoticeCommit = Readonly<{
  action: 'publish' | 'update' | 'withdraw';
  changedAt: string;
  sequence?: number;
  publicationSecond?: number;
}>;

export const publicNoticeVersionAddress = Object.freeze({
  sectionId: 'public-notice-version-sequence',
  documentId: 'latest',
});

/** History uses exact tenant-local addresses and is never indexed as a public notice. */
export function publicNoticeRevisionAddress(publicationId: string, sequence: number) {
  return { sectionId: 'public-notice-revisions', documentId: `${publicationId}.${sequence}` };
}

export function publicNoticePayloadRevisionAddress(publicationId: string, sequence: number) {
  return { sectionId: 'public-notice-payload-revisions', documentId: `${publicationId}.${sequence}` };
}

export function retainPublicNoticeRevision(document: PublicNoticeVersionDocument, revisionId: string): PublicNoticeVersionDocument {
  const { indexed: _index, ...snapshot } = document;
  return { ...snapshot, id: revisionId };
}

export type PublicNoticeScope = Readonly<{jurisdiction: string; sector: string; organization?: string}>;
export type PublicNoticeVersion = Readonly<{notificationId?: string; publicationSecond: number}>;

export function parsePublicNoticeSelection(scope: unknown, version: unknown, datasetCount: number): {
  scope?: PublicNoticeScope; version?: PublicNoticeVersion;
} {
  const invalid = () => new TypeError('Invalid public publication scope or version.');
  if (scope === undefined) {
    if (version !== undefined) throw invalid();
    return {};
  }
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) throw invalid();
  const {jurisdiction, sector, organization} = scope as Record<string, unknown>;
  if (Object.keys(scope).some(key => !['jurisdiction','sector','organization'].includes(key))
    || typeof jurisdiction !== 'string' || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(jurisdiction)
    || typeof sector !== 'string' || sector.length > 80 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(sector)
    || (organization !== undefined && (typeof organization !== 'string' || organization.length > 256
      || !/^urn:org:[a-z0-9-]+:[^\s\p{Cc}\p{Bidi_Control}]+$/u.test(organization)))) throw invalid();
  const selectedScope = {jurisdiction, sector, ...(organization === undefined ? {} : {organization})};
  if (version === undefined) return {scope:selectedScope};
  if (!organization || datasetCount !== 1 || !version || typeof version !== 'object' || Array.isArray(version)) throw invalid();
  const {notificationId, publicationSecond} = version as Record<string, unknown>;
  if (Object.keys(version).some(key => !['notificationId','publicationSecond'].includes(key))
    || (notificationId !== undefined && (typeof notificationId !== 'string' || !isPublicNoticeResourceId(notificationId)))
    || typeof publicationSecond !== 'number' || !Number.isSafeInteger(publicationSecond) || publicationSecond <= 0) throw invalid();
  return {scope:selectedScope, version:{notificationId, publicationSecond}};
}

export function isPublicNoticeResourceId(value: string): boolean {
  return /^[A-Za-z0-9.-]{1,64}$/u.test(value) && value !== '.' && value !== '..';
}

/** Looks up a second scoped to one legal publisher. The lists expose metadata without hydrating notice payloads. */
export async function findPublicNoticeIdBySecond(
  repository: IVaultRepository,
  collectionName: string,
  publicationSecond: number,
): Promise<string | undefined> {
  const [heads, archives] = await Promise.all([
    repository.listContainersInSection<PublicNoticeVersionDocument>(collectionName, 'care-communication-requests'),
    repository.listContainersInSection<PublicNoticeVersionDocument>(collectionName, 'public-notice-revisions'),
  ]);
  const ids = new Set(heads.filter(head => head.publicationSecond === publicationSecond).map(head => head.id));
  for (const archive of archives) {
    if (archive.publicationSecond !== publicationSecond || !Number.isSafeInteger(archive.sequence)) continue;
    const suffix = '.' + archive.sequence;
    if (archive.id.endsWith(suffix)) ids.add(archive.id.slice(0, -suffix.length));
  }
  if (ids.size !== 1) return undefined;
  const [id] = ids;
  return isPublicNoticeResourceId(id) ? id : undefined;
}

/** Version seconds strictly increase until withdrawal. History can begin after a legacy head. */
export async function readActivePublicNoticeRevision(
  head: PublicNoticeVersionDocument,
  publicationSecond: number,
  readRevision: (sequence: number) => Promise<PublicNoticeVersionDocument | undefined>,
): Promise<PublicNoticeVersionDocument | undefined> {
  if (head.publicationSecond === publicationSecond) return head;
  if (!Number.isSafeInteger(head.sequence) || head.sequence < 1
    || head.publicationSecond === undefined || publicationSecond > head.publicationSecond) return undefined;
  let first = 0;
  let last = head.sequence - 1;
  while (first <= last) {
    const index = first + Math.floor((last - first) / 2);
    const revision = await readRevision(index);
    if (revision?.sequence === index && revision.publicationSecond === publicationSecond) {
      return {...revision, id:head.id};
    }
    if (revision?.publicationSecond === undefined || revision.publicationSecond < publicationSecond) first = index + 1;
    else last = index - 1;
  }
  return undefined;
}
