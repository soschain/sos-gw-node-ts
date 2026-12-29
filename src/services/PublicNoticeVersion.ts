import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';

// Public routing metadata. Clinical claims and authoredOn stay inside the original notice.
export type PublicNoticeVersionDocument = ConfidentialStorageDoc & Readonly<{ publicationSecond?: number }>;

export const publicNoticeVersionAddress = Object.freeze({
  sectionId: 'public-notice-version-sequence',
  documentId: 'latest',
});

/** History uses exact tenant-local addresses and is never indexed as a public notice. */
export function publicNoticeRevisionAddress(publicationId: string, sequence: number) {
  return { sectionId: 'public-notice-revisions', documentId: `${publicationId}.${sequence}` };
}

export function retainPublicNoticeRevision(document: PublicNoticeVersionDocument, revisionId: string): PublicNoticeVersionDocument {
  const { indexed: _index, ...snapshot } = document;
  return { ...snapshot, id: revisionId };
}
