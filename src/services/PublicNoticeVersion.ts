import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';

// Public routing metadata. Clinical claims and authoredOn stay inside the original notice.
export type PublicNoticeVersionDocument = ConfidentialStorageDoc & Readonly<{ publicationSecond?: number }>;

export const publicNoticeVersionAddress = Object.freeze({
  sectionId: 'public-notice-version-sequence',
  documentId: 'latest',
});
