import { DocumentReferenceClaim } from 'fhir-data-utils-ts/claims';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { ConfidentialStorageDoc, RecordBase } from 'sos-data-utils-ts/confidential-storage';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { normalizeGovernedFlatClaims, readClaimsOnlyContent } from './fhir-flat-claims';

const documentReferenceClaims = new Set<string>(Object.values(DocumentReferenceClaim));

export function selectProjectedDocumentReferenceClaims(claims: Record<string, unknown>) {
  return Object.fromEntries(Object.entries(claims).filter(([name]) => documentReferenceClaims.has(name)));
}

export function normalizeProjectedDocumentReferenceClaims(rawClaims: Record<string, unknown>) {
  const claims = normalizeGovernedFlatClaims(
    Object.fromEntries(Object.entries(rawClaims).filter(([, value]) => value !== undefined && value !== '')),
    documentReferenceClaims,
    ResourceTypesFhirR4.DocumentReference,
  );
  if (!claims[DocumentReferenceClaim.Identifier] || !claims[DocumentReferenceClaim.Subject] ||
      (!claims[DocumentReferenceClaim.ContentHash] && !claims[DocumentReferenceClaim.Location])) {
    throw new ManagerError('Attachment requires an identifier, subject and content hash or location.', IssueType.Required);
  }
  return claims;
}

export function isProjectedDocumentReference(record: RecordBase): record is ConfidentialStorageDoc {
  return (record as Partial<ConfidentialStorageDoc>).contentType === ResourceTypesFhirR4.DocumentReference;
}

/** Only the version fingerprint and document type cross the ledger boundary. */
export function buildProjectedPdfArtifact(cid: string) {
  return { assetId: cid, payload: { cid, artifactType: ResourceTypesFhirR4.DocumentReference } };
}

/** Direct historical index records retain their existing read shape. */
export async function readProjectedDocumentReference(
  record: RecordBase,
  tenantVaultId: string,
  kmsService?: IKmsService,
) {
  if (!isProjectedDocumentReference(record)) return record;
  if (!kmsService) throw new Error('DocumentReference decryption is unavailable.');
  const content = await kmsService.unprotectConfidentialData<unknown>(record, tenantVaultId);
  const claims = readClaimsOnlyContent(content);
  if (!claims) throw new Error('Protected DocumentReference must contain flat claims.');
  const metadata = { ...claims };
  delete metadata[DocumentReferenceClaim.ContentData];
  return { resourceType: ResourceTypesFhirR4.DocumentReference, id: record.id, meta: { claims: metadata } };
}
