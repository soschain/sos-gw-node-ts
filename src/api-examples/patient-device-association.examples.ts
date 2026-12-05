import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';

/** One synthetic association command shared by the Gateway example and HTTP contract test. */
export const PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE = Object.freeze({
  subjectDid: REPOSITORY_SAFE_EXAMPLES.subjectCardProviders.humanIndexDid,
  associationId: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
  deviceReference: `urn:uuid:${REPOSITORY_SAFE_EXAMPLES.wearableUuid}`,
});
