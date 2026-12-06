import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';

/** One synthetic association command shared by the Gateway example and HTTP contract test. */
export const PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE = Object.freeze({
  subjectDid: REPOSITORY_SAFE_EXAMPLES.subjectCardProviders.humanIndexDid,
  associationId: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
  deviceReference: `urn:uuid:${REPOSITORY_SAFE_EXAMPLES.wearableUuid}`,
});

export const PATIENT_DEVICE_OBSERVATION_WITHDRAWAL_EXAMPLE = Object.freeze({
  subjectDid: PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE.subjectDid,
  deviceReference: PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE.deviceReference,
  operationId: REPOSITORY_SAFE_EXAMPLES.organizationScopedResources.serviceUuid,
  reason: 'incorrect-patient',
  observations: [{ id: REPOSITORY_SAFE_EXAMPLES.resourceUuid, revision: 0 }],
});

export const PATIENT_DEVICE_MONITORING_QUERY_EXAMPLE = Object.freeze({
  subjectDid: PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE.subjectDid,
});

export const EQUIPMENT_RESERVATION_REQUEST_EXAMPLE = Object.freeze({
  nonce: REPOSITORY_SAFE_EXAMPLES.organizationScopedResources.serviceUuid,
  tenant_did: REPOSITORY_SAFE_EXAMPLES.subjectCardProviders.humanIndexDid,
  operation: 'reserve',
  associationId: PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE.associationId,
  deviceReference: PATIENT_DEVICE_ASSOCIATION_REQUEST_EXAMPLE.deviceReference,
} as const);
