import { EXAMPLE_CONTROLLER_DID, EXAMPLE_PROVIDER_ORGANIZATION_DID } from 'sos-data-utils-ts/gateway-flow-examples';
import { IdentityAuthRequestFields } from 'sos-data-utils-ts/identity-auth-wire-contract';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';

export const REGISTERED_DEVICE_REVOCATION_EXAMPLE = {
  iss: EXAMPLE_CONTROLLER_DID,
  aud: EXAMPLE_PROVIDER_ORGANIZATION_DID,
  type: 'application/didcomm-plain+json',
  thid: `device-revoke-${REPOSITORY_SAFE_EXAMPLES.resourceUuid}`,
  jti: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
  client_id: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
  body: {
    [IdentityAuthRequestFields.LicenseId]: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
    [IdentityAuthRequestFields.ClientId]: REPOSITORY_SAFE_EXAMPLES.wearableUuid,
  },
};
