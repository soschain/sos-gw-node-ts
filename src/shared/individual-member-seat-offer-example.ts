import { SchemaOrgOfferClaim, SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { EXAMPLE_PRIVATE_INDIVIDUAL_UUID } from 'sos-data-utils-ts/gateway-flow-examples';

/** Plaintext DIDComm body before wrapping it in the registered secure transport. */
export const INDIVIDUAL_MEMBER_SEAT_OFFER_REQUEST = {
  jti: 'member-seat-offer-request',
  thid: 'member-seat-offer-thread',
  iss: 'adult1@example.com',
  aud: 'did:web:api.example.com',
  type: 'application/api+json',
  body: {
    data: [{
      type: 'Individual-member-seat-offer-request-v1.0',
      resource: {
        meta: {
          claims: {
            '@context': 'org.schema',
            [SchemaOrgOrganizationClaim.IdentifierValue]: EXAMPLE_PRIVATE_INDIVIDUAL_UUID,
            [SchemaOrgOfferClaim.EligibleQuantityValue]: 2,
          },
        },
      },
    }],
  },
};
