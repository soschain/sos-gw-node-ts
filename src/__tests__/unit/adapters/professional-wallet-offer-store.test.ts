// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A consumed issuer nonce cannot be reused across authorization-code and pre-authorized grants.
// A second attempt at a used grant must leave its fresh nonce available to a separate grant.
import { randomBytes } from 'node:crypto';
import { createMemoryWalletOfferStore } from '../../../adapters/professional-wallet-offer-store-mem';
import type { StoredWalletOffer } from 'antifraud-sdk-node-ts';
import { IdentityAttestationCapability } from 'antifraud-data-utils-ts/identity-assurance';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';

it('atomically consumes external grants and the shared issuer nonce', async () => {
  const store = createMemoryWalletOfferStore();
  const id = () => randomBytes(32).toString('base64url');
  const firstGrant = id();
  const nonce = id();
  const freshNonce = id();
  const expiry = Date.now() + 60_000;
  const consume = (grantDigest: string, nonceDigest: string) => store.consumeExternalForIssuance({
    grantDigest, nonceDigest, grantExpiresAt: expiry, nonceExpiresAt: expiry,
  });
  const result = await Promise.all([consume(firstGrant, nonce), consume(firstGrant, nonce)]);
  expect(result.filter(Boolean)).toHaveLength(1);
  expect(await consume(firstGrant, freshNonce)).toBe(false);
  expect(await consume(id(), nonce)).toBe(false);
  const localGrant = id();
  await store.create(localGrant, {
    command: { capability: IdentityAttestationCapability.AttestRelationship, actorReference: e.resourceUuid,
      subjectReference: e.resourceUuid, verificationTransactionId: e.resourceUuid },
    configurationId: 'identity', pinDigest: id(), state: 'authorized', attempts: 0,
    revision: 1, expiresAt: expiry,
  } satisfies StoredWalletOffer);
  const localInput = { reference: localGrant, revision: 1, nonceDigest: nonce, nonceExpiresAt: expiry };
  expect(await store.consumeForIssuance(localInput)).toBe(false);
  expect(await store.consumeForIssuance({ ...localInput, nonceDigest: freshNonce })).toBe(true);
  expect(await consume(id(), freshNonce)).toBe(false);
});
