import type { StoredWalletOffer } from 'antifraud-sdk-node-ts';
import { isCurrentExternalWalletReservation, type WalletOfferStoreWithExternalGrants } from './professional-wallet-replay-contract.js';

/** In-process store for the single-instance local test profiles. */
export function createMemoryWalletOfferStore(): WalletOfferStoreWithExternalGrants {
  const offers = new Map<string, StoredWalletOffer>();
  const usedNonces = new Map<string, number>();
  const usedExternalGrants = new Map<string, number>();
  const pruneReservations = (now: number) => {
    for (const reservations of [usedNonces, usedExternalGrants]) {
      for (const [key, expiry] of reservations) {
        if (expiry <= now) reservations.delete(key);
      }
    }
  };
  return {
    async create(reference, offer) {
      const now = Date.now();
      for (const [key, value] of offers) {
        if (value.expiresAt <= now) offers.delete(key);
      }
      pruneReservations(now);
      if (offers.has(reference)) throw new Error('Wallet offer already exists.');
      offers.set(reference, offer);
    },
    async read(reference) {
      return offers.get(reference);
    },
    async compareAndSet(reference, revision, offer) {
      const current = offers.get(reference);
      if (!current || current.revision !== revision || current.state !== 'offered'
        || current.expiresAt <= Date.now()) return false;
      offers.set(reference, offer);
      return true;
    },
    async consumeExternalForIssuance(input) {
      const now = Date.now();
      if (!isCurrentExternalWalletReservation(input, now)) return false;
      pruneReservations(now);
      const { grantDigest, grantExpiresAt, nonceDigest, nonceExpiresAt } = input;
      if (usedExternalGrants.has(grantDigest) || usedNonces.has(nonceDigest)) return false;
      usedExternalGrants.set(grantDigest, grantExpiresAt);
      usedNonces.set(nonceDigest, nonceExpiresAt);
      return true;
    },
    async consumeForIssuance({ reference, revision, nonceDigest, nonceExpiresAt }) {
      const current = offers.get(reference);
      const now = Date.now();
      if (!current || current.revision !== revision || current.state !== 'authorized'
        || current.expiresAt <= now || nonceExpiresAt <= now || usedNonces.has(nonceDigest)) return false;
      usedNonces.set(nonceDigest, nonceExpiresAt);
      offers.set(reference, { ...current, state: 'used', revision: revision + 1 });
      return true;
    },
  };
}
