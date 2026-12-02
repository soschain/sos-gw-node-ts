import type { WalletOfferStore } from 'antifraud-sdk-node-ts';

type ExternalReservation = Readonly<{
  grantDigest: string;
  grantExpiresAt: number;
  nonceDigest: string;
  nonceExpiresAt: number;
}>;

// Compatible with older registry SDK versions while the authorization-code release is staged.
export type WalletOfferStoreWithExternalGrants = WalletOfferStore & {
  consumeExternalForIssuance(input: ExternalReservation): Promise<boolean>;
};

export const opaqueWalletIdentifier = /^[A-Za-z0-9_-]{43}$/u;

export function isCurrentExternalWalletReservation(input: ExternalReservation, now: number): boolean {
  return opaqueWalletIdentifier.test(input.grantDigest) && opaqueWalletIdentifier.test(input.nonceDigest)
    && [input.grantExpiresAt, input.nonceExpiresAt].every(expiry =>
      Number.isSafeInteger(expiry) && expiry > now && expiry <= 253_402_300_799_999);
}
