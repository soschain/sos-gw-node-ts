import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import { verifyPinnedDetachedJws } from 'antifraud-data-utils-ts/clearing-house';
import type { JSONWebKeySet } from 'jose';

type HostCredential = {
  issuer: string;
  validFrom?: string;
  validUntil?: string;
  proof?: { jws?: string; verificationMethod?: string; proofPurpose?: string }[];
};

export async function verifyHostOrganizationCredential(
  credential: HostCredential,
  hostDid: string,
  jwks: JSONWebKeySet,
  cryptography: ICryptography,
): Promise<boolean> {
  const starts = Date.parse(credential.validFrom ?? '');
  const ends = credential.validUntil === undefined ? Infinity : Date.parse(credential.validUntil);
  const now = Date.now();
  if (credential.issuer !== hostDid || !(starts <= now && now < ends)) return false;
  const { proof, ...unsigned } = credential;
  if (!Array.isArray(proof) || proof.length !== 1) return false;
  const [{ jws, verificationMethod, proofPurpose }] = proof;
  if (!jws || proofPurpose !== 'assertionMethod') return false;
  const keys = jwks.keys.filter(key => key.kid && key.use === 'sig' && `${hostDid}#${key.kid}` === verificationMethod);
  if (keys.length !== 1) return false;
  await verifyPinnedDetachedJws(new TextEncoder().encode(JSON.stringify(unsigned)), jws, keys[0], cryptography);
  return true;
}
