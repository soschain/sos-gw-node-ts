import { X509Certificate, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';

export type ProfessionalWalletIssuerCertificate = Readonly<{
  issuer: string;
  algorithm: 'ES256' | 'ES384';
  x5c: readonly string[];
  publicKey: KeyObject;
  validFrom: number;
  validUntil: number;
}>;

function publicCertificate(encoded: unknown): X509Certificate {
  if (typeof encoded !== 'string' || !encoded) throw new Error('Expected a base64 DER issuer certificate.');
  const certificate = new X509Certificate(Buffer.from(encoded, 'base64'));
  if (certificate.raw.toString('base64') !== encoded) throw new Error('Expected a base64 DER issuer certificate.');
  return certificate;
}

/** Prepare the advertised tenant issuer's public chain. The root is only used as local policy. */
export function validateProfessionalWalletIssuerCertificate(
  input: unknown, issuer: string,
): ProfessionalWalletIssuerCertificate {
  const config = input as { certificateChain?: unknown; trustAnchor?: unknown } | null;
  if (!config || !Array.isArray(config.certificateChain) || !config.certificateChain.length) {
    throw new Error('A professional wallet issuer certificate chain is required.');
  }
  const anchor = publicCertificate(config.trustAnchor);
  const chain = config.certificateChain.map(publicCertificate);
  const [leaf] = chain;
  const hostname = new URL(issuer).hostname.replace(/^\[|\]$/gu, '');
  const matchesHost = isIP(hostname) ? leaf.checkIP(hostname) : leaf.checkHost(hostname, { subject: 'never' });
  const publicKey = leaf.publicKey;
  const jwk = publicKey.export({ format: 'jwk' });
  if (!matchesHost || leaf.ca || jwk.kty !== 'EC' || (jwk.crv !== 'P-256' && jwk.crv !== 'P-384') || leaf.verify(publicKey)) {
    throw new Error('Professional wallet issuer certificate does not match the HTTPS issuer or a supported ECDSA profile.');
  }
  if (chain.some(certificate => certificate.raw.equals(anchor.raw))) {
    throw new Error('The trust anchor must remain outside the professional wallet certificate chain.');
  }
  for (const [index, parent] of [...chain.slice(1), anchor].entries()) {
    const child = chain[index];
    if (!parent.ca || !child.checkIssued(parent) || !child.verify(parent.publicKey)) {
      throw new Error('Professional wallet issuer certificate chain does not reach its configured trust anchor.');
    }
  }
  const certificates = [...chain, anchor];
  const validFrom = Math.ceil(Math.max(...certificates.map(certificate => certificate.validFromDate.getTime())) / 1000);
  const validUntil = Math.floor(Math.min(...certificates.map(certificate => certificate.validToDate.getTime())) / 1000);
  if (validFrom >= validUntil) throw new Error('Professional wallet issuer certificate chain has no shared validity period.');
  const algorithm = jwk.crv === 'P-384' ? 'ES384' : 'ES256';
  return { issuer, algorithm, x5c: chain.map(certificate => certificate.raw.toString('base64')), publicKey, validFrom, validUntil };
}
