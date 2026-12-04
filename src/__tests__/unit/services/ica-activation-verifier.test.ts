// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Flow contract: a signed activation presentation retains the issuer trust and controller key binding for each supported actor algorithm.
import canonicalize from 'canonicalize';
import { randomUUID } from 'node:crypto';
import { FlattenedSign, importJWK } from 'jose';
import { toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import { EXAMPLE_CONTROLLER_DID, EXAMPLE_PROVIDER_ORGANIZATION_DID } from 'sos-data-utils-ts/gateway-flow-examples';
import {
  cloneExample,
  EXAMPLE_ORG_ACTIVATION_CONTROLLER_CREDENTIAL,
  EXAMPLE_ORG_ACTIVATION_LEGAL_REPRESENTATIVE_CREDENTIAL,
  EXAMPLE_ORG_ACTIVATION_ORGANIZATION_CREDENTIAL,
} from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { DefaultActivationTrustAdapter } from '../../../adapters/activation-trust.adapter';
import { IcaActivationVerifier } from '../../../services/IcaActivationVerifier';
import { buildDeterministicSignedJwt, deriveDeterministicEcJwkPair } from '../../utils/deterministic-jwt-fixtures';

const previousEnv = process.env;
beforeEach(() => {
  process.env = { ...previousEnv, SECURITY_MODE: 'strict', NETWORK_MODE: 'test', NODE_ENV: 'test' };
});
afterEach(() => { process.env = previousEnv; });

async function activation(options: { legacy?: boolean; wrongKey?: boolean; revocation?: boolean; disabled?: boolean } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const actor = { seed: EXAMPLE_CONTROLLER_DID, purpose: 'ica-activation-actor', alg: 'ES256K' as const };
  const actorKey = deriveDeterministicEcJwkPair(actor).publicJwk;
  const issuer = deriveDeterministicEcJwkPair({ seed: EXAMPLE_PROVIDER_ORGANIZATION_DID, purpose: 'ica-activation-issuer' });
  const issuerSigningKey = await importJWK({ ...issuer.privateJwk }, 'ES384');
  const material = toJwkThumbprintSha256Urn(options.wrongKey ? issuer.publicJwk : actorKey);
  const organization = cloneExample(EXAMPLE_ORG_ACTIVATION_ORGANIZATION_CREDENTIAL);
  const representative = cloneExample(EXAMPLE_ORG_ACTIVATION_LEGAL_REPRESENTATIVE_CREDENTIAL);
  const controller = cloneExample(EXAMPLE_ORG_ACTIVATION_CONTROLLER_CREDENTIAL);
  const unsignedCredentials = [
    { ...organization, credentialSubject: { ...organization.credentialSubject, id: EXAMPLE_PROVIDER_ORGANIZATION_DID } },
    { ...representative, credentialSubject: { ...representative.credentialSubject, hasCredential: { material } } },
    ...(options.legacy ? [] : [{ ...controller, credentialSubject: {
      ...controller.credentialSubject,
      owner: { ...controller.credentialSubject.owner, hasCredential: { material } },
    } }]),
  ];
  const credentials = await Promise.all(unsignedCredentials.map(async fixture => {
    const { proof: _exampleProof, ...record } = fixture as typeof fixture & { proof?: unknown };
    const credential = {
      ...record,
      id: `urn:uuid:${randomUUID()}`,
      issuer: EXAMPLE_PROVIDER_ORGANIZATION_DID,
      issuanceDate: new Date((now - 10) * 1000).toISOString(),
      expirationDate: new Date((now + 300) * 1000).toISOString(),
    };
    const method = `${credential.issuer}#${issuer.publicJwk.kid}`;
    const signed = await new FlattenedSign(Buffer.from(canonicalize(credential)!))
      .setProtectedHeader({ alg: 'ES384', kid: method, b64: false, crit: ['b64'] })
      .sign(issuerSigningKey);
    return { ...credential, proof: {
      type: 'JsonWebSignature2020', proofPurpose: 'assertionMethod', verificationMethod: method,
      jws: `${signed.protected}..${signed.signature}`,
    } };
  }));
  const { compactToken } = await buildDeterministicSignedJwt({
    ...actor, includePublicJwkInHeader: true,
    payload: {
      iss: actorKey.kid!, aud: EXAMPLE_CONTROLLER_DID, iat: now, exp: now + 120, jti: randomUUID(),
      vp: { verifiableCredential: credentials.map(credential => JSON.stringify(credential)) },
    },
  });
  const legacyEnabled = Boolean(options.legacy && !options.disabled);
  const adapter = new DefaultActivationTrustAdapter(new IcaActivationVerifier({
    hostDid: EXAMPLE_CONTROLLER_DID,
    allowLegacyRepresentativeBootstrap: legacyEnabled,
    resolveIssuer: async did => {
      expect(did).toBe(EXAMPLE_PROVIDER_ORGANIZATION_DID);
      return { jwks: { keys: [{ ...issuer.publicJwk }] }, status: 'active' };
    },
    checkCredentialStatus: async () => ({ status: options.revocation ? 'revoked' : 'good' }),
  }));
  return () => adapter.evaluate({
    networkMode: 'test', vpToken: compactToken, verifierTenantDid: EXAMPLE_CONTROLLER_DID,
    organizationCredential: credentials[0], representativeCredential: credentials[1], controllerCredential: credentials[2],
    allowLegacyRepresentativeBootstrap: Boolean(options.legacy),
  });
}

it.each([false, true])('verifies the ICA-authorized ES256K actor (legacy representative: %s)', async legacy => {
  await expect((await activation({ legacy }))()).resolves.toMatchObject({
    clearingHouse: { activationEvidenceSource: 'ica', ledgerVerified: false },
    trustPolicy: { subjectKeyStatusChecked: true, revocationChecked: true },
  });
});

it.each([
  [{ legacy: true, wrongKey: true }, /controller key does not match/],
  [{ legacy: true, disabled: true }, /credential set is incomplete/],
  [{ revocation: true }, /status is not active/],
] as const)('rejects ES256K activation with invalid authority %j', async (options, error) => {
  await expect((await activation(options))()).rejects.toThrow(error);
});
