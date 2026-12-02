// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A registered tenant signs an exact employee review lookup. Only fresh, pinned, request-bound
// receipts can supply the approved revision and wallet key for the enabled credential type.
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, jwtVerify } from 'jose';
import { canonicalRequestDigest } from 'antifraud-data-utils-ts/clearing-house';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { QualificationAuthorityKind, QualificationLifecycleStatus, QualificationType, QualificationVerificationStatus }
  from 'antifraud-data-utils-ts/identity-assurance';
import { toJwkThumbprintSha256Urn } from 'antifraud-data-utils-ts/jwk-thumbprints';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { createReviewedWalletAuthority, readReviewedWalletAuthority } from '../../../services/ReviewedWalletAuthority';

it.each(['identity', 'qualification'] as const)('reads %s approval and denies stale or substituted receipts', async kind => {
  const tenantKeys = await generateKeyPair('ES256');
  const providerKeys = await generateKeyPair('ES256');
  const enrolledKey = await exportJWK((await generateKeyPair('ES256')).publicKey);
  const wallet = toJwkThumbprintSha256Urn(enrolledKey);
  const issuer = e.didWeb + ':review-authority';
  const employer = { tenantDid: e.didWeb, tenantVaultId: e.tenantId, employeeId: e.resourceUuid,
    actorDid: e.didWeb + ':employee', clientId: e.resourceUuid };
  const profile = { configurationId: `employer-${kind}`, vct: `${e.httpsBaseUrl}/types/employer-${kind}` };
  const reviewedProfiles = kind === 'identity' ? { reviewedIdentity: profile } : { reviewedQualification: profile };
  const now = Math.floor(Date.now() / 1000);
  const keyId = e.resourceUuid;
  const qualificationIssuer = { organizationReference: issuer, legalIdentifier: e.resourceUuid, jurisdiction: 'EU' };
  const qualification = { id: e.resourceUuid, subjectReference: employer.actorDid, type: QualificationType.Certificate,
    identifier: { value: e.resourceUuid }, code: { system: e.httpsBaseUrl, code: 'example-certificate' },
    issuer: qualificationIssuer, lifecycleStatus: QualificationLifecycleStatus.Active,
    proofs: [{ ...qualificationIssuer, id: e.resourceUuid, proofReference: e.resourceUuid,
      authorityKind: QualificationAuthorityKind.QualificationIssuer, verificationStatus: QualificationVerificationStatus.Verified,
      verifiedAt: new Date(now * 1000).toISOString() }],
  };
  const projection = kind === 'identity' ? { claims: { [SchemaOrgPersonClaim.GivenName]: 'Review' } } : { qualification };
  let previous: string | undefined;
  let mode = 'current';
  let requestError: unknown;
  const server = createServer(async (req, res) => {
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const hash = canonicalRequestDigest(body);
      const { payload } = await jwtVerify(req.headers.authorization!.slice('Bearer '.length), tenantKeys.publicKey, {
        issuer: employer.tenantDid, audience: endpoint,
      });
      expect(payload).toMatchObject({ sub: employer.tenantDid, request_hash: hash });
      expect(body).toMatchObject({ tenant_did: employer.tenantDid, employee_id: employer.employeeId,
        holder_reference: employer.actorDid, client_id: employer.clientId, configuration_id: profile.configurationId });
      expect(typeof body.nonce).toBe('string');
      if (mode === 'absent') { res.writeHead(404).end(); return; }
      const compact = await new SignJWT({
        request_hash: mode === 'wrong-request' ? e.resourceUuid : hash, revision: e.resourceUuid,
        wallet_key_thumbprint: wallet, ...projection,
      }).setIssuer(issuer).setAudience(employer.tenantDid)
        .setSubject(mode === 'wrong-employee' ? issuer : employer.actorDid)
        .setIssuedAt(now).setExpirationTime(now + 60).setJti(keyId).setProtectedHeader({ alg: 'ES256', kid: keyId })
        .sign(mode === 'wrong-signature' ? tenantKeys.privateKey : providerKeys.privateKey);
      res.setHeader('content-type', 'application/jwt');
      res.end(mode === 'replay' ? previous : compact);
      previous = compact;
    } catch (error) {
      requestError = error;
      res.writeHead(500).end();
    }
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const endpoint = `http://127.0.0.1:${(server.address() as AddressInfo).port}/review`;
  try {
    const authorityEnvironment = {
      PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON: JSON.stringify({ tenantDid: employer.tenantDid, issuer, endpoint, ...reviewedProfiles,
        jwks: { keys: [{ ...await exportJWK(providerKeys.publicKey), alg: 'ES256', kid: keyId }] } }),
    };
    expect(() => readReviewedWalletAuthority(authorityEnvironment)).toThrow(/invalid reviewed wallet authority/i);
    const configured = readReviewedWalletAuthority(authorityEnvironment, true);
    const adapters = createReviewedWalletAuthority(configured!, {
      now: () => now,
      sign: async (input: unknown, claims: Record<string, unknown>) => {
        expect(input).toEqual(employer);
        return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: keyId }).sign(tenantKeys.privateKey);
      },
    });
    const adapter = (kind === 'identity' ? adapters.reviewedIdentity : adapters.reviewedQualification)!;
    const read = () => adapter.readApproval(employer);
    await expect(read()).resolves.toEqual({ revision: e.resourceUuid, walletKeyThumbprint: wallet, ...projection });
    for (mode of ['wrong-request', 'wrong-employee', 'wrong-signature', 'replay']) {
      await expect(read()).rejects.toThrow();
    }
    mode = 'absent';
    await expect(read()).resolves.toBeUndefined();
    await expect(adapter.readApproval({ ...employer, tenantDid: issuer })).resolves.toBeUndefined();
    expect(requestError).toBeUndefined();
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
});
