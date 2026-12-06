// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// The home tenant authenticates each request and accepts only its pinned,
// signed receipt for this presentation and this fresh verification attempt.
import { createHash } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT, type KeyLike, type JWTPayload } from 'jose';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { ClearingHouseService } from '../../../services/ClearingHouseService';
import { canonicalRequestDigest } from 'antifraud-data-utils-ts/clearing-house';

describe('Clearing House signed receipts', () => {
  const saved = { ...process.env };
  const now = Math.floor(Date.now() / 1000);
  // This existing assurance-profile wire value is the subject of the binding checks.
  const request = { tenantDid: examples.didWeb, vpToken: examples.resourceUuid, acrValues: ['urn:antifraud:acr:openid4vp:employee'] };
  const hash = createHash('sha256').update(request.vpToken).digest('hex');
  let privateKey: KeyLike;
  let publicJwk: Awaited<ReturnType<typeof exportJWK>>;
  let fetchSpy: jest.SpyInstance;
  let receipt: string;
  const sign = (payload: JWTPayload) => new SignJWT(payload).setProtectedHeader({ alg: 'ES384', kid: examples.resourceUuid }).sign(privateKey);
  beforeAll(async () => {
    const pair = await generateKeyPair('ES384');
    privateKey = pair.privateKey;
    publicJwk = { ...await exportJWK(pair.publicKey), alg: 'ES384', kid: examples.resourceUuid, use: 'sig' };
  });
  beforeEach(() => {
    process.env.CLEARING_HOUSE_MODE = 'remote';
    process.env.SECURITY_MODE = 'strict';
    process.env.DEPLOYMENT_ENV = 'staging';
    process.env.CLEARING_HOUSE_URL = examples.httpsBaseUrl;
    fetchSpy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
      const wire = JSON.parse(String(init?.body));
      receipt = await sign({ iss: examples.didWeb, aud: examples.didWeb, iat: now, exp: now + 60,
        jti: examples.resourceUuid, nonce: wire.nonce, acr: request.acrValues[0], amr: ['openid4vp'],
        vp_hash: hash, ledger_verified: true });
      return new Response(receipt, { headers: { 'content-type': 'application/jwt' } });
    });
  });
  afterEach(() => { fetchSpy.mockRestore(); process.env = { ...saved }; });
  function verifier(federated = false) {
    return new (ClearingHouseService as any)({ now: () => now,
      signClientAssertion: async () => sign({ iss: examples.didWeb, aud: examples.httpsBaseUrl, iat: now, exp: now + 60, jti: examples.resourceUuid }),
      resolveTrust: () => ({ homeTenantReference: examples.didWeb, issuer: federated ? examples.subjectCardProviders.humanIndexDid : examples.didWeb,
        audience: examples.didWeb, sourceTenant: { tenantReference: federated ? examples.subjectCardProviders.humanIndexDid : examples.didWeb,
          endpoint: examples.httpsBaseUrl, capabilities: ['verifier'] }, trustedFederatedTenantReferences: [], jwks: { keys: [publicJwk] } }),
    });
  }
  it('accepts the authentic receipt bound to this presentation', async () => {
    await expect(verifier().verifyVpToken(request)).resolves.toMatchObject({ ledgerVerified: true, vpHash: hash });
  });
  it('rejects HTTP success without a signed receipt', async () => {
    fetchSpy.mockResolvedValue(new Response('{}'));
    await expect(verifier().verifyVpToken(request)).rejects.toThrow(/signed|JWT|signature/i);
  });
  it('rejects a receipt reused for a new attempt', async () => {
    const service = verifier(); await service.verifyVpToken(request);
    fetchSpy.mockResolvedValue(new Response(receipt));
    await expect(service.verifyVpToken(request)).rejects.toThrow(/nonce|request/i);
  });
  it('authenticates the backend verification request', async () => {
    await verifier().verifyVpToken(request);
    expect(fetchSpy).toHaveBeenCalledWith(expect.any(URL), expect.objectContaining({ headers: expect.objectContaining({ authorization: expect.stringMatching(/^Bearer /) }) }));
  });
  it('rejects an unrecognized federated verifier before making a request', async () => {
    await expect(verifier(true).verifyVpToken(request)).rejects.toThrow(/trust/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('accepts only a signed equipment receipt for the same unit, action and assignment ID', async () => {
    const owner = examples.subjectCardProviders.humanIndexDid;
    const equipment = { tenantDid: examples.didWeb, tenantVaultId: examples.tenantId, ownerDid: owner };
    const deviceReference = `urn:uuid:${examples.wearableUuid}`;
    const service = new ClearingHouseService({ now: () => now, signClientAssertion: async () => 'signed.index.assertion',
      resolveEquipmentTrust: () => ({ homeTenantReference: examples.didWeb, issuer: owner, audience: examples.didWeb,
        sourceTenant: { tenantReference: owner, endpoint: `${examples.httpsBaseUrl}/_equipment-reservation`, capabilities: ['verifier'] },
        trustedFederatedTenantReferences: [owner], jwks: { keys: [publicJwk] } }) });
    let substituteAssignment = false;
    fetchSpy.mockImplementation(async (_url, init) => {
      const wire = JSON.parse(String(init?.body));
      expect(wire).not.toHaveProperty('subjectDid');
      return new Response(await sign({ iss: owner, aud: examples.didWeb, iat: now, exp: now + 60, jti: examples.resourceUuid,
        nonce: wire.nonce, request_hash: canonicalRequestDigest(wire), operation: wire.operation,
        deviceReference: wire.deviceReference, associationId: substituteAssignment ? examples.wearableUuid : wire.associationId,
        ...(wire.operation === 'status' && { reserved: false }) }));
    });
    const directory = service.equipmentReservations(equipment);
    const assignment = { indexDid: examples.didWeb, associationId: examples.resourceUuid };
    await expect(directory.isReserved(deviceReference)).resolves.toBe(false);
    await expect(directory.reserve(deviceReference, assignment)).resolves.toBeUndefined();
    substituteAssignment = true;
    await expect(directory.release(deviceReference, assignment)).rejects.toThrow(/assignment|authority|receipt/i);
    await expect(directory.reserve(deviceReference, { ...assignment, indexDid: owner })).rejects.toThrow(/index/i);
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it('accepts workforce evidence only from the configured clinic for the same client assertion and presentation', async () => {
    const clinic: string = examples.subjectCardProviders.humanIndexDid;
    const workforce = { tenantDid: examples.didWeb, clinicDid: clinic, actorDid: `${clinic}:employee:${examples.resourceUuid}`,
      clientId: examples.wearableUuid, clientAssertion: 'signed.clinician.assertion', presentation: request.vpToken };
    const service = new ClearingHouseService({ now: () => now,
      signClientAssertion: async () => 'signed.index.assertion',
      resolveWorkforceTrust: () => ({ homeTenantReference: examples.didWeb, issuer: clinic, audience: examples.didWeb,
        sourceTenant: { tenantReference: clinic, endpoint: examples.httpsBaseUrl, capabilities: ['verifier'] },
        trustedFederatedTenantReferences: [clinic], jwks: { keys: [publicJwk] } }),
    });
    let replaceAssertion = false;
    fetchSpy.mockImplementation(async (_url, init) => {
      const wire = JSON.parse(String(init?.body));
      expect(wire).toMatchObject({ client_assertion: workforce.clientAssertion, token_subject: workforce.actorDid, token_issuer: workforce.tenantDid });
      expect(wire).not.toHaveProperty('token_scope');
      return new Response(await sign({ iss: clinic, aud: examples.didWeb, iat: now, exp: now + 30, jti: examples.resourceUuid,
        nonce: wire.nonce, acr: request.acrValues[0], vp_hash: hash, ledger_verified: true,
        token_issuer: workforce.tenantDid, token_subject: workforce.actorDid, client_id: workforce.clientId,
        client_assertion_hash: createHash('sha256').update(replaceAssertion ? 'another.assertion.value' : workforce.clientAssertion).digest('hex'),
        workforce_role: 'doctor' }));
    });
    const verify = (input = workforce) => service.verifyRegisteredWorkforce(input);
    await expect(verify()).resolves.toEqual({ role: 'doctor', expiresAt: now + 30 });
    replaceAssertion = true;
    await expect(verify()).rejects.toThrow(/client_assertion_hash/i);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    await expect(verify({ ...workforce, clinicDid: 'did:web:untrusted.example' })).rejects.toThrow(/clinic/i);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });
});
