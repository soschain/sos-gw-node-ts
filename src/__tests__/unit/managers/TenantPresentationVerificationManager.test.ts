// Flow contract: authenticate an explicitly trusted tenant backend, bind its signed assertion to the exact request and endpoint, reject replay, then return the original authorization context with a tenant-signed current-state result.
import canonicalize from 'canonicalize';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { decodeJwt } from 'jose';
import { buildDeterministicSignedJwt } from '../../utils/deterministic-jwt-fixtures';
import { TenantPresentationVerificationManager } from '../../../managers/TenantPresentationVerificationManager';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { ClearingHouseService } from '../../../services/ClearingHouseService';

describe('authenticated tenant presentation verifier', () => {
  const now = Math.floor(Date.now() / 1000);
  const requester = 'did:web:requester.example';
  const recipient = 'did:web:verifier.example';
  const url = 'https://verifier.example/hospital/cds-ES/v1/health-care/identity/openid/presentation/_verify';
  const body = { nonce: 'verification-request-nonce', tenant_did: requester, vp_token: 'original.professional.presentation', acr_values: ['employee'], token_scope: 'original-scope' };
  async function fixture(overrides: Record<string, unknown> = {}, requestBody: Record<string, unknown> = body) {
    const assertion = await buildDeterministicSignedJwt({ seed: requester, purpose: 'backend-verifier-request', payload: {
      iss: requester, sub: requester, aud: url, iat: now, exp: now + 60, jti: 'request-1',
      request_hash: createHash('sha256').update(canonicalize(requestBody)!).digest('hex'), ...overrides,
    } });
    const verifier = { verifyVpToken: jest.fn().mockResolvedValue({ acr: 'employee', amr: ['vc'], vpHash: createHash('sha256').update(body.vp_token).digest('hex'), ledgerVerified: true }) };
    let operational = true;
    const manager = new TenantPresentationVerificationManager({
      tenants: { tenantExists: async () => true, isTenantOperational: async () => operational,
        getTenantJurisdiction: async () => 'ES', getDidDocument: async () => ({ id: recipient }) } as any,
      verifier, replay: new ReplayProtectionStoreMem(), now: () => now,
      resolveRequester: async (tenant, caller) => {
        if (tenant !== recipient || caller !== requester) throw new Error('Requester is not trusted.');
        return { jwks: { keys: [assertion.publicJwk] }, capabilities: ['verifier'] };
      },
      signResult: async (_vault, payload) => (await buildDeterministicSignedJwt({ seed: recipient, purpose: 'backend-verifier-result', payload })).compactToken,
    });
    return { manager, verifier, disable: () => { operational = false; }, input: { tenantId: 'hospital', jurisdiction: 'ES',
      sector: 'health-care', requestUrl: url, assertion: assertion.compactToken, body: requestBody } };
  }
  it('authenticates and binds the caller before performing current-state verification', async () => {
    const f = await fixture();
    const payload = decodeJwt(await f.manager.verify(f.input));
    expect(payload).toMatchObject({ iss: recipient, aud: requester, ledger_verified: true, token_scope: body.token_scope });
    expect(f.verifier.verifyVpToken).toHaveBeenCalledWith(expect.objectContaining({ tenantDid: recipient, vpToken: body.vp_token }));
  });
  it('rejects a disabled tenant before any presentation verification', async () => { const f = await fixture(); f.disable(); await expect(f.manager.verify(f.input)).rejects.toThrow(/active|disabled/i); expect(f.verifier.verifyVpToken).not.toHaveBeenCalled(); });
  it('rejects the wrong jurisdiction before checking the presentation', async () => {
    const f = await fixture();
    const wrongRoute = { ...f.input, jurisdiction: 'CA' };
    await expect(f.manager.verify(wrongRoute)).rejects.toThrow(/jurisdiction/i);
    expect(f.verifier.verifyVpToken).not.toHaveBeenCalled();
  });
  it('rejects a replay before running the verifier again', async () => {
    const f = await fixture(); await f.manager.verify(f.input);
    await expect(f.manager.verify(f.input)).rejects.toThrow(/replay/i);
    expect(f.verifier.verifyVpToken).toHaveBeenCalledTimes(1);
  });
  it.each([{ aud: 'https://other.example' }, { exp: now - 1 }, { sub: recipient }, { request_hash: 'tampered' }])('rejects invalid backend evidence %j', async overrides => {
    const f = await fixture(overrides); await expect(f.manager.verify(f.input)).rejects.toThrow();
    expect(f.verifier.verifyVpToken).not.toHaveBeenCalled();
  });
  it('rejects a body changed after signing', async () => {
    const f = await fixture(); await expect(f.manager.verify({ ...f.input, body: { ...body, token_scope: 'broader' } })).rejects.toThrow(/hash|request/i);
    expect(f.verifier.verifyVpToken).not.toHaveBeenCalled();
  });
  it('does not sign a positive result when current-state verification is denied', async () => {
    const f = await fixture(); f.verifier.verifyVpToken.mockRejectedValue(new Error('Credential revoked.'));
    await expect(f.manager.verify(f.input)).rejects.toThrow(/revoked/i);
  });
  it('passes the signed emergency incident and consent to the verifier and binds both in the receipt', async () => {
    const emergency = { break_glass_incident_id: example.resourceUuid, emergency_consent_id: example.wearableUuid };
    const f = await fixture({}, { ...body, ...emergency });
    expect(decodeJwt(await f.manager.verify(f.input))).toMatchObject(emergency);
    expect(f.verifier.verifyVpToken).toHaveBeenCalledWith(expect.objectContaining({
      emergencyGrant: { incidentId: example.resourceUuid, consentId: example.wearableUuid },
    }));
    const incomplete = await fixture({}, { ...body, break_glass_incident_id: example.resourceUuid });
    await expect(incomplete.manager.verify(incomplete.input)).rejects.toThrow(/emergency/i);
    expect(incomplete.verifier.verifyVpToken).not.toHaveBeenCalled();
  });

  it('verifies the emergency binding over HTTP and rejects a receipt signed for a different incident', async () => {
    const priorMode = process.env.CLEARING_HOUSE_MODE;
    process.env.CLEARING_HOUSE_MODE = 'remote';
    const f = await fixture();
    const receipt = (payload: Record<string, unknown>) => buildDeterministicSignedJwt({
      seed: recipient, purpose: 'backend-verifier-result', payload,
    });
    let alterIncident = false;
    let endpoint: string;
    const server = createServer(async (req, res) => {
      try {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const compact = await f.manager.verify({ ...f.input, requestUrl: endpoint,
          assertion: String(req.headers.authorization).slice(7), body: JSON.parse(Buffer.concat(chunks).toString()) });
        const result = alterIncident ? (await receipt({ ...decodeJwt(compact), break_glass_incident_id: example.wearableUuid })).compactToken : compact;
        res.writeHead(200, { 'content-type': 'application/jwt' }).end(result);
      } catch {
        res.writeHead(403).end();
      }
    });
    try {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      endpoint = `http://127.0.0.1:${(server.address() as AddressInfo).port}/identity/openid/presentation/_verify`;
      const { publicJwk } = await receipt({});
      let sequence = 0;
      const service = new ClearingHouseService({
        now: () => now, allowLocalTestEndpoint: true,
        resolveTrust: tenant => ({ homeTenantReference: tenant, sourceTenant: { tenantReference: recipient, endpoint, capabilities: ['verifier'] },
          issuer: recipient, audience: requester, trustedFederatedTenantReferences: [recipient], jwks: { keys: [publicJwk] } }),
        signClientAssertion: async ({ tenantDid, audience, requestHash }) => (await buildDeterministicSignedJwt({ seed: requester,
          purpose: 'backend-verifier-request', payload: { iss: tenantDid, sub: tenantDid, aud: audience, iat: now, exp: now + 60,
            jti: `${example.resourceUuid}-${++sequence}`, request_hash: requestHash } })).compactToken,
      });
      const request = { tenantDid: requester, vpToken: body.vp_token, acrValues: body.acr_values,
        tokenScope: body.token_scope, emergencyGrant: { incidentId: example.resourceUuid, consentId: example.wearableUuid } };
      await expect(service.verifyVpToken(request)).resolves.toMatchObject({ ledgerVerified: true });
      alterIncident = true;
      await expect(service.verifyVpToken(request)).rejects.toThrow(/break_glass_incident_id/i);
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
      if (priorMode === undefined) delete process.env.CLEARING_HOUSE_MODE;
      else process.env.CLEARING_HOUSE_MODE = priorMode;
    }
  });
});
