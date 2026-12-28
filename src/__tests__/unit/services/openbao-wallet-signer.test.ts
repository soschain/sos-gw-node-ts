// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { createOpenBaoWalletSigner } from '../../../services/openbao-wallet-signer';

it('uses the pinned issuer key and exact version, and refuses a different tenant or signing key', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const transport = jest.spyOn(globalThis, 'fetch').mockImplementation(async (_, request) => {
    const { input, key_version } = JSON.parse(String(request?.body));
    expect(key_version).toBe(1);
    return Response.json({ data: { signature: 'vault:v1:' + sign(null, Buffer.from(input, 'base64'), privateKey).toString('base64') } });
  });
  try {
    const tenant = { tenantVaultId: e.tenantId, tenantDid: 'did:example:' + e.tenantId, credentialSigningAlgorithm: 'ML-DSA-65' as const };
    const signer = createOpenBaoWalletSigner({
      origin: 'https://signer.example.invalid', mount: 'sos-test', keyName: e.tenantId, keyVersion: 1,
      ...tenant, keyId: e.resourceUuid, publicJwk: publicKey.export({ format: 'jwk' }),
    }, async () => e.resourceUuid);
    await expect(signer.sign({ ...tenant, tenantDid: tenant.tenantDid + '-other' }, 'e30', { typ: 'dc+sd-jwt' })).rejects.toThrow();
    expect(transport).not.toHaveBeenCalled();
    const result = await signer.sign(tenant, 'e30', { typ: 'dc+sd-jwt' });
    const [header, payload, signature] = result.split('.');
    expect(JSON.parse(Buffer.from(header, 'base64url').toString())).toEqual({
      typ: 'dc+sd-jwt', alg: 'ML-DSA-65', kid: e.resourceUuid,
    });
    expect(verify(null, Buffer.from(header + '.' + payload), publicKey, Buffer.from(signature, 'base64url'))).toBe(true);
    transport.mockImplementationOnce(async () => Response.json({ data: { signature: 'vault:v2:' + signature } }));
    await expect(signer.sign(tenant, 'e30', {})).rejects.toThrow();
    transport.mockImplementationOnce(async () => Response.json({
      data: { signature: 'vault:v1:' + sign(null, Buffer.from('different message'), privateKey).toString('base64') },
    }));
    await expect(signer.sign(tenant, 'e30', {})).rejects.toThrow();
  } finally {
    transport.mockRestore();
  }
});
