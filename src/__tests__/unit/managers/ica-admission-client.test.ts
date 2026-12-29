// Flow contract: each Gateway network requests only its own ICA evidence for the signed application and immutable PDF reference without forwarding the credential or personal claims.
import { createHash } from 'node:crypto';
import { describe, expect, it, jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { createIcaAdmissionClient } from '../../../managers/hosting/ica-admission-client';

const config = {
  HOST_ADMISSION_ICA_URL: 'https://ica.example.test/organization-verifications',
  HOST_ADMISSION_ICA_TOKEN: 'example-ica-token',
};
const scope = {
  hostDid: 'did:web:gateway.example.test',
  network: 'test-network', sector: 'health-tech',
  controllerDid: 'did:web:example.test:controller',
  claims: {
    [SchemaOrgOrganizationClaim.IdentifierValue]: 'VATES-B00000001',
    [SchemaOrgOrganizationClaim.IdentifierType]: 'TAX',
    [SchemaOrgOrganizationClaim.AddressCountry]: 'ES',
    [SchemaOrgOrganizationClaim.AddressRegion]: 'ES-MD',
  },
  applicationProof: { applicationId: 'case-1', pdfSha256: 'a'.repeat(64) },
};
const evidence = {
  admissionBinding: { hostDid: scope.hostDid, applicationId: 'case-1' },
  network: 'test-network', sector: 'health-tech', jurisdiction: 'ES-MD',
  actorReference: scope.controllerDid,
  proof: { submittedReference: `urn:sha256:${'a'.repeat(64)}`, reference: 'urn:example:verified-proof' },
  checks: ['legal-identifier-match', 'official-registry-active'],
};

describe('ICA admission client', () => {
  it('uses the signed application and organization jurisdiction to request verification', async () => {
    const transport = jest.fn<typeof fetch>(async () => Response.json(evidence));
    const verify = createIcaAdmissionClient(config, transport)!;
    await expect(verify(scope)).resolves.toEqual(evidence);
    const [url, options] = transport.mock.calls[0];
    expect(String(url)).toBe(config.HOST_ADMISSION_ICA_URL);
    expect(options).toMatchObject({
      redirect: 'error', headers: {
        authorization: 'Bearer example-ica-token',
        'x-admission-actor': scope.controllerDid,
        'x-admission-application-id': 'case-1',
      },
    });
    expect(JSON.parse(String(options?.body))).toEqual({
      network: 'test-network', sector: 'health-tech', jurisdiction: 'ES-MD',
      identifier: { scheme: 'NIF', value: 'VATES-B00000001' }, proofReference: `urn:sha256:${'a'.repeat(64)}`,
    });
  });

  it('binds Local Network requests and responses to the configured Gateway network', async () => {
    const thumbprint = (name: string) => `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${createHash('sha256').update(name).digest('base64url')}`;
    const controllerKeyThumbprint = thumbprint('controller fixture');
    const localScope = { ...scope, network: 'local-network', controllerKeyThumbprint };
    const localEvidence = { ...evidence, network: 'local-network', admissionBinding: { ...evidence.admissionBinding, controllerKeyThumbprint } };
    const wrongKey = { ...localEvidence, admissionBinding: { ...localEvidence.admissionBinding, controllerKeyThumbprint: thumbprint('other actor') } };
    const transport = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json(evidence))
      .mockResolvedValueOnce(Response.json(wrongKey))
      .mockResolvedValueOnce(Response.json(localEvidence));
    const verify = createIcaAdmissionClient({ ...config, NETWORK_MODE: 'local-network' }, transport)!;
    await expect(verify(scope)).resolves.toBeUndefined();
    const noKey = { ...localScope, controllerKeyThumbprint: undefined };
    await expect(verify(noKey)).resolves.toBeUndefined();
    expect(transport).not.toHaveBeenCalled();
    await expect(verify(localScope)).resolves.toBeUndefined();
    await expect(verify(localScope)).resolves.toBeUndefined();
    await expect(verify(localScope)).resolves.toEqual(localEvidence);
    expect(transport).toHaveBeenCalledTimes(3);
    const [, options] = transport.mock.calls[0];
    expect(options?.headers).toMatchObject({ 'x-admission-controller-key': controllerKeyThumbprint });
    expect(JSON.parse(String(options?.body))).toEqual({
      network: 'local-network', sector: 'health-tech', jurisdiction: 'ES-MD',
      identifier: { scheme: 'NIF', value: 'VATES-B00000001' }, proofReference: `urn:sha256:${'a'.repeat(64)}`,
    });
  });

  it('does not forward Local Network requests from Test Network or admission requests from production', async () => {
    const transport = jest.fn<typeof fetch>();
    const verifyTestNetwork = createIcaAdmissionClient({ ...config, NETWORK_MODE: 'test-network' }, transport)!;
    const verifyProduction = createIcaAdmissionClient({ ...config, NETWORK_MODE: 'network' }, transport)!;
    await expect(verifyTestNetwork({ ...scope, network: 'local-network' })).resolves.toBeUndefined();
    await expect(verifyProduction(scope)).resolves.toBeUndefined();
    expect(transport).not.toHaveBeenCalled();
  });

  it('uses explicit synthetic ICA evidence only in the local Demo runtime over loopback HTTPS', async () => {
    const local = { ...config, NODE_ENV: 'development', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test',
      SECURITY_MODE: 'demo', HOST_ADMISSION_ICA_URL: 'https://127.0.0.1:3210/organization-verifications' };
    const request = { ...scope, network: 'test' };
    const localEvidence = { ...evidence, network: 'test' };
    const transport = jest.fn<typeof fetch>(async () => Response.json(localEvidence));
    await expect(createIcaAdmissionClient(local, transport)!(request)).resolves.toEqual(localEvidence);
    await expect(createIcaAdmissionClient({ ...local, NODE_ENV: 'production' }, transport)!(request)).resolves.toBeUndefined();
    await expect(createIcaAdmissionClient({ ...local, SECURITY_MODE: 'strict' }, transport)!(request)).resolves.toBeUndefined();
    await expect(createIcaAdmissionClient({ ...local, HOST_ADMISSION_ICA_URL: config.HOST_ADMISSION_ICA_URL }, transport)!(request)).resolves.toBeUndefined();
    await expect(createIcaAdmissionClient(local, transport)!(scope)).resolves.toBeUndefined();
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('withholds checks from a response for another signer or submitted proof', async () => {
    const transport = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ ...evidence, actorReference: 'did:web:example.test:other-controller' }))
      .mockResolvedValueOnce(Response.json({ ...evidence, proof: { ...evidence.proof, submittedReference: `urn:sha256:${'b'.repeat(64)}` } }));
    const verify = createIcaAdmissionClient(config, transport)!;
    await expect(verify(scope)).resolves.toBeUndefined();
    await expect(verify(scope)).resolves.toBeUndefined();
  });

  it('leaves the application in review on an outage, wrong scope or missing signed proof', async () => {
    const transport = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(Response.json({ ...evidence, admissionBinding: { ...evidence.admissionBinding, applicationId: 'other' } }));
    const verify = createIcaAdmissionClient(config, transport)!;
    await expect(verify({ ...scope, applicationProof: undefined })).resolves.toBeUndefined();
    await expect(verify({ ...scope, network: 'network' })).resolves.toBeUndefined();
    expect(transport).not.toHaveBeenCalled();
    await expect(verify(scope)).resolves.toBeUndefined();
    await expect(verify(scope)).resolves.toBeUndefined();
  });
});
