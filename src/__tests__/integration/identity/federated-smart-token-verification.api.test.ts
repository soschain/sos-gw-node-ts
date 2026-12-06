// Flow contract: an EHR registered with one custodian authenticates its verification request, receives only a signed RFC 9701 result, and never submits this OAuth exchange through the generic DIDComm job route.

import express from 'express';
import { createApiRouter } from '../../../routes/api';
import { invokeExpress } from '../helpers/invokeExpress';
import type { FederatedSmartVerificationManager } from '../../../managers/FederatedSmartVerificationManager';
import { TenantPresentationVerificationManager } from '../../../managers/TenantPresentationVerificationManager';
import { EquipmentReservationManager } from '../../../managers/EquipmentReservationManager';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory, type EquipmentAssignmentRecord,
  type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { ClearingHouseService } from '../../../services/ClearingHouseService';
import { createPatientDeviceAssociationCommands } from '../../../services/PatientDeviceAssociationCommands';
import { buildDeterministicSignedJwt } from '../../utils/deterministic-jwt-fixtures';
import { canonicalRequestDigest, verifyPinnedJwt } from 'antifraud-data-utils-ts/clearing-house';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { EQUIPMENT_RESERVATION_REQUEST_EXAMPLE as reservation } from '../../../api-examples/patient-device-association.examples';

describe('federated SMART token verification API', () => {
  it('serializes two signed index requests at the equipment owner and only releases the winning reservation', async () => {
    const owner = 'did:web:owner.example:clinic:cds-ES:v1:health-care';
    const path = '/clinic/cds-ES/v1/health-care/organization/org.hl7.fhir.api/DeviceUseStatement/_equipment-reservation';
    const audience = `https://owner.example${path}`;
    const human = reservation.tenant_did;
    const animal = example.subjectCardProviders.animalIndexDid;
    const now = Math.floor(Date.now() / 1000);
    let sequence = 0;
    const signFor = (did: string, payload: Record<string, unknown>) => buildDeterministicSignedJwt({ seed: did, purpose: 'equipment-reservation', payload });
    const signResult = async (_vault: string, payload: Record<string, unknown>) => (await signFor(owner, payload)).compactToken;
    const verifier = new TenantPresentationVerificationManager({
      tenants: { tenantExists: async () => true, isTenantOperational: async () => true, getTenantJurisdiction: async () => 'ES',
        getDidDocument: async () => ({ id: owner }) } as any,
      verifier: { verifyVpToken: jest.fn() }, replay: new ReplayProtectionStoreMem(), now: () => now,
      resolveRequester: async (_receiver, requester) => ({ capabilities: ['verifier'], jwks: { keys: [(await signFor(requester, {})).publicJwk] } }),
      signResult,
    });
    let records: readonly EquipmentAssignmentRecord[] = [];
    const equipment = new EquipmentReservationManager({
      authenticate: input => verifier.authenticateBackendRequest(input), signResult,
      allowsReservation: (recipient, requester, reference) => recipient === owner && (requester === human || requester === animal)
        && reference === reservation.deviceReference,
      resolveDirectory: async () => new EquipmentAssignmentDirectory({ read: async () => records,
        transact: async (_reference, update) => { records = update(records); } }),
    });
    const queue = { addJob: jest.fn() } as any;
    const app = express();
    app.use(express.json());
    app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, 'https://owner.example',
      undefined, undefined, undefined, undefined, false, undefined, verifier, [], undefined, undefined, equipment));
    const call = async (did: string, operation: string, associationId?: string, alterBody = false) => {
      const body = { nonce: reservation.nonce, tenant_did: did, operation, deviceReference: reservation.deviceReference,
        ...(associationId && { associationId }) };
      const assertion = await signFor(did, { iss: did, sub: did, aud: audience, iat: now, exp: now + 60,
        jti: `${example.resourceUuid}-${++sequence}`, request_hash: canonicalRequestDigest(body) });
      return invokeExpress(app, { method: 'POST', url: path, headers: { host: 'owner.example', 'content-type': 'application/json',
        authorization: `Bearer ${assertion.compactToken}` }, body: alterBody ? { ...body, nonce: 'changed' } : body });
    };
    const assignments = [{ did: human, id: reservation.associationId }, { did: animal, id: example.organizationScopedResources.scheduleUuid }];
    const results = await Promise.all(assignments.map(({ did, id }) => call(did, 'reserve', id)));
    expect(results.map(result => result.status).sort()).toEqual([200, 409]);
    const winner = results.findIndex(result => result.status === 200);
    const { did, id } = assignments[winner];
    const receipt = await verifyPinnedJwt(results[winner].text, { keys: [(await signFor(owner, {})).publicJwk] }, owner, now, { audience: did });
    expect(receipt).toMatchObject({ operation: 'reserve', associationId: id, deviceReference: reservation.deviceReference });
    expect((await call(did, 'reserve', id)).status).toBe(200);
    const ownerKey = { keys: [(await signFor(owner, {})).publicJwk] };
    const reserved = async () => (await verifyPinnedJwt((await call(did, 'status')).text, ownerKey, owner, now, { audience: did })).reserved;
    await expect(reserved()).resolves.toBe(true);
    expect((await call(assignments[1 - winner].did, 'release', id)).status).toBe(403);
    expect((await call(did, 'release', id, true)).status).toBe(403);
    expect((await call('did:web:unlisted.example', 'status')).status).toBe(403);
    expect((await call(did, 'release', id)).status).toBe(200);
    await expect(reserved()).resolves.toBe(false);
    expect((await call(did, 'release', id)).status).toBe(200);
    expect((await call(did, 'reserve', id)).status).toBe(409);
    const other = assignments[1 - winner];
    expect((await call(other.did, 'reserve', other.id)).status).toBe(200);
    expect((await call(other.did, 'release', other.id)).status).toBe(200);

    let dropReply = 'reserve';
    const fetch = jest.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      expect(String(url)).toBe(audience);
      const body = JSON.parse(String(init?.body));
      const headers = new Headers(init?.headers);
      const response = await invokeExpress(app, { method: 'POST', url: path, headers: { host: 'owner.example',
        'content-type': 'application/json', authorization: headers.get('authorization')! }, body });
      if (response.status === 200 && body.operation === dropReply) {
        dropReply = '';
        throw new Error('The owner committed before the response was lost.');
      }
      return new Response(response.text, { status: response.status });
    });
    try {
      const client = new ClearingHouseService({ now: () => now,
        resolveEquipmentTrust: () => ({ homeTenantReference: did, issuer: owner, audience: did, jwks: ownerKey,
          sourceTenant: { tenantReference: owner, endpoint: audience, capabilities: ['verifier'] }, trustedFederatedTenantReferences: [owner] }),
        signClientAssertion: async ({ tenantDid, audience, requestHash }) => (await signFor(tenantDid, {
          iss: tenantDid, sub: tenantDid, aud: audience, iat: now, exp: now + 60, jti: `${example.resourceUuid}-${++sequence}`, request_hash: requestHash,
        })).compactToken,
      });
      const authority = client.equipmentReservations({ tenantDid: did, tenantVaultId: example.tenantId, ownerDid: owner });
      const target = { kind: 'person', reference: example.subjectCardProviders.humanIndexDid } as const;
      let links: readonly PatientDeviceAssociation[] = [];
      const patientDirectory = new PatientDeviceAssociationDirectory({ read: async () => links, findActive: async () => links,
        transact: async (_reference, update) => { const change = update(links); links = change.state; return change.result; } });
      const commands = createPatientDeviceAssociationCommands({
        authorize: async ({ bearer: _bearer, ...input }) => ({ ...input, issuer: did, vaultId: example.tenantId, target,
          actorDid: `${owner}:employee:${example.resourceUuid}`, clientId: example.wearableUuid, professionalOrganizationDid: owner,
          organizationEquipmentOnly: true, remoteWorkforce: true }),
        selectDirectory: async () => patientDirectory,
        listDevices: async () => [{ reference: reservation.deviceReference, ownerOrganizationDid: owner }],
        resolveEquipmentReservations: async () => authority,
      });
      const patientRequest = { tenantId: example.tenantId, sector: 'health-care', jurisdiction: 'ES', bearer: 'test-grant', subjectDid: target.reference };
      const intent = { id: example.organizationScopedResources.serviceUuid, deviceReference: reservation.deviceReference };
      await expect(commands.associate(patientRequest, intent)).rejects.toThrow(/receipt/u);
      expect(links).toEqual([]);
      await expect(authority.isReserved(intent.deviceReference)).resolves.toBe(true);
      await expect(commands.associate(patientRequest, intent)).resolves.toMatchObject({ id: intent.id });
      expect(links).toHaveLength(1);
      dropReply = 'release';
      await expect(commands.disassociate(patientRequest, intent)).rejects.toThrow(/receipt/u);
      expect(links[0].effectiveUntil).toBeDefined();
      expect((await call(other.did, 'reserve', example.wearableUuid)).status).toBe(200);
      await expect(commands.disassociate(patientRequest, intent)).resolves.toMatchObject({ id: intent.id });
      expect(records.at(-1)).toEqual({ indexDid: other.did, associationId: example.wearableUuid });
    } finally {
      fetch.mockRestore();
    }
    expect(queue.addJob).not.toHaveBeenCalled();
  });

  it('passes the routed jurisdiction and signed request to the tenant presentation verifier', async () => {
    const verify = jest.fn().mockResolvedValue('header.payload.signature');
    const verifier = { verify } as unknown as TenantPresentationVerificationManager;
    const queue = { addJob: jest.fn() } as any;
    const app = express();
    app.use(express.json());
    app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, 'https://custodian.example',
      undefined, undefined, undefined, undefined, false, undefined, verifier));
    const url = '/hospital/cds-CA-BC/v1/health-care/identity/openid/presentation/_verify';
    const body = { nonce: 'signed-request-nonce' };
    const response = await invokeExpress(app, { method: 'POST', url, body,
      headers: { host: 'custodian.example', 'content-type': 'application/json', authorization: 'Bearer backend.assertion.signature' } });
    expect(response.status).toBe(200);
    expect(verify).toHaveBeenCalledWith(expect.objectContaining({ tenantId: 'hospital', jurisdiction: 'CA-BC',
      sector: 'health-care', assertion: 'backend.assertion.signature', body }));
    expect(queue.addJob).not.toHaveBeenCalled();
  });

  it('passes the standard form fields to the custodian verifier and returns its signed JWT', async () => {
    const compactResponse = 'header.payload.signature';
    const verifier = {
      verify: jest.fn().mockResolvedValue({ active: true, compactResponse }),
    } as unknown as jest.Mocked<FederatedSmartVerificationManager>;
    const queueAdapter = { addJob: jest.fn() } as any;
    const tenantRegistry = {
      tenantExists: jest.fn(),
      findTenantVaultIdByIdentifierValue: jest.fn(),
    } as any;
    const app = express();
    app.use(express.urlencoded({ extended: true }));
    app.use(createApiRouter(
      queueAdapter,
      tenantRegistry,
      {} as any,
      {} as any,
      {} as any,
      {} as any,
      'https://custodian.example',
      undefined,
      undefined,
      undefined,
      verifier,
    ));

    const url = '/hospital/cds-ES/v1/health-care/identity/openid/smart/token/_verify';
    const response = await invokeExpress(app, {
      method: 'POST',
      url,
      headers: {
        host: 'custodian.example',
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/token-introspection+jwt',
      },
      body: {
        token: 'foreign.index.token',
        token_type_hint: 'access_token',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: 'ehr.client.assertion',
      },
    });

    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('application/token-introspection+jwt');
    expect(response.text).toBe(compactResponse);
    expect(verifier.verify).toHaveBeenCalledWith({
      tenantId: 'hospital',
      jurisdiction: 'ES',
      sector: 'health-care',
      token: 'foreign.index.token',
      tokenTypeHint: 'access_token',
      clientAssertionType: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      clientAssertion: 'ehr.client.assertion',
      requestUrl: `http://custodian.example${url}`,
    });
    expect(queueAdapter.addJob).not.toHaveBeenCalled();
  });
});
