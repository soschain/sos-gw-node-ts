// Flow contract: an EHR registered with one custodian authenticates its verification request, receives only a signed RFC 9701 result, and never submits this OAuth exchange through the generic DIDComm job route.
// Over separate local HTTP origins, one custodian routes two indexes' SMART grants to the matching current-state verifier and fails closed for unconfigured or revoked authority.

import express from 'express';
import { createHash, randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { importJWK, jwtVerify } from 'jose';
import { createApiRouter } from '../../../routes/api';
import { invokeExpress } from '../helpers/invokeExpress';
import { FederatedSmartVerificationManager } from '../../../managers/FederatedSmartVerificationManager';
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
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { individualMemberAssurance } from '../../../services/registered-individual-member-authority';

describe('federated SMART token verification API', () => {
  it('verifies human and animal grants through the issuing index from one custodian', async () => {
    const oldEnvironment = process.env;
    process.env = { ...oldEnvironment, NODE_ENV: 'test', CLEARING_HOUSE_MODE: 'remote' };
    const now = Math.floor(Date.now() / 1000);
    const custodian = 'did:web:custodian.example:manufacturer:cds-ES:v1:health-care';
    const human = example.subjectCardProviders.humanIndexDid;
    const animal = example.subjectCardProviders.animalIndexDid;
    const unconfigured = 'did:web:unconfigured.example:index:cds-ES:v1:health-care';
    const ehr = example.wearableUuid;
    const sign = (issuer: string, payload: Record<string, unknown>, header?: Record<string, unknown>) =>
      buildDeterministicSignedJwt({ seed: issuer, purpose: 'federated-introspection-fixture', payload, header });
    const keys = async (issuer: string) => ({ keys: [(await sign(issuer, {})).publicJwk] });
    const digest = (value: string) => createHash('sha256').update(value).digest('hex');
    const servers: Server[] = [];
    const queue = { addJob: jest.fn() } as any;
    async function start(app: ReturnType<typeof express>) {
      const server = createServer(app);
      servers.push(server);
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    }
    const tenants = (did: string, jurisdiction: string) => ({
      tenantExists: async () => true, isTenantOperational: async () => true,
      getTenantJurisdiction: async () => jurisdiction, getDidDocument: async () => ({ id: did }),
    });
    const requests: Array<{ issuer: string; holder?: string; incident?: string; assurance: string }> = [];
    let animalConsentActive = true;
    try {
      async function indexSource(issuer: string, jurisdiction: string, sector: string) {
        const verifier = new TenantPresentationVerificationManager({
          tenants: tenants(issuer, jurisdiction) as any, replay: new ReplayProtectionStoreMem(), now: () => now,
          resolveRequester: async (_recipient, requester) => {
            if (requester !== custodian) throw new Error('Untrusted custodian.');
            return { jwks: await keys(custodian), capabilities: ['verifier'] };
          },
          verifier: { async verifyVpToken(request) {
            requests.push({ issuer, holder: request.authenticatedClientId,
              incident: request.emergencyGrant?.incidentId, assurance: request.acrValues[0] });
            if (request.tokenIssuer !== issuer || (issuer === animal && !animalConsentActive)) {
              throw new Error('This index cannot establish current consent.');
            }
            return { acr: request.acrValues[0], amr: ['openid4vp'], vpHash: digest(request.vpToken), ledgerVerified: true };
          } },
          signResult: async (_vault, payload) => (await sign(issuer, payload)).compactToken,
        });
        const app = express();
        const origin = await start(app);
        app.use(express.json());
        app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, origin,
          undefined, undefined, undefined, undefined, false, undefined, verifier));
        return { homeTenantReference: custodian, issuer, audience: custodian, jwks: await keys(issuer),
          sourceTenant: { tenantReference: issuer, endpoint: `${origin}/index/cds-${jurisdiction}/v1/${sector}/identity/openid/presentation/_verify`,
            capabilities: ['verifier'] }, trustedFederatedTenantReferences: [issuer] };
      }
      const humanTrust = await indexSource(human, 'ES', 'health-care');
      const animalTrust = await indexSource(animal, 'CA-BC', 'animal-care');
      process.env.CLEARING_HOUSE_TENANTS_JSON = JSON.stringify({ [custodian]: {
        ...humanTrust, indexSources: { [human]: humanTrust, [animal]: animalTrust },
      } });
      const clearingHouseService = new ClearingHouseService({ now: () => now, allowLocalTestEndpoint: true,
        signClientAssertion: async ({ tenantDid, audience, requestHash }) =>
          (await sign(tenantDid, { iss: tenantDid, sub: tenantDid, aud: audience, request_hash: requestHash,
            iat: now, exp: now + 60, jti: randomUUID() })).compactToken });
      const custodianKeys = await keys(custodian);
      const manager = new FederatedSmartVerificationManager({
        tenantsManager: tenants(custodian, 'ES') as any, clearingHouseService, now: () => now,
        replayProtectionStore: new ReplayProtectionStoreMem(),
        vaultRepository: { get: async () => ({ status: 'active' }) } as any,
        kmsService: {
          unprotectConfidentialData: async () => ({ clientId: ehr, jwks: await keys(ehr) }),
          getPublicVerificationKey: async () => custodianKeys.keys[0],
          createCompactJws: async (payload: Record<string, unknown>, _kid: string, _vault: string, _purpose: string,
            header: Record<string, unknown>) => (await sign(custodian, payload, header)).compactToken,
        } as any,
        trustedIndexProviderIssuers: () => new Set([human, animal, unconfigured]),
        resolveIssuerDidDocument: async issuer => {
          const [publicKeyJwk] = (await keys(issuer)).keys;
          const id = String(publicKeyJwk.kid);
          return { id: issuer, verificationMethod: [{ id, type: 'JsonWebKey2020', controller: issuer, publicKeyJwk }], assertionMethod: [id] } as any;
        },
      });
      const app = express();
      app.use(express.urlencoded({ extended: false }));
      app.use(createApiRouter(queue, {} as any, {} as any, {} as any, {} as any, {} as any, example.httpsBaseUrl,
        undefined, undefined, undefined, manager));
      const endpoint = `${await start(app)}/manufacturer/cds-ES/v1/health-care/identity/openid/smart/token/_verify`;
      const verificationKey = await importJWK(custodianKeys.keys[0], 'ES384');
      async function introspect(issuer: string, acr: string, emergency = false) {
        const scope = buildScopeSmartCompositionAccess({ subjectDid: `${issuer}:individual:multibase:${example.resourceUuid}`,
          sections: emergency ? ['*'] : [HealthcareCoreSections.VitalSigns.attributeValue] });
        const present = example.resourceUuid;
        const token = (await sign(issuer, { iss: issuer, aud: issuer, sub: `${issuer}:actor:${example.wearableUuid}`, acr, scope,
          client_id: example.organizationScopedResources.scheduleUuid, vp_token: present, vp_hash: digest(present),
          ledger_verified: true, iat: now, exp: now + 60, jti: randomUUID(),
          purpose: emergency ? HealthcareConsentPurposes.EmergencyTreatment : HealthcareConsentPurposes.Treatment,
          ...(emergency ? { emergency: true, emergency_consent_id: example.wearableUuid,
            break_glass_incident_id: example.resourceUuid, break_glass_authorization_id: example.organizationScopedResources.serviceUuid }
            : { consent_ids: [`urn:uuid:${example.organizationScopedResources.serviceUuid}`] }),
        })).compactToken;
        const clientAssertion = (await sign(ehr, { iss: ehr, sub: ehr, aud: endpoint, iat: now, exp: now + 60,
          jti: randomUUID() })).compactToken;
        const response = await fetch(endpoint, { method: 'POST', body: new URLSearchParams({
          token, token_type_hint: 'access_token', client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: clientAssertion,
        }) });
        expect(response.status).toBe(200);
        const { payload } = await jwtVerify(await response.text(), verificationKey, {
          issuer: custodian, audience: ehr, typ: 'token-introspection+jwt', currentDate: new Date(now * 1000),
        });
        const result = payload.token_introspection as Record<string, unknown>;
        if (result.active) expect(result).toMatchObject({ iss: issuer, scope, token_hash: digest(token), exp: now + 60 });
        return result;
      }
      expect((await introspect(human, professionalAssurance)).active).toBe(true);
      expect((await introspect(animal, individualMemberAssurance)).active).toBe(true);
      expect(await introspect(animal, professionalAssurance, true)).toMatchObject({ active: true, break_glass_incident_id: example.resourceUuid });
      expect(requests).toEqual([
        { issuer: human, holder: example.organizationScopedResources.scheduleUuid, assurance: professionalAssurance },
        { issuer: animal, holder: example.organizationScopedResources.scheduleUuid, assurance: individualMemberAssurance },
        { issuer: animal, holder: example.organizationScopedResources.scheduleUuid, assurance: professionalAssurance, incident: example.resourceUuid },
      ]);
      expect(await introspect(unconfigured, professionalAssurance)).toEqual({ active: false });
      expect(requests).toHaveLength(3);
      animalConsentActive = false;
      expect(await introspect(animal, professionalAssurance, true)).toEqual({ active: false });
      expect((await introspect(human, professionalAssurance)).active).toBe(true);
      expect(queue.addJob).not.toHaveBeenCalled();
    } finally {
      process.env = oldEnvironment;
      await Promise.all(servers.map(server => new Promise<void>(resolve => server.close(() => resolve()))));
    }
  });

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
