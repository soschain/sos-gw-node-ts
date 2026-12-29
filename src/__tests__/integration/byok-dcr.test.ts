// Flow contract: local BYOK onboarding and employee alternate-name self-service use real KEM/AES and ML-DSA messages with the local Demo account verifier.
// Journey: (1) verify bootstrap JWS and accept Offer and Order, (2) resume a legacy controller exchange thread through the canonical host poll and register its device, (3) acquire a seat and issue a licensed employee invitation through the host identity route, (4) exchange the employee code and register a different device through canonical host routes, (5) PATCH the employee alternate name, (6) GET it in a fresh encrypted request and verify the employee identity record is untouched, (7) revoke the exact employee device.
// Authorization: a DCR key and verified account bearer must represent the employee. An explicit different employee id and identity claim edits are rejected. Persistence: DCR binds the exact employee, GET returns the saved alternate name, and revocation keeps the seat and the controller's active device.
// src/__tests__/integration/end-to-end-flow.test.ts
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
import { GatewayRequestEntryTypes } from 'sos-data-utils-ts/gateway-response-contract';
import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';
import { HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { buildUnsignedJwt } from 'sos-data-utils-ts/jwt';
import { buildLicenseIssueEntry, buildLicensePurchaseEntry } from 'sos-data-utils-ts/license-commercial-contract';
import { EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE } from 'sos-data-utils-ts/gateway-flow-examples';

process.env.DEV_SEED = 'true';
process.env.NODE_ENV = 'test';
process.env.DB_PROVIDER = 'mem';
process.env.STORAGE_PROVIDER = 'mem';
process.env.QUEUE_PROVIDER = 'mem';
process.env.SECURITY_MODE = 'demo';
process.env.NETWORK_MODE='test';
process.env.DEPLOYMENT_ENV='local';
process.env.AUTH_TOKEN_VERIFIER='demo';
process.env.ALLOWED_SECTORS = 'health-care,test';
process.env.HOST_EXTERNAL_DOMAIN = 'provider.com';

import { jest } from '@jest/globals';
import type * as express from 'express';
import type { Server } from 'http';
import type { MldsaPrivateJwk, MlkemPrivateJwk, MlkemPublicJwk } from 'antifraud-data-utils-ts/cryptography';
import type { QueueAdapter } from '../../adapters/queue';
import type { IKmsService } from '../../gdc-backend-utils-node/models/IKmsService';
import type { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import type { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { DeviceBindingStatuses, type DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { IdentityAuthActions, IdentityAuthRequestFields } from 'sos-data-utils-ts/identity-auth-wire-contract';
import type { IVaultRepository } from '../../database/repositories/vault/vault.repository';
import { startServer } from '../../server';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { Content } from "antifraud-data-utils-ts/cryptography";
import { QueueAdapterMem } from '../../adapters/queue-mem';
import { testPayloadCreateTenant1, testTenant1Data } from '../data/end-to-end.data';
import { testTenant1AlternateName, testTenant1VaultId } from '../data/organization.data';
import { SchemaOrgIndividualProductClaim, SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { createHash,randomUUID } from 'crypto';
import { invokeExpress } from './helpers/invokeExpress';
import { getEnvSectionId } from '../../utils/section-env';

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('End-to-End API Flow (BYOK Onboarding)', () => {
  let app: express.Express;
  let server: Server | undefined;
  let queueAdapter: QueueAdapter;
  let addJobSpy: ReturnType<typeof jest.spyOn>;
  let cryptoService: InstanceType<typeof CryptographyService>;
  let hostEncryptionKey: MlkemPublicJwk;
  let externalSigner: MldsaPrivateJwk;
  let externalEncrypter: MlkemPrivateJwk;
  let kmsService: IKmsService;
  let tenantManager: TenantsCacheManager;
  let controllerActivationCode: string;
  let vaultRepository: IVaultRepository;

  async function decryptProviderResponse(
    packed: string,
    providerVaultId: string,
    encrypter = externalEncrypter,
  ): Promise<IDecodedDidcommPayload> {
    const {decryptedBytes,protectedHeader}=await cryptoService.decryptJwe(packed,encrypter);
    expect(protectedHeader).toMatchObject({cty:'JWS'});
    const compact=Content.bytesToStringUTF8(decryptedBytes);
    const pinned=await kmsService.getPublicVerificationKey(providerVaultId,undefined,'comm_sig');
    if(!pinned)throw new Error('Trusted provider communication signing key unavailable');
    const header=Content.base64UrlSafeToJSON(compact.split('.')[0]!);
    expect(header).toMatchObject({kid:pinned.kid,alg:'alg' in pinned?pinned.alg:undefined});
    expect(await cryptoService.verifyJws(compact,pinned)).toBe(true);
    return Content.base64UrlSafeToJSON(compact.split('.')[1]!) as IDecodedDidcommPayload;
  }


  beforeAll(async () => {
    // Start the server, which will use the mocked config and generate deterministic keys
    const serverInstance = await startServer({ listen: false });
    app = serverInstance.app;
    server = serverInstance.server;
    queueAdapter = serverInstance.queueAdapter;
    kmsService = serverInstance.kmsService!;
    tenantManager = serverInstance.tenantManager;
    vaultRepository = serverInstance.vaultRepository;
    cryptoService = serverInstance.cryptographyService;


    // Get the public key directly from the running server's KmsService.
    // This ensures the client and server are using the exact same keys.
    const hostJwkSet = await kmsService.getHostPublicJwkSet();
    hostEncryptionKey = hostJwkSet.keys.find(key => key.kty === 'OKP') as MlkemPublicJwk;
    if (!hostEncryptionKey) {
      throw new Error('Test setup failed: Could not find host encryption key (OKP) in JWKSet.');
    }
    await tenantManager.loadHost();

    // Generate deterministic keys for the "external client" (the future tenant admin)
    // This makes the test reproducible without relying on static key files.
    const externalClientSeed = 'byok-test-client-seed';
    const dsaSeed = createHash('sha256').update(externalClientSeed + '-dsa').digest().subarray(0, 32);
    const kemSeed = createHash('sha512').update(externalClientSeed + '-kem').digest().subarray(0, 64);
    
    const signerKeyPair = await cryptoService.generateKeyPairMlDsa(dsaSeed);
    const encrypterKeyPair = await cryptoService.generateKeyPairMlKem(kemSeed);

    externalSigner = { ...signerKeyPair.publicJWKey, privBytes: signerKeyPair.secretKeyBytes };
    externalEncrypter = { ...encrypterKeyPair.publicJWKey, dBytes: encrypterKeyPair.secretKeyBytes };
  });

  beforeEach(() => {
    jest.clearAllMocks();
    addJobSpy = jest.spyOn(queueAdapter, 'addJob');
  });

  afterAll(async () => {
    if (addJobSpy) {
      addJobSpy.mockRestore();
    }
    if (queueAdapter instanceof QueueAdapterMem) {
      (queueAdapter as InstanceType<typeof QueueAdapterMem>).stop();
    }
    const serverToClose = server;
    if (serverToClose) {
      await new Promise<void>((resolve, reject) => {
        serverToClose.close((err: any) => {
          if (err) {
            return reject(err);
          }
          resolve();
        });
      });
    }
  });

  it('completes encrypted BYOK onboarding and a registered employee alternate-name round trip', async () => {
    // This part tests the "Bring-Your-Own-Key" (BYOK) scenario.
    // During the very first "organization creation" request, the client's DID (`iss`)
    // is not yet registered in the system. To establish trust, the client MUST
    // embed their public keys (JWKs) directly into the JWS and JWE protected headers.
    // The server will then associate these keys with the new admin employee being created.
    const orgCreationPayload={...structuredClone(testPayloadCreateTenant1),jti:randomUUID()};
    const thid = orgCreationPayload.thid;

    const jwsProtectedHeader = {
      alg: externalSigner.alg,
      kid: externalSigner.kid,
      skid: externalEncrypter.kid,
      jwk: { // Public part of the signer key
        alg: externalSigner.alg,
        kid: externalSigner.kid,
        kty: externalSigner.kty,
        pub: externalSigner.pub,
      },
    };
    const jwsCompactParts = await cryptoService.signDataJws(
      orgCreationPayload,
      jwsProtectedHeader,
      externalSigner.privBytes,
    );
    const compactJws = `${jwsCompactParts.protected}.${jwsCompactParts.payload}.${jwsCompactParts.signature}`;

    const jweProtectedHeader = {
      enc: 'A256GCM',
      cty: 'JWS',
      skid: externalEncrypter.kid,
      jwk: { // Public part of the encrypter key
        crv: externalEncrypter.crv,
        kid: externalEncrypter.kid,
        kty: externalEncrypter.kty,
        x: externalEncrypter.x,
      },
    };
    const compactJwe = await cryptoService.encryptJweToCompact(
      compactJws,
      jweProtectedHeader,
      externalEncrypter,
      hostEncryptionKey, // Using the key obtained from the server
    );
    const verifySignature = jest.spyOn(cryptoService, 'verifyDetachedJws');
    const registrationUrl = `/host/cds-ES/v1/test/registry/org.schema/Organization/_batch`;

    // 1. ACT (Phase 1): Post the initial job
    const response = await invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url: registrationUrl,
      // DemoTokenVerifier still requires a structurally valid JWT. The signature is
      // intentionally empty in demo mode, but an arbitrary bearer string is rejected.
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"sub":"byok-dcr-test"}').toString('base64url')}.`,
      },
      body: { request: compactJwe },
    });

    // 2. ASSERT (Phase 1): Check for 202 Accepted and polling location
    expect(response.status).toBe(202);
    expect(verifySignature).toHaveBeenCalledWith(
      expect.any(Uint8Array),
      expect.any(String),
      jwsProtectedHeader.jwk,
    );
    expect(response.headers.location).toBeDefined();
    const pollingUrl = response.headers.location;
    expect(addJobSpy).toHaveBeenCalledTimes(1);

    // 3. ACT (Phase 2): Wait for job completion and poll for the result
    if (queueAdapter instanceof QueueAdapterMem) {
      await (queueAdapter as InstanceType<typeof QueueAdapterMem>).waitForEmptyQueue();
    } else {
      await delay(200);
    }
    
    const pollingPath = new URL(pollingUrl).pathname;
    const pollResponse = await invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url: pollingPath,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { thid },
    });

    // 4. ASSERT (Phase 2): Check for 200 OK and decrypt the final response
    expect(pollResponse.status).toBe(200);
    const encryptedFinalResponse = pollResponse.text.startsWith('response=')
      ? pollResponse.text.slice('response='.length)
      : pollResponse.text;
    
    const finalResponse = await decryptProviderResponse(encryptedFinalResponse,'host');

    // 5. ASSERT (Phase 3): Verify the content of the final, decrypted Offer
    expect(finalResponse.thid).toBe(thid);
    const responseEntry = finalResponse.body.data[0];
    const claims = responseEntry.resource.meta.claims;

    expect(responseEntry.type).toBe('Organization-registration-offer-v1.0');
    expect(claims[SchemaOrgOfferClaim.EligibleQuantityValue]).toBe(2);
    expect(claims[SchemaOrgOfferClaim.Identifier]).toBeDefined();
    expect(claims[SchemaOrgOfferClaim.Price]).toBe('0.00'); // Or the calculated price
    expect(claims[SchemaOrgOfferClaim.OfferedBy]).toBe('did:web:provider.com');

    // --- ACT (Phase 4): Accept the Offer by submitting an Order ---
    const offerId = claims[SchemaOrgOfferClaim.Identifier] as string;
    const orderThid = `${thid}-order`;
    const orderPayload = {
      thid: orderThid,
      iss: orgCreationPayload.iss,
      aud: orgCreationPayload.aud,
      jti: `jti-${orderThid}`,
      type: 'api+json',
      body: {
        data: [
          {
            type: GatewayRequestEntryTypes.OrganizationOrder,
            resource: { meta: { claims: { [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: offerId } } },
          },
        ],
      },
    };

    const orderJwsProtectedHeader = {
      alg: externalSigner.alg,
      kid: externalSigner.kid,
      skid: externalEncrypter.kid,
      jwk: {
        alg: externalSigner.alg,
        kid: externalSigner.kid,
        kty: externalSigner.kty,
        pub: externalSigner.pub,
      },
    };
    const orderJwsParts = await cryptoService.signDataJws(orderPayload, orderJwsProtectedHeader, externalSigner.privBytes);
    const orderCompactJws = `${orderJwsParts.protected}.${orderJwsParts.payload}.${orderJwsParts.signature}`;

    const orderJweProtectedHeader = {
      enc: 'A256GCM',
      cty: 'JWS',
      skid: externalEncrypter.kid,
      jwk: {
        crv: externalEncrypter.crv,
        kid: externalEncrypter.kid,
        kty: externalEncrypter.kty,
        x: externalEncrypter.x,
      },
    };
    const orderCompactJwe = await cryptoService.encryptJweToCompact(
      orderCompactJws,
      orderJweProtectedHeader,
      externalEncrypter,
      hostEncryptionKey,
    );

    const orderUrl = `/host/cds-ES/v1/test/registry/org.schema/Order/_batch`;
    const orderPostResponse = await invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url: orderUrl,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"sub":"byok-dcr-test"}').toString('base64url')}.`,
      },
      body: { request: orderCompactJwe },
    });
    expect(orderPostResponse.status).toBe(202);
    expect(orderPostResponse.headers.location).toBeDefined();

    const orderPollingPath = new URL(orderPostResponse.headers.location).pathname;
    let orderPollResponse: { status: number; headers: any; text: string } | undefined;
    for (let attempt = 0; attempt < 30; attempt++) {
      if (queueAdapter instanceof QueueAdapterMem) {
        await (queueAdapter as InstanceType<typeof QueueAdapterMem>).waitForEmptyQueue();
      } else {
        await delay(50);
      }
      orderPollResponse = await invokeExpress(app, {
        method: HttpRequestMethods.Post,
        url: orderPollingPath,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: { thid: orderThid },
      });
      if (orderPollResponse.status === 200) break;
      await delay(25);
    }

    expect(orderPollResponse?.status).toBe(200);
    const encryptedOrderFinalResponse = orderPollResponse!.text.startsWith('response=')
      ? orderPollResponse!.text.slice('response='.length)
      : orderPollResponse!.text;
    const orderFinalResponse = await decryptProviderResponse(encryptedOrderFinalResponse,'host');
    expect(orderFinalResponse.thid).toBe(orderThid);
    expect(orderFinalResponse.body?.data?.[0]).toMatchObject({ response: { status: String(HttpStatusCodes.Created) } });
    controllerActivationCode = String(orderFinalResponse.body.data[0]?.resource?.meta?.claims?.[
      SchemaOrgIndividualProductClaim.SerialNumber
    ] || '');
    expect(controllerActivationCode).toMatch(/^lic-[A-Za-z0-9_-]+$/);

    // Reload host + tenant caches after finalization to make subsequent tests deterministic.
    await tenantManager.loadHost();
    const tenantDid = await tenantManager.getTenantDid(testTenant1VaultId);
    if (orderFinalResponse.body?.data?.[0]?.response?.status === '201') {
      expect(tenantDid).toBeDefined();
    }
    // Continue the same stateful journey: no phase is optional and any failed
    // authorization or incomplete asynchronous result fails this one test.
    expect(controllerActivationCode).toBeTruthy();

    const makeEncryptedRequest = async (
      payload: Record<string, any>,
      signer = externalSigner,
      encrypter = externalEncrypter,
    ) => {
      const jwsHeader = {
        alg: signer.alg,
        kid: signer.kid,
        skid: encrypter.kid,
        jwk: {
          alg: signer.alg,
          kid: signer.kid,
          kty: signer.kty,
          pub: signer.pub,
        },
      };
      const signed = await cryptoService.signDataJws(payload, jwsHeader, signer.privBytes);
      const compactJws = `${signed.protected}.${signed.payload}.${signed.signature}`;
      return cryptoService.encryptJweToCompact(
        compactJws,
        {
          enc: 'A256GCM',
          cty: 'JWS',
          skid: encrypter.kid,
          jwk: {
            crv: encrypter.crv,
            kid: encrypter.kid,
            kty: encrypter.kty,
            x: encrypter.x,
          },
        },
        encrypter,
        hostEncryptionKey,
      );
    };
    const pollEncryptedResponse = async (
      location: string,
      thid: string,
      encrypter = externalEncrypter,
      providerVaultId = testTenant1VaultId,
      submitter?: Readonly<{ bearer: string; actorDid: string; providerDid: string; clientId?: string; signer?: MldsaPrivateJwk }>,
    ) => {
      let response: { status: number; headers: any; text: string } | undefined;
      for (let attempt = 0; attempt < 30; attempt += 1) {
        await (queueAdapter as InstanceType<typeof QueueAdapterMem>).waitForEmptyQueue();
        const request = submitter ? await makeEncryptedRequest({
          thid, iss: submitter.actorDid, aud: submitter.providerDid,
          ...(submitter.clientId && { client_id: submitter.clientId }),
        }, submitter.signer, encrypter) : undefined;
        response = await invokeExpress(app, {
          method: HttpRequestMethods.Post,
          url: new URL(location).pathname,
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            ...(submitter && { authorization: `Bearer ${submitter.bearer}` }),
          },
          body: request ? { request } : { thid },
        });
        if (response.status === HttpStatusCodes.Ok) break;
        await delay(25);
      }
      expect(response?.status).toBe(HttpStatusCodes.Ok);
      const compactResponse = response!.text.startsWith('response=')
        ? response!.text.slice('response='.length)
        : response!.text;
      return decryptProviderResponse(compactResponse, providerVaultId, encrypter);
    };

    const accountToken = `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({
      sub: testTenant1Data.member.admin1.email,
      email: testTenant1Data.member.admin1.email,
      email_verified: true,
    })).toString('base64url')}.`;
    const exchangeThid = `${testPayloadCreateTenant1.thid}-token-exchange`;
    const identityPath = `/host/cds-ES/v1/health-care/${testTenant1AlternateName}/identity/auth`;
    const exchangePayload = {
      thid: exchangeThid,
      jti: exchangeThid+'-message',
      iss: testPayloadCreateTenant1.iss,
      aud: await tenantManager.getTenantDid(testTenant1VaultId),
      type: 'application/json',
      body: {
        subject_token: controllerActivationCode,
        client_instance_id: 'byok-controller-browser',
      },
    };
    const exchangeResponse = await invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url: `/${testTenant1AlternateName}/cds-ES/v1/health-care/identity/openid/Token/_exchange`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${accountToken}`,
      },
      body: { request: await makeEncryptedRequest(exchangePayload) },
    });
    expect(exchangeResponse.status).toBe(HttpStatusCodes.Accepted);
    expect(exchangeResponse.headers.location).toBeDefined();
    const canonicalExchangePoll = new URL(`${identityPath}/${IdentityAuthActions.ExchangeResponse}`, exchangeResponse.headers.location).href;
    const exchangeFinal = await pollEncryptedResponse(canonicalExchangePoll, exchangeThid, undefined, undefined, {
      bearer: accountToken, actorDid: exchangePayload.iss, providerDid: String(exchangePayload.aud),
    });
    expect(exchangeFinal.thid).toBe(exchangeThid);
    const initialAccessToken = String((exchangeFinal.body as any)?.initial_access_token || '');
    expect(initialAccessToken.split('.')).toHaveLength(3);

    const tenantDidDocument=await tenantManager.getDidDocument(testTenant1VaultId);
    const controllers=Array.isArray(tenantDidDocument?.controller)?tenantDidDocument.controller:tenantDidDocument?.controller?[tenantDidDocument.controller]:[];
    expect(controllers).toHaveLength(1);
    const controllerDid=String(controllers[0]);
    expect(controllerDid).toMatch(/^did:web:/);

    const dcrThid = `${testPayloadCreateTenant1.thid}-device-dcr`;
    const dcrPayload = {
      thid: dcrThid,
      jti: randomUUID(),
      iss: testPayloadCreateTenant1.iss,
      aud: await tenantManager.getTenantDid(testTenant1VaultId),
      type: 'application/json',
      body: {
        application_type: 'web',
        client_name: 'BYOK controller browser',
        actor_did:controllerDid,
        profile_did:controllerDid,
        code: controllerActivationCode,
        redirect_uris: ['https://controller.example/callback'],
        token_endpoint_auth_method: 'private_key_jwt',
        ext_device_info: {
          device_id: 'byok-controller-browser',
          device_name: 'BYOK controller browser',
          os: 'Web',
          os_version: '1',
        },
        jwks: {
          keys: [
            {
              alg: externalSigner.alg,
              kid: externalSigner.kid,
              kty: externalSigner.kty,
              pub: externalSigner.pub,
              use: 'sig',
            },
            {
              crv: externalEncrypter.crv,
              kid: externalEncrypter.kid,
              kty: externalEncrypter.kty,
              x: externalEncrypter.x,
              use: 'enc',
            },
          ],
        },
      },
    };
    const dcrResponse = await invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url: `/${testTenant1AlternateName}/cds-ES/v1/health-care/identity/openid/Device/_dcr`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${initialAccessToken}`,
      },
      body: { request: await makeEncryptedRequest(dcrPayload) },
    });
    expect(dcrResponse.status).toBe(HttpStatusCodes.Accepted);
    expect(dcrResponse.headers.location).toBeDefined();
    const dcrFinal = await pollEncryptedResponse(dcrResponse.headers.location, dcrThid);
    expect(dcrFinal.thid).toBe(dcrThid);
    expect(dcrFinal.body.data[0]).toMatchObject({
      response: { status: String(HttpStatusCodes.Created) },
      resource: { resourceType: ResourceTypesFhirR4.Device },
    });
    const clientId = String(dcrFinal.body.data[0].resource.id || '');
    expect(clientId).toBeTruthy();

    const deviceProfile = await vaultRepository.get(
      testTenant1VaultId,
      clientId,
      getEnvSectionId('device-profiles'),
    ) as ConfidentialStorageDoc | undefined;
    expect(deviceProfile).toBeDefined();
    const openedProfile = await kmsService.unprotectConfidentialData<any>(
      deviceProfile!,
      testTenant1VaultId,
    );
    expect(openedProfile.clientId).toBe(clientId);
    expect(openedProfile.subjectId).toBe(controllerDid);
    expect(openedProfile.stableActorIdentifier).toMatch(/^urn:multibase:z/);
    expect(openedProfile.jwks.keys.map((key: { kid?: string }) => key.kid)).toEqual(
      expect.arrayContaining([externalSigner.kid, externalEncrypter.kid]),
    );

    const licenseDocuments = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(
      testTenant1VaultId,
      getEnvSectionId('device-licenses'),
    );
    const openedLicenses = await Promise.all(licenseDocuments.map(async (document) =>
      document.content && typeof document.content === 'object'
        ? document.content as DeviceLicense & Record<string, any>
        : kmsService.unprotectConfidentialData<DeviceLicense & Record<string, any>>(
          document,
          testTenant1VaultId,
        )));
    const activatedLicense = openedLicenses.find((license) =>
      license.activationCode === controllerActivationCode);
    expect(activatedLicense).toBeDefined();
    expect(activatedLicense!).toMatchObject({
      status: 'active',
      subjectId:controllerDid,
      deviceId: clientId,
    });
    expect(activatedLicense!.deviceBindings).toEqual(expect.arrayContaining([
      expect.objectContaining({
        clientId,
        clientInstanceId: 'byok-controller-browser',
        status: 'active',
      }),
    ]));
    const employeeCollection=await tenantManager.getCollectionName(testTenant1VaultId);
    expect(employeeCollection).toBeTruthy();
    const employeeDocument=await vaultRepository.get<ConfidentialStorageDoc>(employeeCollection!,controllerDid,getEnvSectionId('employees'));
    expect(employeeDocument).toBeDefined();
    const employee=await kmsService.unprotectConfidentialData<any>(employeeDocument!,testTenant1VaultId);
    expect(employee.didDocument.id).toBe(controllerDid);
    expect(employee.didDocument.verificationMethod.map((method:any)=>method.publicKeyJwk?.kid)).toEqual(expect.arrayContaining([externalSigner.kid,externalEncrypter.kid]));

    const workforcePath = `/${testTenant1AlternateName}/cds-ES/v1/health-care`;
    const employeePath = `${workforcePath}/entity/org.schema/Employee/_batch`;
    const nurse = testTenant1Data.member.nurse1;
    const nurseDid = buildOrganizationEmployeeDidWeb({
      organizationDidWeb: tenantDid!,
      contactKind: 'email',
      contact: nurse.email,
      role: nurse.hasOccupation,
    });
    const nurseToken = buildUnsignedJwt({ sub: nurse.email, email: nurse.email, email_verified: true });
    const nurseSignerPair = await cryptoService.generateKeyPairMlDsa();
    const nurseEncrypterPair = await cryptoService.generateKeyPairMlKem();
    const nurseSigner = { ...nurseSignerPair.publicJWKey, privBytes: nurseSignerPair.secretKeyBytes };
    const nurseEncrypter = { ...nurseEncrypterPair.publicJWKey, dBytes: nurseEncrypterPair.secretKeyBytes };

    const message = (actorDid: string, body: unknown, registeredClientId?: string) => ({
      iss: actorDid,
      aud: tenantDid,
      jti: randomUUID(),
      thid: randomUUID(),
      type: 'application/api+json',
      body,
      ...(registeredClientId ? { client_id: registeredClientId } : {}),
    });
    const submitEncrypted = async (
      url: string,
      payload: ReturnType<typeof message>,
      bearer: string,
      signer?: MldsaPrivateJwk,
      encrypter?: MlkemPrivateJwk,
    ) => invokeExpress(app, {
      method: HttpRequestMethods.Post,
      url,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Bearer ${bearer}`,
      },
      body: { request: await makeEncryptedRequest(payload, signer, encrypter) },
    });
    const roundTrip = async (
      url: string,
      payload: ReturnType<typeof message>,
      bearer: string,
      signer?: MldsaPrivateJwk,
      encrypter?: MlkemPrivateJwk,
      providerVaultId?: string,
    ) => {
      const response = await submitEncrypted(url, payload, bearer, signer, encrypter);
      expect(response.status).toBe(HttpStatusCodes.Accepted);
      expect(response.headers.location).toBeTruthy();
      const canonicalIdentity = url.startsWith(identityPath);
      if (canonicalIdentity) expect(new URL(response.headers.location).pathname).toBe(`${url}-response`);
      const result = await pollEncryptedResponse(response.headers.location, payload.thid, encrypter, providerVaultId, canonicalIdentity ? {
        bearer, actorDid: payload.iss, providerDid: String(payload.aud), clientId: payload.client_id, signer,
      } : undefined);
      expect(result.thid).toBe(payload.thid);
      return result.body;
    };
    const employeeEntry = (method: string, claims?: Record<string, string>, id?: string) => ({
      data: [{
        type: GatewayRequestEntryTypes.EmployeeForm,
        request: { method },
        resource: {
          resourceType: 'Employee',
          ...(id ? { id } : {}),
          ...(claims ? { meta: { claims } } : {}),
        },
      }],
    });
    const authorizedClaims = {
      [SchemaOrgPersonClaim.Identifier]: nurseDid,
      [SchemaOrgPersonClaim.SameAs]: nurseDid,
      [SchemaOrgPersonClaim.Email]: nurse.email,
      [SchemaOrgPersonClaim.HasOccupation]: nurse.hasOccupation,
    };
    const purchasedDeviceType = 'mobile';
    const offer = await roundTrip(`${workforcePath}/entity/org.schema/Offer/_create`, message(controllerDid, {
      data: [buildLicensePurchaseEntry({ quantity: 1, userClass: 'employee', type: purchasedDeviceType })],
    }, clientId), accountToken);
    expect(offer.data[0].response.status).toBe(String(HttpStatusCodes.Created));
    const employeeOfferId = offer.data[0].resource.meta.claims[SchemaOrgOfferClaim.Identifier];
    expect(employeeOfferId).toBeTruthy();
    const order = await roundTrip('/host/cds-ES/v1/test/registry/org.schema/Order/_batch', message(controllerDid, {
      data: [{
        type: GatewayRequestEntryTypes.OrganizationOrder,
        resource: { meta: { claims: {
          [SchemaOrgOrderClaim.AcceptedOfferIdentifier]: employeeOfferId,
          [SchemaOrgOrderClaim.PaymentMethod]: EXAMPLE_LICENSE_PAYMENT_METHOD_STRIPE,
          [SchemaOrgOrderClaim.PartOfInvoice]: 'byok-employee-seat-invoice',
        } } },
      }],
    }, clientId), accountToken, externalSigner, externalEncrypter, 'host');
    expect(order.data[0].response.status).toBe(String(HttpStatusCodes.Created));

    const create = await roundTrip(employeePath, message(
      controllerDid, employeeEntry('POST', authorizedClaims), clientId,
    ), accountToken);
    expect(create.data[0].response.status).toBe(String(HttpStatusCodes.Created));
    const nurseId = create.data[0].resource.id;
    expect(nurseId).toBeTruthy();

    const issue = await roundTrip(`${identityPath}/${IdentityAuthActions.Issue}`, message(controllerDid, {
      data: [buildLicenseIssueEntry({
        email: nurse.email,
        role: nurse.hasOccupation,
        type: purchasedDeviceType,
        subjectId: nurseId,
        subjectDid: nurseDid,
      })],
    }, clientId), accountToken);
    expect(issue.data[0].response.status).toBe(String(HttpStatusCodes.Created));
    const nurseActivationCode = issue.data[0].resource.meta.claims[SchemaOrgIndividualProductClaim.SerialNumber];
    expect(nurseActivationCode).toBeTruthy();
    const nurseInstallation = 'byok-employee-browser';
    const nurseExchange = await roundTrip(`${identityPath}/${IdentityAuthActions.Exchange}`, message(nurseDid, {
      subject_token: nurseActivationCode,
      client_instance_id: nurseInstallation,
    }), nurseToken, nurseSigner, nurseEncrypter);
    const nurseInitialAccessToken = String(nurseExchange.initial_access_token || '');
    expect(nurseInitialAccessToken.split('.')).toHaveLength(3);

    const nurseDcr = await roundTrip(`${identityPath}/${IdentityAuthActions.Dcr}`, message(nurseDid, {
      ...dcrPayload.body,
      client_name: 'BYOK employee browser',
      actor_did: nurseDid,
      profile_did: nurseDid,
      code: nurseActivationCode,
      jwks: { keys: [
        { ...nurseSignerPair.publicJWKey, use: 'sig' },
        { ...nurseEncrypterPair.publicJWKey, use: 'enc' },
      ] },
      ext_device_info: { device_id: nurseInstallation },
    }), nurseInitialAccessToken, nurseSigner, nurseEncrypter);
    expect(nurseDcr.data[0].response.status).toBe(String(HttpStatusCodes.Created));
    const nurseClientId = String(nurseDcr.data[0].resource.id || '');
    expect(nurseClientId).toBeTruthy();
    expect(nurseClientId).not.toBe(clientId);
    const nurseProfile = await vaultRepository.get<ConfidentialStorageDoc>(
      testTenant1VaultId, nurseClientId, getEnvSectionId('device-profiles'),
    );
    expect(nurseProfile?.status).toBe('active');
    await expect(kmsService.unprotectConfidentialData(nurseProfile!, testTenant1VaultId)).resolves.toMatchObject({
      subjectId: nurseId,
      clientId: nurseClientId,
    });

    const identityRecord = () => vaultRepository.get<ConfidentialStorageDoc>(
      employeeCollection!, nurseId, getEnvSectionId('employees'),
    );
    const savedIdentity = structuredClone(await identityRecord());
    expect(savedIdentity).toBeDefined();
    const alternateName = { [SchemaOrgPersonClaim.AlternateName]: 'Nurse North' };
    const employeeRequest = (method: string, claims?: Record<string, string>, id?: string) => roundTrip(
      employeePath,
      message(nurseDid, employeeEntry(method, claims, id), nurseClientId),
      nurseToken,
      nurseSigner,
      nurseEncrypter,
    );
    const expectedReceipt = {
      type: GatewayRequestEntryTypes.EmployeeForm,
      response: { status: String(HttpStatusCodes.Ok) },
      resource: { id: nurseId, type: ResourceTypesFhirR4.Person, meta: { claims: alternateName } },
    };
    expect((await employeeRequest('PATCH', alternateName)).data).toEqual([expectedReceipt]);
    const foreignBearer = await submitEncrypted(
      employeePath,
      message(nurseDid, employeeEntry('PATCH', alternateName), nurseClientId),
      accountToken,
      nurseSigner,
      nurseEncrypter,
    );
    expect(foreignBearer.status).toBe(HttpStatusCodes.Unauthorized);
    expect((await employeeRequest('PATCH', alternateName, controllerDid)).data[0].response.status).toBe(String(HttpStatusCodes.Forbidden));
    const identityPatch = await employeeRequest('PATCH', { [SchemaOrgPersonClaim.Email]: testTenant1Data.member.admin1.email });
    expect(identityPatch.data[0].response.status).toBe(String(HttpStatusCodes.BadRequest));
    expect((await employeeRequest('GET')).data).toEqual([expectedReceipt]);
    await expect(identityRecord()).resolves.toEqual(savedIdentity);

    const issuedLicenseId = String(issue.data[0].meta.licenseId || '');
    expect(issuedLicenseId).toBeTruthy();
    const revoked = await roundTrip(`${identityPath}/${IdentityAuthActions.Revoke}`, message(controllerDid, {
      [IdentityAuthRequestFields.LicenseId]: issuedLicenseId,
      [IdentityAuthRequestFields.ClientId]: nurseClientId,
    }, clientId), accountToken);
    expect(revoked.data).toMatchObject([{
      response: { status: String(HttpStatusCodes.Ok) },
      resource: { resourceType: ResourceTypesFhirR4.Device, id: nurseClientId, status: DeviceBindingStatuses.Revoked },
    }]);
    const readDevice = (id: string) => vaultRepository.get<ConfidentialStorageDoc>(testTenant1VaultId, id, getEnvSectionId('device-profiles'));
    await expect(readDevice(nurseClientId)).resolves.toMatchObject({ status: DeviceBindingStatuses.Revoked });
    await expect(readDevice(clientId)).resolves.toMatchObject({ status: DeviceBindingStatuses.Active });
    const retainedLicense = await vaultRepository.get<ConfidentialStorageDoc>(testTenant1VaultId, issuedLicenseId, getEnvSectionId('device-licenses'));
    expect(retainedLicense).toBeDefined();
    const openedLicense = await kmsService.unprotectConfidentialData<DeviceLicense>(retainedLicense!, testTenant1VaultId);
    expect(openedLicense.deviceBindings).toEqual(expect.arrayContaining([
      expect.objectContaining({ clientId: nurseClientId, status: DeviceBindingStatuses.Revoked }),
    ]));
  });
});
