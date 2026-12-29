// Flow contract: 1. Start the real Gateway and ICA boundary. 2. Register and bind a synthetic identifier through Subject/_batch and verify the Fabric pointer in network mode. 3. Resolve the match and summary with the verified actor and organization. 4. Exercise registered Patient/$match and encrypted Communication summary bound to the same chart, including an authorized protected PDF and exact browser download when enabled. 5. Revoke the rule and deny the same actor and chart without disclosing the PDF. 6. Check encrypted audit and withdraw discovery. 7. Delete a scoped link and verify that the other authority's link remains usable.
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { jest } from '@jest/globals';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { decodeJwt } from 'jose';
import { SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { ClaimConsent, CompositionClaim, ConsentDecisions, ConsentStatuses, DocumentReferenceClaim, HealthcareConsentPurposes, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { buildSha3_384EvidenceContentIdFromDigest } from 'antifraud-data-utils-ts/identity-assurance';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { buildSubjectIdentifierAssetId, buildSubjectIdentityBundleEntry } from 'sos-data-utils-ts/subject-identity';
import { buildIndividualSummaryRequestCommunication } from 'sos-sdk-core-ts/individual-summary-request';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import type { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64 } from 'sos-data-utils-ts/gateway-flow-examples';
import { OrganizationRegistrationWallet } from 'sos-sdk-node-ts/organization-registration-wallet';
import { buildOrganizationRegistrationWalletContext } from 'sos-sdk-node-ts/secure-organization-registration';
import { SUBJECT_INDEX_MATCH_EXAMPLE as routineExample, SUBJECT_SCOPED_IDENTIFIER_EXAMPLE } from '../../api-examples/subject-index.examples';
import { startServer, resetServerConfig } from '../../server';
import { ManageAssetSubjectIdentifier } from '../../blockchain/fabric/v3/manageAssetSubjectIdentifier';
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
import { AnimalIndividualRegistration, GatewayClaim } from '../../shared/gateway-claim-contract';
import { initializeTenantServicesConfig } from '../../utils/services';
import { getEnvSectionId } from '../../utils/section-env';
import { getIndividualSectionId } from '../../utils/individual-sections';
import { clinicalDocumentAttachmentId } from '../../utils/projected-document-reference';
import { getTenantVaultId } from '../../utils/tenant';
import { EntityLifecycleStatus } from '../../gdc-backend-utils-node/models/enums';
import { testPayloadCreateTenant1 } from '../data/end-to-end.data';
import { testTenant1TenantId } from '../data/organization.data';
import { buildDeterministicSignedJwt } from '../utils/deterministic-jwt-fixtures';
import { configureAuthenticatedTestActor } from './helpers/authenticated-test-actor';

const provider = 'did:web:index.example.test';
const tenantId = testTenant1TenantId;
const individualId = '0dd2063e-6d67-4233-b07a-145bd51cef0e';
const subject = buildIndividualDidWeb({
  providerDidWeb: provider,
  secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
  secureIdValueIndividual: buildSecureIdValueIndividual({
    secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: individualId,
  }),
});
const token = 'synthetic-index-runtime-bff-credential';
const icaToken = 'synthetic-index-runtime-ica-credential';
const ownerContact = 'fixture-owner@example.test';
const excludedMedication = 'Synthetic unshared veterinary treatment';
const browserRunner = process.env.SUBJECT_INDEX_BROWSER_FIXTURE;
const publicCsiro = process.env.SUBJECT_INDEX_BROWSER_CSIRO_PUBLIC === '1';
const registeredBrowserMatch = process.env.SUBJECT_INDEX_BROWSER_REGISTERED_PDQM === '1';
const strictLocalNetwork = process.env.SUBJECT_INDEX_RUNTIME_FABRIC === 'local-network';
const fabricMode = strictLocalNetwork || process.env.SUBJECT_INDEX_RUNTIME_FABRIC === '1';
if (fabricMode) {
  // Use Node's native require(esm) interop rather than Jest's CJS loader for
  // Fabric's installed client and signer. All connections and calls are real.
  const nativeRequire = process.getBuiltinModule('node:module')!.createRequire(import.meta.url);
  jest.unstable_mockModule('@hyperledger/fabric-gateway', () => nativeRequire('@hyperledger/fabric-gateway'));
}
type BrowserFixture = Readonly<{
  issuer: string;
  icaUrl: string;
  attach(app: Awaited<ReturnType<typeof startServer>>['app'], registered?: unknown): Promise<void>;
  verify(authorized: boolean): Promise<void>;
  verifyIcaReadback(expectedLaunches?: number): void;
  close(): Promise<void>;
}>;
const treatments = [
  { name: 'routine physician', kind: 'person', role: HealthcareActorRoles.GeneralistMedicalPractitioner,
    purpose: HealthcareConsentPurposes.Treatment, byOrganization: false },
  { name: 'emergency physician', kind: 'person', role: HealthcareActorRoles.GeneralistMedicalPractitioner,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: false },
  { name: 'emergency physician using an authority-scoped hospital chart', kind: 'person',
    role: HealthcareActorRoles.GeneralistMedicalPractitioner, purpose: HealthcareConsentPurposes.EmergencyTreatment,
    byOrganization: false, testAssigningAuthority: true },
  { name: 'veterinarian in the verified province', kind: 'animal', role: HealthcareActorRoles.Veterinarian,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: false },
  { name: 'veterinary assistant at the verified clinic', kind: 'animal', role: HealthcareActorRoles.VeterinaryTechnicianOrAssistant,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: true },
  ...(registeredBrowserMatch ? [
    { name: 'physician with a Foundation one-health index', kind: 'person' as const,
      role: HealthcareActorRoles.GeneralistMedicalPractitioner, purpose: HealthcareConsentPurposes.EmergencyTreatment,
      byOrganization: false, indexSector: DataspaceSectors.OneHealthResearch },
    { name: 'veterinarian with a Foundation animal-research index', kind: 'animal' as const,
      role: HealthcareActorRoles.Veterinarian, purpose: HealthcareConsentPurposes.EmergencyTreatment,
      byOrganization: true, indexSector: DataspaceSectors.AnimalResearch },
  ] : []),
] as const;

const selectedTreatments = publicCsiro
  ? treatments.filter(item => item.name === 'emergency physician') : treatments;

const caseTitle = registeredBrowserMatch
  ? '$name reads the authorized summary over the registered provider route and is denied after revocation'
  : '$name reads the authorized section and loses access after revocation';

it.each(selectedTreatments)(caseTitle, async (scenario) => {
  const { kind, role, purpose, byOrganization } = scenario;
  const nativeSummary = purpose === HealthcareConsentPurposes.EmergencyTreatment;
  const browserPdf = registeredBrowserMatch && process.env.SUBJECT_INDEX_BROWSER_PROTECTED_PDF === '1';
  if (publicCsiro && !browserRunner) throw new Error('The public CSIRO case requires the CH Professional browser fixture.');
  const fixture = browserRunner ? await import(browserRunner) : undefined;
  const publicSource = publicCsiro ? await fixture.readPublicCsiroSyntheticChart() : undefined;
  if (publicSource) expect(Object.values(SecureIdTypesIndividual)).toContain(publicSource.identifier.codingSystem.split('.').at(-1));
  const animal = kind === 'animal';
  const syntheticRunId = fabricMode ? randomUUID() : undefined;
  const registeredGatewayMatch = !fixture
    && (strictLocalNetwork || process.env.SUBJECT_INDEX_RUNTIME_REGISTERED_MEMORY === '1');
  const withPdf = (registeredGatewayMatch || browserPdf) && nativeSummary && !animal;
  if (registeredBrowserMatch && !fixture) {
    throw new Error('Registered browser matches require the real CH Professional browser fixture.');
  }
  const registeredClientId = randomUUID();
  const browserClientId = randomUUID();
  const requesterSector = animal ? DataspaceSectors.AnimalCare : DataspaceSectors.HealthCare;
  const indexSector = 'indexSector' in scenario ? scenario.indexSector : undefined;
  const sector = indexSector ?? requesterSector;
  const vaultId = getTenantVaultId(sector, tenantId);
  const identitiesPath = `/${tenantId}/cds-ES/v1/${sector}/individual/org.hl7.fhir.api/Subject`;
  const organization = {
    ...routineExample.organization,
    sector: requesterSector,
    jurisdiction: publicSource?.identifier.jurisdiction ?? routineExample.organization.jurisdiction,
    verifiedUntil: '2099-12-11T18:00:00Z',
  };
  const summaryText = animal ? 'Synthetic animal allergy' : 'Synthetic routine allergy';
  const microchipSystem = 'urn:iso:std:iso:11784-11785';
  const hospital = 'testAssigningAuthority' in scenario ? {
    ...SUBJECT_SCOPED_IDENTIFIER_EXAMPLE,
    value: syntheticRunId ? `Chart-${syntheticRunId}` : SUBJECT_SCOPED_IDENTIFIER_EXAMPLE.value,
    otherSystem: new URL('/hospital-b/patient-id', REPOSITORY_SAFE_EXAMPLES.httpsBaseUrl).href,
  } : undefined;
  const assigningAuthority = hospital?.system ?? publicSource?.identifier.system;
  const authority = assigningAuthority ? { identifierSystem: assigningAuthority } : {};
  const example = {
    ...routineExample,
    launch: { clientId: `${routineExample.launch.clientId}-${purpose}`, purpose },
    identifiers: hospital ? [{ system: hospital.system, codingSystem: hospital.codingSystem,
      jurisdiction: hospital.jurisdiction, value: hospital.value }] : publicSource ? [publicSource.identifier]
      : animal ? [{ system: microchipSystem, codingSystem: microchipSystem, jurisdiction: '',
        value: syntheticRunId ? `981020${randomInt(100_000_000, 1_000_000_000)}` : '981020000123456' }]
      : routineExample.identifiers.map(identifier => syntheticRunId
        ? { ...identifier, value: `${identifier.value}-${syntheticRunId}` } : identifier),
    assignment: publicSource ? publicSource.assignment : animal ? { ...routineExample.assignment, codes: [{
      system: 'https://clinic.example.test/fhir/CodeSystem/staff-role', code: role.split('|')[1],
    }] } : routineExample.assignment,
  };
  const [{ system: roleSystem, code: roleCode }] = example.assignment.codes;
  const previous = { ...process.env };
  const ica = createServer((req, res) => {
    if (req.url !== '/organization-domains/resolve' || req.headers.authorization !== `Bearer ${icaToken}`) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(organization));
  });
  ica.listen(0, '127.0.0.1');
  await once(ica, 'listening');
  let runtime: Awaited<ReturnType<typeof startServer>> | undefined;
  let browser: BrowserFixture | undefined;
  try {
    if (fixture) {
      browser = await fixture.startEhrBrowserFixture({
        example, organization, serviceToken: token, icaToken, summaryText,
        expectProtectedPdf: withPdf,
        forbiddenText: animal ? [ownerContact, excludedMedication] : [],
      });
      expect(browser?.icaUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/organization-domains\/resolve$/u);
    }
    const mspId = process.env.LEDGER_MSP_ID;
    const channelName = process.env.LEDGER_GLOBAL_CHANNEL;
    const chaincodeName = process.env.LEDGER_SUBJECT_IDENTIFIER_CHAINCODE;
    if (fabricMode) {
      expect(mspId).toBeTruthy();
      expect(channelName).toBeTruthy();
      expect(chaincodeName).toBeTruthy();
      const peer = process.env.HLF_CONNECTION_PEER || process.env[`HLF_CONNECTION_PEER_${mspId}`];
      expect(peer).toMatch(/^(?:127\.0\.0\.1|localhost):[1-9]\d*$/u);
      if (strictLocalNetwork) {
        const replay = new URL(process.env.REDIS_URL || '');
        expect(replay.protocol).toBe('redis:');
        expect(replay.hostname).toMatch(/^(?:127\.0\.0\.1|localhost)$/u);
      }
    }
    Object.assign(process.env, {
      NODE_ENV: 'test', NETWORK_MODE: strictLocalNetwork ? 'local-network' : 'test',
      DEPLOYMENT_ENV: strictLocalNetwork ? 'dev' : 'test', SECURITY_MODE: strictLocalNetwork ? 'strict' : 'demo',
      ...(strictLocalNetwork && { REPLAY_PROTECTION_PROVIDER: 'redis',
        LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT: channelName,
      }),
      DB_PROVIDER: 'mem', STORAGE_PROVIDER: 'mem', QUEUE_PROVIDER: 'mem', LEDGER_PROVIDER_DEFAULT: fabricMode ? 'fabric' : 'mem',
      LEDGER_PROVIDER_MAP: '', SECTORS_ALLOWED: sector, JSON_LEGACY: String(!strictLocalNetwork),
      ORG_HOST_LEGAL_NAME: 'Gateway Host Services', ORG_HOST_JURISDICTION: 'ES', ORG_HOST_ID_TYPE: 'TAX',
      ORG_HOST_ID_VALUE: strictLocalNetwork ? `A${randomInt(100_000_000, 999_999_999)}` : 'A0011223344', ORG_HOST_ADMIN_EMAIL: 'admin@host.com', ORG_HOST_ADMIN_UID: 'host-admin-001',
      ORG_HOST_ADMIN_ROLE: 'ISCO-08|1111',
      SUBJECT_IDENTIFIER_LEDGER_ENABLED: 'true', SUBJECT_INDEX_PROVIDER_DID: provider,
      SUBJECT_INDEX_ICA_LOOKUP_URL: browser?.icaUrl ?? `http://127.0.0.1:${(ica.address() as AddressInfo).port}/organization-domains/resolve`,
      SUBJECT_INDEX_ICA_LOOKUP_TOKEN: icaToken, SUBJECT_INDEX_MATCH_SERVICE_TOKEN: token,
      SUBJECT_INDEX_MATCH_PROFILES_JSON: JSON.stringify({
        [browser?.issuer ?? example.identity.issuer]: {
          sector: requesterSector, clientPurposes: { [example.launch.clientId]: example.launch.purpose }, sections: ['LOINC|48765-2'],
          ...((registeredGatewayMatch || registeredBrowserMatch) && {
            registeredClients: { [example.launch.clientId]: {
              actorDid: subject, clientId: registeredBrowserMatch ? browserClientId : registeredClientId,
              ...(indexSector && { index: { providerDid: provider, sector: indexSector } }),
            } },
          }),
          roles: { [`${roleSystem}|${roleCode}`]: role },
          identifierSystems: { [example.identifiers[0].system]: {
            codingSystem: example.identifiers[0].codingSystem, jurisdiction: example.identifiers[0].jurisdiction,
            ...authority,
          }, ...(hospital && { [hospital.otherSystem]: {
            codingSystem: hospital.codingSystem, jurisdiction: hospital.jurisdiction, identifierSystem: hospital.otherSystem,
          } }) },
        },
      }),
    });
    const actor = await configureAuthenticatedTestActor({ actorDid: subject });
    resetServerConfig();
    runtime = await startServer({ listen: false });
    const { app, kmsService, vaultRepository, tenantManager, cryptographyService } = runtime;
    await kmsService.provisionKeys(vaultId);
    const registeredBrowser = registeredBrowserMatch ? await (async () => {
      const seed = randomBytes(32).toString('base64url');
      const walletId = randomUUID();
      const context = buildOrganizationRegistrationWalletContext(walletId);
      const wallet = new OrganizationRegistrationWallet();
      await wallet.provisionCommunicationKeys(context, seed);
      const { signing, encryption } = wallet.getPublicJwks(context);
      const signingKey = await kmsService.getPublicVerificationKey(vaultId, undefined, 'comm_sig');
      const encryptionKey = await kmsService.getPublicEncryptionKey(vaultId);
      if (!signingKey?.kid || !encryptionKey?.kid) throw new Error('The registered browser fixture requires Gateway keys.');
      await vaultRepository.put(vaultId, [await kmsService.protectConfidentialData({
        id: browserClientId, sequence: 0, status: 'active',
        content: { clientId: browserClientId, actorDid: subject, jwks: { keys: [signing, encryption] } },
      }, vaultId)], getEnvSectionId('device-profiles'));
      const signingId = signingKey.kid.startsWith(`${provider}#`) ? signingKey.kid : `${provider}#${signingKey.kid}`;
      const encryptionId = encryptionKey.kid.startsWith(`${provider}#`) ? encryptionKey.kid : `${provider}#${encryptionKey.kid}`;
      return {
        seed, walletId, actorDid: subject, clientId: browserClientId, bearer: actor.authorizationHeader.slice('Bearer '.length),
        route: { tenantId, sector, jurisdiction: 'ES' },
        didDocument: {
          id: provider, authentication: [signingId], keyAgreement: [encryptionId],
          verificationMethod: [
            { id: signingId, type: 'JsonWebKey2020', controller: provider, publicKeyJwk: signingKey },
            { id: encryptionId, type: 'JsonWebKey2020', controller: provider, publicKeyJwk: encryptionKey },
          ],
        },
      };
    })() : undefined;
    const claims = { ...testPayloadCreateTenant1.body.data[0].resource.meta.claims, [SchemaOrgServiceClaim.Category]: sector };
    const tenant = await kmsService.protectConfidentialData({
      id: vaultId, sequence: 0, status: 'active',
      content: { claims, didConfig: { service: initializeTenantServicesConfig(sector as GatewaySector) },
        didDocument: { id: provider, '@context': 'https://www.w3.org/ns/did/v1' } },
    }, 'host');
    await vaultRepository.put(resolveHostPhysicalCollectionName(), [tenant], getEnvSectionId('tenants'));
    const collection = await tenantManager.getCollectionName(vaultId);
    expect(collection).toEqual(expect.any(String));
    const patient = await kmsService.protectConfidentialData({
      id: individualId, sequence: 0, status: 'active', content: { claims: {
        [GatewayClaim.OrganizationDid]: subject,
        ...(animal && { [SchemaOrgOrganizationClaim.AdditionalType]: AnimalIndividualRegistration.SubjectKind,
          [SchemaOrgPersonClaim.Email]: ownerContact }),
      } },
    }, vaultId);
    await vaultRepository.put(collection!, [patient], getEnvSectionId('individual'));
    const source = example.identifiers[0];
    const linkedIdentifier = buildSubjectIdentityBundleEntry({
      subjectKind: kind, cardId: subject, codingSystem: source.codingSystem,
      jurisdiction: source.jurisdiction, codeValue: source.value, ...authority,
      discoveryPurposes: [purpose],
    });

    const secureSubjectRequest = strictLocalNetwork || registeredGatewayMatch ? await (async () => {
      const clientId = registeredClientId;
      const sender = await cryptographyService.generateKeyPairMlKem();
      const encryptionKey = await kmsService.getPublicEncryptionKey(vaultId);
      const responseKey = await kmsService.getPublicVerificationKey(vaultId, undefined, 'comm_sig');
      if (!encryptionKey || !responseKey) throw new Error('Strict Subject fixture requires provisioned Gateway keys');
      const senderPrivateKey = { ...sender.publicJWKey, dBytes: sender.secretKeyBytes };
      const seed = randomUUID();
      const sign = (thid: string, body: unknown, ehrLaunch?: unknown) => buildDeterministicSignedJwt({
        seed, purpose: 'subject-index-controller',
        payload: { iss: subject, aud: provider, thid, jti: randomUUID(), client_id: clientId,
          type: 'application/didcomm-plain+json', body, ...(ehrLaunch === undefined ? {} : { ehrLaunch }) },
      });
      const signingKey = (await sign(randomUUID(), {})).publicJwk;
      await vaultRepository.put(vaultId, [await kmsService.protectConfidentialData({
        id: clientId, sequence: 0, status: 'active',
        content: { clientId, actorDid: subject, jwks: { keys: [signingKey, sender.publicJWKey] } },
      }, vaultId)], getEnvSectionId('device-profiles'));
      return {
        async pack(thid: string, body: unknown, ehrLaunch?: unknown) {
          const signed = await sign(thid, body, ehrLaunch);
          return cryptographyService.encryptJweToCompact(signed.compactToken, {
            cty: 'JWS', skid: sender.publicJWKey.kid, jwk: sender.publicJWKey,
          }, senderPrivateKey, encryptionKey);
        },
        async unpack(response: string, thid: string) {
          const packed = new URLSearchParams(response).get('response');
          if (!packed) throw new Error('Strict Subject response is missing its encrypted result');
          const { decryptedBytes } = await cryptographyService.decryptJwe(packed, senderPrivateKey);
          const compact = Buffer.from(decryptedBytes).toString('utf8');
          expect(await cryptographyService.verifyJws(compact, responseKey)).toBe(true);
          const value = decodeJwt(compact);
          expect(value).toMatchObject({ thid, iss: provider, aud: subject });
          return value.body as { type?: string; total?: number; entry?: unknown[];
            data?: Array<{ response?: { status?: string } }> };
        },
      };
    })() : undefined;
    const plaintext = (route: string, body: object) => request(app).post(`${identitiesPath}/${route}`)
      .set('Authorization', actor.authorizationHeader).send(body);
    const encrypted = (route: string, body: string) => request(app).post(`${identitiesPath}/${route}`)
      .set('Authorization', actor.authorizationHeader).type('form').send({ request: body });
    const mutateLink = async (thid: string, action: '_batch' | '_delete', body: object, expectedStatus: '201' | '204') => {
      if (secureSubjectRequest) {
        if (strictLocalNetwork) await plaintext(action, { thid, body }).expect(415);
        const packed = await secureSubjectRequest.pack(thid, body);
        await encrypted(action, packed).expect(202);
        if (strictLocalNetwork) await encrypted(action, packed).expect(409);
      } else {
        await plaintext(action, { thid, body }).expect(202);
      }
      const intervalMs = fabricMode ? 300 : 35;
      const deadline = Date.now() + (fabricMode ? 45_000 : 700);
      let written;
      do {
        const result = secureSubjectRequest
          ? await encrypted(`${action}-response`, await secureSubjectRequest.pack(thid, {}))
          : await plaintext(`${action}-response`, { thid });
        if (result.status !== 202) { written = result; break; }
        await new Promise(resolve => setTimeout(resolve, intervalMs));
      } while (Date.now() < deadline);
      if (written && written.status !== 200) {
        const entry = written.body?.body?.data?.[0] || written.body?.data?.[0];
        const issue = entry?.response?.outcome?.issue?.[0] || written.body?.issue?.[0];
        throw new Error(`Synthetic Subject ${action} returned ${written.status}: ${issue?.diagnostics ?? issue?.details?.text ?? 'no OperationOutcome diagnostic'}`);
      }
      expect(written?.status).toBe(200);
      const responseBody = secureSubjectRequest
        ? await secureSubjectRequest.unpack(written!.text, thid)
        : written?.body;
      expect(responseBody?.data?.[0]?.response?.status).toBe(expectedStatus);
    };
    const writeLink = (thid: string, entry: typeof linkedIdentifier) => mutateLink(thid, '_batch', { data: [entry] }, '201');
    const assetId = buildSubjectIdentifierAssetId({
      codingSystem: source.codingSystem, jurisdiction: source.jurisdiction, codeValue: source.value, ...authority,
    });
    if (assigningAuthority) {
      expect(assetId).not.toBe(buildSubjectIdentifierAssetId({
        codingSystem: source.codingSystem, jurisdiction: source.jurisdiction, codeValue: source.value,
      }));
    }
    const fabric = fabricMode ? new ManageAssetSubjectIdentifier({ channelName: channelName!, chaincodeName }) : undefined;
    if (fabric) await expect(fabric.resolveIndexProvider(mspId!, assetId)).resolves.toBeUndefined();
    await writeLink('link-smart-runtime-patient', linkedIdentifier);
    if (fabric) {
      const pointer = await fabric.read(mspId!, assetId);
      expect(pointer).toEqual({ assetId, indexProviderDid: provider, createdAt: expect.any(Number), updatedAt: expect.any(Number) });
      expect(JSON.stringify(pointer)).not.toContain(source.value);
      expect(JSON.stringify(pointer)).not.toContain(subject);
    }

    const section = 'LOINC|48765-2';
    const medicationSection = 'LOINC|10160-0';
    const rule = {
      id: 'runtime-consent', [ClaimConsent.subject]: subject, [ClaimConsent.status]: ConsentStatuses.Active,
      [ClaimConsent.decision]: ConsentDecisions.Permit,
      [ClaimConsent.actorIdentifier]: byOrganization ? organization.organizationDid
        : `urn:iso:${publicSource ? '3166' : '3166-2'}:${organization.jurisdiction}`,
      [ClaimConsent.actorRole]: role,
      [ClaimConsent.action]: buildScopeSmartCompositionAccess({ subjectDid: subject, sections: [section] }),
      [ClaimConsent.purpose]: purpose,
    };
    const rules = [rule];
    if (purpose === HealthcareConsentPurposes.EmergencyTreatment) {
      rules.push({ ...rule, id: 'routine-consent', [ClaimConsent.purpose]: HealthcareConsentPurposes.Treatment });
    }
    await vaultRepository.put(vaultId, rules, getIndividualSectionId(subject, 'rules'));
    await vaultRepository.put(vaultId, [{
      id: 'runtime-composition', 'Composition.subject': subject,
      'Composition.section': animal ? `${section},${medicationSection}` : section,
    }], getIndividualSectionId(subject, 'composition'));
    await vaultRepository.put(vaultId, [{
      id: 'runtime-allergy', 'Composition.section': section,
      'AllergyIntolerance.patient': subject, 'AllergyIntolerance.code-text': summaryText,
      'AllergyIntolerance.clinical-status': 'active',
    }], getIndividualSectionId(subject, DataCollectionIds.allergies));

    if (animal) {
      await vaultRepository.put(vaultId, [{
        id: 'excluded-medication', 'Composition.section': medicationSection,
        'MedicationStatement.subject': subject, 'MedicationStatement.status': 'active',
        'MedicationStatement.medication-text': excludedMedication,
      }], getIndividualSectionId(subject, DataCollectionIds.medications));
    }

    const pdf = EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64;
    if (withPdf) {
      const documentId = 'synthetic-runtime-pdf';
      const bytes = Buffer.from(pdf, 'base64');
      const contentHash = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest());
      const claims = {
        [DocumentReferenceClaim.Identifier]: [documentId],
        [DocumentReferenceClaim.Subject]: [subject],
        [DocumentReferenceClaim.ContentType]: ['application/pdf'],
        [DocumentReferenceClaim.ContentHash]: [contentHash],
      };
      await vaultRepository.put(vaultId, [await kmsService.protectConfidentialData({
        id: clinicalDocumentAttachmentId(documentId, contentHash),
        status: EntityLifecycleStatus.Active,
        sequence: 0,
        contentType: ResourceTypesFhirR4.DocumentReference,
        content: { claims: { ...claims, [DocumentReferenceClaim.ContentData]: [pdf] } },
      }, vaultId)], getIndividualSectionId(subject, 'attachments'));
      await vaultRepository.put(vaultId, [{
        id: documentId,
        [DocumentReferenceClaim.Identifier]: documentId,
        [DocumentReferenceClaim.Subject]: subject,
        [DocumentReferenceClaim.ContentType]: 'application/pdf',
        [DocumentReferenceClaim.ContentHash]: contentHash,
        [CompositionClaim.Section]: section,
      }], getIndividualSectionId(subject, DataCollectionIds.documentReferences));
    }
    const verifiedIssuer = browser?.issuer ?? example.identity.issuer;
    const assertRegisteredSummary = async (allowed: boolean, reference = subject, chartSystem = source.system) => {
      if (!registeredGatewayMatch || !secureSubjectRequest) return;
      const thid = randomUUID();
      const path = identitiesPath.replace(/Subject$/u, 'Communication/_batch');
      const chartIdentifier = { system: chartSystem, value: source.value };
      const summary = buildIndividualSummaryRequestCommunication({
        subjectId: reference, requesterId: subject, recipient: provider, thid,
      });
      const evidence = { launch: example.launch, identity: example.identity,
        assignment: example.assignment, organization, identifier: chartIdentifier };
      const packed = await secureSubjectRequest.pack(thid, summary.body, evidence);
      const submitted = await request(app).post(path).set('Authorization', actor.authorizationHeader)
        .type('form').send({ request: packed });
      expect({ status: submitted.status, issue: submitted.body?.issue?.[0]?.code }).toMatchObject({ status: 202 });
      await request(app).post(`${path}-response`).set('Authorization', 'Bearer wrong-submitting-credential')
        .type('form').send({ request: await secureSubjectRequest.pack(thid, {}) }).expect(404);
      let terminal;
      const deadline = Date.now() + 45_000;
      do {
        const response = await request(app).post(`${path}-response`).set('Authorization', actor.authorizationHeader)
          .type('form').send({ request: await secureSubjectRequest.pack(thid, {}) });
        if (response.status !== 202) { terminal = response; break; }
        await new Promise(resolve => setTimeout(resolve, 100));
      } while (Date.now() < deadline);
      expect(terminal?.status).toBe(200);
      const decoded = await secureSubjectRequest.unpack(terminal!.text, thid);
      if (allowed) {
        expect(decoded.data?.[0]).toMatchObject({
          type: 'Bundle-summary-response-v1.0', response: { status: '200' },
          resource: { resourceType: 'Bundle', type: 'document' },
        });
        expect(JSON.stringify(decoded)).toContain(summaryText);
        if (withPdf) expect(decoded.data?.[0]).toMatchObject({ resource: { entry: expect.arrayContaining([{
          fullUrl: expect.any(String),
          resource: expect.objectContaining({
            resourceType: ResourceTypesFhirR4.DocumentReference,
            content: [{ attachment: { contentType: 'application/pdf', data: pdf } }],
          }),
        }]) } });
        expect(JSON.stringify(decoded)).not.toContain(excludedMedication);
      } else {
        expect(decoded.data?.[0]?.response?.status).toBe('403');
        expect(JSON.stringify(decoded)).not.toContain(summaryText);
        expect(JSON.stringify(decoded)).not.toContain(pdf);
      }
      expect(JSON.stringify(decoded)).not.toContain(source.value);
    };
    const assertRegisteredMatch = async (allowed: boolean | 'no-match', chartSystem = source.system) => {
      if (!registeredGatewayMatch || !secureSubjectRequest) return;
      const thid = randomUUID();
      const path = identitiesPath.replace(/Subject$/u, 'Patient/$match');
      const packed = await secureSubjectRequest.pack(thid, { data: [{
        type: 'Parameters', request: { method: 'POST', url: 'Patient/$match' },
        resource: {
          resourceType: 'Parameters',
          parameter: [
            { name: 'resource', resource: { resourceType: 'Patient', identifier: [{ system: chartSystem, value: source.value }] } },
            { name: 'onlyCertainMatches', valueBoolean: true },
          ],
        },
      }] }, { launch: example.launch, identity: example.identity, assignment: example.assignment, organization });
      const response = await request(app).post(path).set('Authorization', actor.authorizationHeader)
        .type('form').send({ request: packed });
      expect(response.status).toBe(200);
      const decoded = await secureSubjectRequest.unpack(response.text, thid);
      if (allowed === 'no-match') {
        expect(decoded).toMatchObject({ resourceType: 'Bundle', type: 'searchset', total: 0 });
        expect(decoded).not.toHaveProperty('entry');
      } else if (allowed) {
        expect(decoded).toMatchObject({ resourceType: 'Bundle', type: 'searchset', total: 1,
          entry: [{
            fullUrl: expect.stringMatching(/^urn:uuid:[a-f0-9-]{36}$/u),
            resource: {
              resourceType: 'Patient',
              id: expect.stringMatching(/^[a-f0-9-]{36}$/u),
              identifier: [{ system: 'urn:ietf:rfc:3986', value: subject }],
            },
            search: { mode: 'match', score: 1 },
          }] });
        const match = decoded.entry?.[0] as { fullUrl: string; resource: { id: string } };
        expect(match.fullUrl).toBe(`urn:uuid:${match.resource.id}`);
      } else {
        expect(decoded.data?.[0]?.response?.status).toBe('403');
        expect(JSON.stringify(decoded)).not.toContain(subject);
      }
      expect(JSON.stringify(decoded)).not.toContain(source.value);
    };
    const match = (identifierSystem = source.system) => request(app).post('/ehr-patient-matches/resolve').set('Authorization', `Bearer ${token}`)
      .query(nativeSummary ? { summaryFormat: 'org.hl7.fhir.r4' } : {})
      .send({ ...example, identifiers: [{ ...source, system: identifierSystem }],
        identity: { ...example.identity, issuer: verifiedIssuer }, organization });
    if (browser) {
      await browser.attach(app, registeredBrowser);
      await browser.verify(true);
    } else {
      const allowed = await match();
      expect(allowed.status).toBe(200);
      const entries = allowed.body?.summary?.entry;
      expect(entries).toHaveLength(nativeSummary ? 4 + Number(withPdf) : 2);
      const composition = entries[0].resource;
      const allergy = entries[1].resource;
      if (nativeSummary) {
        expect(allowed.body.summaryFormat).toBe('org.hl7.fhir.r4');
        for (const { fullUrl } of entries) {
          expect(fullUrl).toMatch(/^(?:https?:\/\/|urn:uuid:[a-f0-9-]{36}$)/iu);
        }
        expect(entries.find((entry: any) => entry.fullUrl === composition.subject.reference)?.resource)
          .toMatchObject({ resourceType: 'Patient' });
        expect(allergy.patient).toEqual(composition.subject);
        if (withPdf) {
          const attachment = entries.find((entry: any) => entry.resource.resourceType === ResourceTypesFhirR4.DocumentReference);
          expect(attachment?.resource.content[0].attachment.data).toBe(pdf);
        }
        expect(JSON.stringify(allowed.body.summary)).not.toContain(subject);
      }
      expect(allowed.text).not.toContain(source.value);
      if (animal) {
        expect(allowed.text).not.toContain(ownerContact);
        expect(allowed.text).not.toContain(excludedMedication);
      }
      expect(composition.resourceType).toBe('Composition');
      expect(allergy).toMatchObject({ id: 'runtime-allergy', code: { text: summaryText } });
      expect(allowed.body).toMatchObject({
        status: 'matched', subjectReference: subject, indexProviderDid: provider,
        summary: { type: 'document' },
      });
    }
    const assertDecision = async (authorized: boolean) => {
      await assertRegisteredMatch(authorized);
      await assertRegisteredSummary(authorized);
      if (browser) {
        await browser.verify(authorized);
        return;
      }
      const result = await match();
      expect(result.status).toBe(authorized ? 200 : 403);
      if (authorized) {
        expect(result.body).toMatchObject({ status: 'matched', summary: { type: 'document' } });
        expect(result.text).toContain(summaryText);
        expect(result.text).not.toContain(source.value);
      } else {
        expect(result.body).toEqual({ status: 'denied' });
      }
    };
    const rulesSection = getIndividualSectionId(subject, 'rules');
    await assertRegisteredMatch(true);
    await assertRegisteredSummary(true);
    await assertRegisteredSummary(false, `${provider}:individual:multibase:zDifferent`);
    if (hospital) {
      await assertRegisteredMatch('no-match', hospital.otherSystem);
      await assertRegisteredSummary(false, subject, hospital.otherSystem);
    }
    const verifyProvinceAndCountry = !animal && nativeSummary && !publicSource;
    let activeRule = rule;
    if (verifyProvinceAndCountry) {
      expect(organization.jurisdiction).toBe('CA-BC');
      await vaultRepository.put(vaultId, [{ ...rule, [ClaimConsent.actorIdentifier]: 'urn:iso:3166-2:CA-AB' }], rulesSection);
      await assertDecision(false);
      activeRule = { ...rule, [ClaimConsent.actorIdentifier]: 'urn:iso:3166:CA' };
      await vaultRepository.put(vaultId, [activeRule], rulesSection);
      await assertDecision(true);
    }
    await vaultRepository.put(vaultId, [{ ...activeRule, [ClaimConsent.status]: ConsentStatuses.Inactive }], rulesSection);
    await assertDecision(false);
    const expectedOutcomes = verifyProvinceAndCountry ? ['0', '0', '4', '4'] : ['0', '4'];
    browser?.verifyIcaReadback(expectedOutcomes.length);
    const audit = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(collection!, getIndividualSectionId(subject, 'index_audit'));
    const expectedAudit = [
      ...expectedOutcomes,
      ...(registeredGatewayMatch ? [...expectedOutcomes, ...expectedOutcomes]
        : registeredBrowserMatch ? expectedOutcomes.filter(outcome => outcome === '0') : []),
    ].sort();
    expect(audit).toHaveLength(expectedAudit.length);
    expect(audit.every(record => record.jwe && !record.content)).toBe(true);
    const auditClaims = await Promise.all(audit.map(async item =>
      (await kmsService.unprotectConfidentialData<{ claims: Record<string, string> }>(item, vaultId)).claims));
    expect(auditClaims.map(claims => claims['AuditEvent.outcome']).sort()).toEqual(expectedAudit);
    expect(auditClaims.map(claims => claims['AuditEvent.purposeOfEvent'])).toEqual(expectedAudit.map(() => purpose));
    expect(JSON.stringify(auditClaims)).not.toContain(source.value);
    expect(JSON.stringify(auditClaims)).not.toContain(pdf);
    if (fabric || assigningAuthority) {
      await writeLink('withdraw-smart-runtime-discovery', buildSubjectIdentityBundleEntry({
        subjectKind: kind, cardId: subject, codingSystem: source.codingSystem,
        jurisdiction: source.jurisdiction, codeValue: source.value, ...authority, discoveryPurposes: [],
      }));
      if (fabric) await expect(fabric.resolveIndexProvider(mspId!, assetId)).resolves.toBeUndefined();
      if (indexSector) {
        await expect(match()).resolves.toMatchObject({ status: 403, body: { status: 'denied' } });
      } else {
        const withdrawn = await match();
        expect(withdrawn.status).toBe(200);
        expect(withdrawn.body).toEqual({ status: 'no-link' });
      }
    }
    if (hospital) {
      const retainedIdentity = {
        subjectKind: kind, cardId: subject, codingSystem: hospital.codingSystem, jurisdiction: hospital.jurisdiction,
        codeValue: hospital.value, identifierSystem: hospital.otherSystem, discoveryPurposes: [purpose],
      };
      const retainedLink = buildSubjectIdentityBundleEntry(retainedIdentity);
      await writeLink('link-same-chart-in-other-hospital', retainedLink);
      const params = {
        card: subject, 'coding-system': hospital.codingSystem, jurisdiction: hospital.jurisdiction,
        'code-value': hospital.value, 'identifier-system': hospital.system,
      };
      const body = {
        resourceType: 'Parameters',
        parameter: Object.entries(params).map(([name, valueString]) => ({ name, valueString })),
      };
      await mutateLink('delete-qualified-chart-link', '_delete', body, '204');
      await mutateLink('retry-delete-qualified-chart-link', '_delete', body, '204');
      const identities = getIndividualSectionId(subject, 'subject-identities');
      const removed = await vaultRepository.get<ConfidentialStorageDoc>(collection!, assetId, identities);
      const retained = await vaultRepository.get<ConfidentialStorageDoc>(collection!, retainedLink.id!, identities);
      expect(removed?.status).not.toBe('active');
      expect(retained?.status).toBe('active');

      await vaultRepository.put(vaultId, [activeRule], rulesSection);
      await assertRegisteredMatch('no-match');
      await assertRegisteredMatch(true, hospital.otherSystem);
      const removedMatch = await match();
      expect(removedMatch.status).toBe(200);
      expect(removedMatch.body).toEqual({ status: 'no-link' });
      const retainedMatch = await match(hospital.otherSystem);
      expect(retainedMatch.status).toBe(200);
      expect(retainedMatch.body).toMatchObject({ status: 'matched', subjectReference: subject });
    }
  } finally {
    await browser?.close();
    await runtime?.shutdown();
    await new Promise<void>((resolve, reject) => ica.close(error => error ? reject(error) : resolve()));
    process.env = previous;
    resetServerConfig();
  }
}, browserRunner || fabricMode ? 160_000 : 25_000);
