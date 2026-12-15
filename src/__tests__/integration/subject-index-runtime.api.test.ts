// Flow contract: 1. Start the normal local Gateway and its in-memory provider directory. 2. Bind a synthetic chart identifier through authenticated Subject/_batch. 3. In browser mode, independently revalidate source authority from Professional and the Gateway through ICA's HTTP application. 4. Return the scoped clinical summary for the registered routine or emergency purpose. 5. Revoke consent, prove HTTP denial and check the encrypted audit purpose and outcomes without carrying source identifiers.
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { buildSubjectIdentityBundleEntry } from 'sos-data-utils-ts/subject-identity';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { SUBJECT_INDEX_MATCH_EXAMPLE as routineExample } from '../../api-examples/subject-index.examples';
import { startServer, resetServerConfig } from '../../server';
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
import { GatewayClaim } from '../../shared/gateway-claim-contract';
import { initializeTenantServicesConfig } from '../../utils/services';
import { getEnvSectionId } from '../../utils/section-env';
import { getIndividualSectionId } from '../../utils/individual-sections';
import { getTenantVaultId } from '../../utils/tenant';
import { testPayloadCreateTenant1 } from '../data/end-to-end.data';
import { testTenant1TenantId } from '../data/organization.data';
import { configureAuthenticatedTestActor } from './helpers/authenticated-test-actor';

const provider = 'did:web:index.example.test';
const sector = GatewaySector.HEALTH_CARE;
const tenantId = testTenant1TenantId;
const vaultId = getTenantVaultId(sector, tenantId);
const individualId = '0dd2063e-6d67-4233-b07a-145bd51cef0e';
const subject = buildIndividualDidWeb({
  providerDidWeb: provider,
  secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
  secureIdValueIndividual: buildSecureIdValueIndividual({
    secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: individualId,
  }),
});
const organization = { ...routineExample.organization, verifiedUntil: '2099-12-11T18:00:00Z' };
const token = 'synthetic-index-runtime-bff-credential';
const icaToken = 'synthetic-index-runtime-ica-credential';
const summaryText = 'Synthetic routine allergy';
const browserRunner = process.env.SUBJECT_INDEX_BROWSER_FIXTURE;
type BrowserFixture = Readonly<{
  issuer: string;
  icaUrl: string;
  attach(app: Awaited<ReturnType<typeof startServer>>['app']): Promise<void>;
  verify(authorized: boolean): Promise<void>;
  verifyIcaReadback(): void;
  close(): Promise<void>;
}>;
const identitiesPath = `/${tenantId}/cds-ES/v1/${sector}/individual/org.hl7.fhir.api/Subject`;

it.each([HealthcareConsentPurposes.Treatment, HealthcareConsentPurposes.EmergencyTreatment])('%s reads a linked identifier and denies after revocation', async purpose => {
  const example = {
    ...routineExample,
    launch: { clientId: `${routineExample.launch.clientId}-${purpose}`, purpose },
  };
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
    if (browserRunner) {
      const fixture = await import(browserRunner);
      browser = await fixture.startEhrBrowserFixture({ example, organization, serviceToken: token, icaToken, summaryText });
      expect(browser?.icaUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/organization-domains\/resolve$/u);
    }
    Object.assign(process.env, {
      NODE_ENV: 'test', NETWORK_MODE: 'test', DEPLOYMENT_ENV: 'test', SECURITY_MODE: 'demo',
      DB_PROVIDER: 'mem', STORAGE_PROVIDER: 'mem', QUEUE_PROVIDER: 'mem', LEDGER_PROVIDER_DEFAULT: 'mem',
      LEDGER_PROVIDER_MAP: '', SECTORS_ALLOWED: sector, JSON_LEGACY: 'true',
      ORG_HOST_LEGAL_NAME: 'Gateway Host Services', ORG_HOST_JURISDICTION: 'ES', ORG_HOST_ID_TYPE: 'TAX',
      ORG_HOST_ID_VALUE: 'A0011223344', ORG_HOST_ADMIN_EMAIL: 'admin@host.com', ORG_HOST_ADMIN_UID: 'host-admin-001',
      ORG_HOST_ADMIN_ROLE: 'ISCO-08|1111',
      SUBJECT_IDENTIFIER_LEDGER_ENABLED: 'true', SUBJECT_INDEX_PROVIDER_DID: provider,
      SUBJECT_INDEX_ICA_LOOKUP_URL: browser?.icaUrl ?? `http://127.0.0.1:${(ica.address() as AddressInfo).port}/organization-domains/resolve`,
      SUBJECT_INDEX_ICA_LOOKUP_TOKEN: icaToken, SUBJECT_INDEX_MATCH_SERVICE_TOKEN: token,
      SUBJECT_INDEX_MATCH_PROFILES_JSON: JSON.stringify({
        [browser?.issuer ?? example.identity.issuer]: {
          sector, clientPurposes: { [example.launch.clientId]: example.launch.purpose }, sections: ['LOINC|48765-2'],
          roles: { 'http://snomed.info/sct|59058001': HealthcareActorRoles.GeneralistMedicalPractitioner },
          identifierSystems: { [example.identifiers[0].system]: {
            codingSystem: example.identifiers[0].codingSystem, jurisdiction: example.identifiers[0].jurisdiction,
          } },
        },
      }),
    });
    const actor = await configureAuthenticatedTestActor({ actorDid: subject });
    resetServerConfig();
    runtime = await startServer({ listen: false });
    const { app, kmsService, vaultRepository, tenantManager } = runtime;
    await kmsService.provisionKeys(vaultId);
    const claims = { ...testPayloadCreateTenant1.body.data[0].resource.meta.claims, [SchemaOrgServiceClaim.Category]: sector };
    const tenant = await kmsService.protectConfidentialData({
      id: vaultId, sequence: 0, status: 'active',
      content: { claims, didConfig: { service: initializeTenantServicesConfig(sector) },
        didDocument: { id: provider, '@context': 'https://www.w3.org/ns/did/v1' } },
    }, 'host');
    await vaultRepository.put(resolveHostPhysicalCollectionName(), [tenant], getEnvSectionId('tenants'));
    const collection = await tenantManager.getCollectionName(vaultId);
    expect(collection).toEqual(expect.any(String));
    const patient = await kmsService.protectConfidentialData({
      id: individualId, sequence: 0, status: 'active', content: { claims: { [GatewayClaim.OrganizationDid]: subject } },
    }, vaultId);
    await vaultRepository.put(collection!, [patient], getEnvSectionId('individual'));
    const source = example.identifiers[0];
    const linkedIdentifier = buildSubjectIdentityBundleEntry({
      subjectKind: 'person', cardId: subject, codingSystem: source.codingSystem,
      jurisdiction: source.jurisdiction, codeValue: source.value,
      discoveryPurposes: [purpose],
    });

    const thid = 'link-smart-runtime-patient';
    const accepted = await request(app).post(`${identitiesPath}/_batch`).set('Authorization', actor.authorizationHeader)
      .send({ thid, body: { data: [linkedIdentifier] } });
    expect(accepted.status).toBe(202);
    let written;
    for (let attempt = 0; attempt < 20; attempt++) {
      const result = await request(app).post(`${identitiesPath}/_batch-response`).set('Authorization', actor.authorizationHeader).send({ thid });
      if (result.status !== 202) { written = result; break; }
      await new Promise(resolve => setTimeout(resolve, 35));
    }
    expect(written?.status).toBe(200);
    expect(written?.body?.data?.[0]?.response?.status).toBe('201');

    const section = 'LOINC|48765-2';
    const rule = {
      id: 'runtime-consent', [ClaimConsent.subject]: subject, [ClaimConsent.status]: ConsentStatuses.Active,
      [ClaimConsent.decision]: ConsentDecisions.Permit, [ClaimConsent.actorIdentifier]: 'urn:iso:3166-2:CA-BC',
      [ClaimConsent.actorRole]: HealthcareActorRoles.GeneralistMedicalPractitioner,
      [ClaimConsent.action]: buildScopeSmartCompositionAccess({ subjectDid: subject, sections: [section] }),
      [ClaimConsent.purpose]: purpose,
    };
    const rules = [rule];
    if (purpose === HealthcareConsentPurposes.EmergencyTreatment) {
      rules.push({ ...rule, id: 'routine-consent', [ClaimConsent.purpose]: HealthcareConsentPurposes.Treatment });
    }
    await vaultRepository.put(vaultId, rules, getIndividualSectionId(subject, 'rules'));
    await vaultRepository.put(vaultId, [{
      id: 'runtime-composition', 'Composition.subject': subject, 'Composition.section': section,
    }], getIndividualSectionId(subject, 'composition'));
    await vaultRepository.put(vaultId, [{
      id: 'runtime-allergy', 'Composition.section': section,
      'AllergyIntolerance.patient': subject, 'AllergyIntolerance.code-text': summaryText,
    }], getIndividualSectionId(subject, DataCollectionIds.allergies));

    const match = () => request(app).post('/ehr-patient-matches/resolve').set('Authorization', `Bearer ${token}`)
      .send({ ...example, organization });
    if (browser) {
      await browser.attach(app);
      await browser.verify(true);
    } else {
      const allowed = await match();
      expect(allowed.status).toBe(200);
      expect(allowed.body).toMatchObject({
        status: 'matched', subjectReference: subject, indexProviderDid: provider,
        summary: { entry: [
          { resource: { resourceType: 'Composition' } },
          { resource: { id: 'runtime-allergy', code: { text: summaryText } } },
        ] },
      });
    }
    await vaultRepository.put(vaultId, [{ ...rule, [ClaimConsent.status]: ConsentStatuses.Inactive }], getIndividualSectionId(subject, 'rules'));
    if (browser) {
      await browser.verify(false);
      browser.verifyIcaReadback();
    } else {
      const denied = await match();
      expect(denied.status).toBe(403);
      expect(denied.body).toEqual({ status: 'denied' });
    }
    const audit = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(collection!, getIndividualSectionId(subject, 'index_audit'));
    expect(audit).toHaveLength(2);
    const auditClaims = await Promise.all(audit.map(async item =>
      (await kmsService.unprotectConfidentialData<{ claims: Record<string, string> }>(item, vaultId)).claims));
    expect(auditClaims.map(claims => claims['AuditEvent.outcome']).sort()).toEqual(['0', '4']);
    expect(auditClaims.map(claims => claims['AuditEvent.purposeOfEvent'])).toEqual([purpose, purpose]);
  } finally {
    await browser?.close();
    await runtime?.shutdown();
    await new Promise<void>((resolve, reject) => ica.close(error => error ? reject(error) : resolve()));
    process.env = previous;
    resetServerConfig();
  }
}, browserRunner ? 160_000 : 25_000);
