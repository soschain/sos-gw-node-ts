// Flow contract: 1. Start the local Gateway and its in-memory provider directory. 2. Bind a synthetic health identifier or animal microchip through authenticated Subject/_batch. Public CSIRO mode reads only the published synthetic chart to provision this link. 3. Revalidate source authority from Professional and the Gateway through ICA's HTTP application. 4. Return the scoped clinical summary under current controller consent. 5. Revoke consent, prove HTTP denial and check the encrypted audit purpose and outcomes without carrying source identifiers.
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { buildSubjectIdentityBundleEntry } from 'sos-data-utils-ts/subject-identity';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import type { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { SUBJECT_INDEX_MATCH_EXAMPLE as routineExample } from '../../api-examples/subject-index.examples';
import { startServer, resetServerConfig } from '../../server';
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
import { AnimalIndividualRegistration, GatewayClaim } from '../../shared/gateway-claim-contract';
import { initializeTenantServicesConfig } from '../../utils/services';
import { getEnvSectionId } from '../../utils/section-env';
import { getIndividualSectionId } from '../../utils/individual-sections';
import { getTenantVaultId } from '../../utils/tenant';
import { testPayloadCreateTenant1 } from '../data/end-to-end.data';
import { testTenant1TenantId } from '../data/organization.data';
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
type BrowserFixture = Readonly<{
  issuer: string;
  icaUrl: string;
  attach(app: Awaited<ReturnType<typeof startServer>>['app']): Promise<void>;
  verify(authorized: boolean): Promise<void>;
  verifyIcaReadback(): void;
  close(): Promise<void>;
}>;
const treatments = [
  { name: 'routine physician', kind: 'person', role: HealthcareActorRoles.GeneralistMedicalPractitioner,
    purpose: HealthcareConsentPurposes.Treatment, byOrganization: false },
  { name: 'emergency physician', kind: 'person', role: HealthcareActorRoles.GeneralistMedicalPractitioner,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: false },
  { name: 'veterinarian in the verified province', kind: 'animal', role: HealthcareActorRoles.Veterinarian,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: false },
  { name: 'veterinary assistant at the verified clinic', kind: 'animal', role: HealthcareActorRoles.VeterinaryTechnicianOrAssistant,
    purpose: HealthcareConsentPurposes.EmergencyTreatment, byOrganization: true },
] as const;

const selectedTreatments = publicCsiro
  ? treatments.filter(item => item.name === 'emergency physician') : treatments;

it.each(selectedTreatments)('$name reads the authorized section and loses access after revocation', async ({ kind, role, purpose, byOrganization }) => {
  if (publicCsiro && !browserRunner) throw new Error('The public CSIRO case requires the CH Professional browser fixture.');
  const fixture = browserRunner ? await import(browserRunner) : undefined;
  const publicSource = publicCsiro ? await fixture.readPublicCsiroSyntheticChart() : undefined;
  const animal = kind === 'animal';
  const sector = animal ? DataspaceSectors.AnimalCare : DataspaceSectors.HealthCare;
  const vaultId = getTenantVaultId(sector, tenantId);
  const identitiesPath = `/${tenantId}/cds-ES/v1/${sector}/individual/org.hl7.fhir.api/Subject`;
  const organization = { ...routineExample.organization, sector,
    jurisdiction: publicSource?.identifier.jurisdiction ?? routineExample.organization.jurisdiction,
    verifiedUntil: '2099-12-11T18:00:00Z',
  };
  const summaryText = animal ? 'Synthetic animal allergy' : 'Synthetic routine allergy';
  const microchipSystem = 'urn:iso:std:iso:11784-11785';
  const example = {
    ...routineExample,
    launch: { clientId: `${routineExample.launch.clientId}-${purpose}`, purpose },
    identifiers: publicSource ? [publicSource.identifier]
      : animal ? [{ system: microchipSystem, codingSystem: microchipSystem, jurisdiction: '', value: '981020000123456' }]
      : routineExample.identifiers,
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
      browser = await fixture.startEhrBrowserFixture({ example, organization, serviceToken: token, icaToken, summaryText, forbiddenText: animal ? [ownerContact, excludedMedication] : [] });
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
          roles: { [`${roleSystem}|${roleCode}`]: role },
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

    const nativeSummary = purpose === HealthcareConsentPurposes.EmergencyTreatment;
    const match = () => request(app).post('/ehr-patient-matches/resolve').set('Authorization', `Bearer ${token}`)
      .query(nativeSummary ? { summaryFormat: 'org.hl7.fhir.r4' } : {})
      .send({ ...example, organization });
    if (browser) {
      await browser.attach(app);
      await browser.verify(true);
    } else {
      const allowed = await match();
      expect(allowed.status).toBe(200);
      const entries = allowed.body?.summary?.entry;
      expect(entries).toHaveLength(nativeSummary ? 4 : 2);
      const composition = entries[0].resource;
      const allergy = entries[1].resource;
      if (nativeSummary) {
        expect(allowed.body.summaryFormat).toBe('org.hl7.fhir.r4');
        expect(entries.find((entry: any) => entry.fullUrl === composition.subject.reference)?.resource)
          .toMatchObject({ resourceType: 'Patient' });
        expect(allergy.patient).toEqual(composition.subject);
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
