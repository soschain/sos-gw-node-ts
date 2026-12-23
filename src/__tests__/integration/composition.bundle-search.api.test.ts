// Flow contract: clinical ingestion and scoped summary readback preserve the native FHIR graph, retire direct individual Composition HTTP writes and polling, keep PDF bytes out of the document index, and include them only in an authorized clinical section.
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
// Ingest clinical sections, read the current summary, delete one
// exact authored resource through a batch, then prove operational and permitted
// Digital Twin readback no longer contains it.
// Authorization invariant: creator identity and Communication.subject match.
// Persistence invariant: delete changes current views while audit/history and
// the separate consent/offboarding lifecycle contracts remain intact.
// TDD contract: write this test red first; make it green only with complete behavior.
import { invokeExpress } from './helpers/invokeExpress';
import { CompositionManager } from '../../managers/CompositionManager';
import { createHash } from 'crypto';
import { buildSha3_384EvidenceContentIdFromDigest } from 'antifraud-data-utils-ts/identity-assurance';
import { Isco08Hl7CodingSystem, readIsco08Code } from 'antifraud-data-utils-ts/isco-08';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract';
import { JobStatus } from 'sos-data-utils-ts/confidential-job';
import { BlockchainAdapterMem } from '../../adapters/BlockchainAdapterMem';
import { readFileSync } from 'fs';
import { getTenantVaultId, generateTenantCollectionNameFromClaims } from '../../utils/tenant';
import { SchemaOrgOrganizationClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { testPayloadCreateTenant1 } from '../data/end-to-end.data';
import { initializeTenantServicesConfig } from '../../utils/services';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { startServer, resetServerConfig } from '../../server';
import { getEnvSectionId } from '../../utils/section-env';
import { getSubjectScopedSectionId } from '../../utils/individual-sections';
import { ResourceTypesFhirR4 } from "fhir-data-utils-ts/constants";
import { FhirCodeSystem } from 'fhir-data-utils-ts/observation-claims';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { CodingSystem, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { CompositionAttesterModes, DocumentReferenceClaim } from "fhir-data-utils-ts/claims";
import { testTenant1TenantId } from '../data/organization.data';
import {
  getDigitalTwinSubjectAliasSectionId,
  getOrCreateDigitalTwinSubjectId,
} from '../../utils/digital-twin-research-projection';
import { buildIndividualDidWeb, buildOrganizationDidWeb, buildProfessionalDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { GatewayClaim } from '../../shared/gateway-claim-contract';
import {
  EXAMPLE_HOST_PUBLIC_HOSTNAME,
  EXAMPLE_ROUTE_VERSION,
  EXAMPLE_PROFESSIONAL_DID,
  EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN,
  EXAMPLE_KYC_CONTROLLER_USER_UUID,
  EXAMPLE_KYC_CONTROLLER_UUID,
  EXAMPLE_SUBJECT_DID,
  EXAMPLE_TENANT_SERVICE_DID,
} from 'sos-data-utils-ts/gateway-flow-examples';
import { FhirIpsCreatorKinds } from 'sos-data-utils-ts/clinical-creator-contract';
import { getClinicalCreatorBindingsSectionId } from '../../utils/ips-bundle';
import { extractBundleSearchResources } from "sos-sdk-core-ts/gateway-response-reader";
import { ExampleEmployeeEmails, ExampleEmployeeRoles } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { ClaimConsent, ConsentStatuses } from "fhir-data-utils-ts/claims";
import { CommunicationClaim } from "fhir-data-utils-ts/claims";
import { ServiceCapability } from 'sos-data-utils-ts/service-capabilities';
import { EXAMPLE_INTER_TENANT_ACCESS_CONTRACT_PROVIDER_ORGANIZATION_URN } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64 } from 'sos-data-utils-ts/gateway-flow-examples';
import {
  DEMO_SMART_ACCESS_LOCAL_IDS,
  buildDemoResearchPermitByRoleConsent,
} from '../data/demo-smart-access-local-network.data';
import { submitConsentRuleAndPoll } from './helpers/consent-flow';

describe('Composition Bundle _search API (integration)', () => {
  function createDemoBearer(payload: Record<string, unknown>): string {
    return [
      Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url'),
      Buffer.from(JSON.stringify(payload)).toString('base64url'),
      'demo',
    ].join('.');
  }

  function loadIpsAllSectionsFixture(subjectDid: string): any {
    // Official HL7 IPS fixture used to feed individual, mirror into digitaltwin,
    // and verify section-first `Composition/_search` behavior end to end:
    // https://build.fhir.org/ig/HL7/fhir-ips/en/Bundle-bundle-ips-all-sections.json.html
    const fixturePath = createRequire(import.meta.url).resolve('fhir-data-utils-ts/fixtures/fhir-ips-bundle-all-sections.json');
    const bundle = JSON.parse(readFileSync(fixturePath, 'utf8'));
    for (const entry of Array.isArray(bundle?.entry) ? bundle.entry : []) {
      const resource = entry?.resource;
      if (!resource || typeof resource !== 'object') continue;

      if (resource?.subject?.reference) {
        resource.subject.reference = subjectDid;
      }
      if (resource?.patient?.reference) {
        resource.patient.reference = subjectDid;
      }
      if (resource?.resourceType === 'Composition') {
        // Imported IPS provenance belongs to the external exporting source.
        // The local controller is deliberately not rewritten as its author.
        resource.author = [{ reference: EXAMPLE_INTER_TENANT_ACCESS_CONTRACT_PROVIDER_ORGANIZATION_URN }];
        resource.attester = [{
          mode: CompositionAttesterModes.Professional,
          party: { reference: `urn:uuid:${EXAMPLE_KYC_CONTROLLER_UUID}` },
        }];
      }
      if (resource?.medicationCodeableConcept?.coding?.[0]) {
        resource.medicationCodeableConcept.coding[0].userSelected = true;
        resource.medicationCodeableConcept.text ||= resource.medicationCodeableConcept.coding[0].display;
      }
      if (resource?.code?.coding?.[0]) {
        resource.code.coding[0].userSelected = true;
        resource.code.text ||= resource.code.coding[0].display;
      }
      if (resource?.vaccineCode?.coding?.[0]) {
        resource.vaccineCode.coding[0].userSelected = true;
        resource.vaccineCode.text ||= resource.vaccineCode.coding[0].display;
      }
      if (resource?.category?.[0]?.coding?.[0]) {
        resource.category[0].coding[0].userSelected = true;
        resource.category[0].text ||= resource.category[0].coding[0].display;
      }
    }
    return bundle;
  }

  /**
   * Veterinary document fixture for the research-summary boundary. The animal
   * is the individual subject; no human Patient fixture is repurposed. The
   * terminology fields deliberately carry three independent values: canonical
   * `system|code`, selected display, and confirmed local authored text. The
   * latter two are source evidence, not authoritative research terminology.
   */
  function buildVeterinaryResearchSummaryFixture(subjectDid: string): any {
    const medicationId = 'animal-medication-statement-001';
    const observationId = 'animal-temperature-observation-001';
    const compositionId = 'animal-clinical-composition-001';
    return {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: 'document',
      timestamp: '2026-06-26T10:00:00Z',
      entry: [
        {
          fullUrl: `urn:uuid:${compositionId}`,
          resource: {
            resourceType: ResourceTypesFhirR4.Composition,
            id: compositionId,
            status: 'final',
            type: { coding: [{ system: 'http://loinc.org', code: '60591-5', display: 'Patient summary Document' }] },
            subject: { reference: subjectDid },
            date: '2026-06-26T10:00:00Z',
            author: [{ reference: EXAMPLE_INTER_TENANT_ACCESS_CONTRACT_PROVIDER_ORGANIZATION_URN }],
            attester: [{
              mode: CompositionAttesterModes.Professional,
              party: { reference: `urn:uuid:${EXAMPLE_KYC_CONTROLLER_UUID}` },
            }],
            title: 'Veterinary clinical summary',
            section: [
              {
                title: HealthcareCoreSections.HistoryOfMedicationUse.titleEn,
                code: { coding: [{
                  system: HealthcareCoreSections.HistoryOfMedicationUse.system,
                  code: HealthcareCoreSections.HistoryOfMedicationUse.code,
                }] },
                entry: [{ reference: `MedicationStatement/${medicationId}` }],
              },
              {
                title: HealthcareCoreSections.VitalSigns.titleEn,
                code: { coding: [{
                  system: HealthcareCoreSections.VitalSigns.system,
                  code: HealthcareCoreSections.VitalSigns.code,
                }] },
                entry: [{ reference: `Observation/${observationId}` }],
              },
            ],
          },
        },
        {
          fullUrl: `urn:uuid:${medicationId}`,
          resource: {
            resourceType: ResourceTypesFhirR4.MedicationStatement,
            id: medicationId,
            status: 'active',
            subject: { reference: subjectDid },
            effectiveDateTime: '2026-06-26T09:00:00Z',
            language: 'es',
            medicationCodeableConcept: {
              text: 'Ibuprofeno',
              coding: [{
                system: 'http://snomed.info/sct',
                code: '387207008',
                display: 'Ibuprofen',
                userSelected: true,
              }],
            },
          },
        },
        {
          fullUrl: `urn:uuid:${observationId}`,
          resource: {
            resourceType: ResourceTypesFhirR4.Observation,
            id: observationId,
            status: 'final',
            subject: { reference: subjectDid },
            effectiveDateTime: '2026-06-26T09:30:00Z',
            language: 'es',
            code: {
              text: 'Temperatura corporal',
              coding: [{
                system: 'http://loinc.org',
                code: '8310-5',
                display: 'Body temperature',
                userSelected: true,
              }],
            },
            valueQuantity: { value: 38.2, unit: 'Cel', system: 'http://unitsofmeasure.org', code: 'Cel' },
          },
        },
      ],
    };
  }

  afterEach(() => {
    resetServerConfig();
  });

  it('supports Bundle/_search over document bundles with composition.subject and composition.section', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = 'did:web:api.acme.org:individual:123';
      const sectionCode = 'LOINC|60591-5';
      const submittedComposition = {
        type: 'Composition',
        request: { method: 'POST' },
        resource: {
          resourceType: 'Composition',
          id: 'composition-001',
          meta: {
            claims: {
              '@context': 'org.hl7.fhir.r4',
              'Composition.identifier': 'urn:uuid:composition-001',
              'Composition.subject': subjectDid,
              'Composition.section': sectionCode,
              'Composition.author': EXAMPLE_INTER_TENANT_ACCESS_CONTRACT_PROVIDER_ORGANIZATION_URN,
              'Composition.date': '2026-05-16T10:00:00Z',
              'Composition.type': 'LOINC|60591-5',
            },
          },
        },
      };

      for (const format of ['org.hl7.fhir.r4', 'org.hl7.fhir.api', 'org.schema']) {
        const path = `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/${format}/Composition`;
        const headers = { 'content-type': 'application/json', authorization: 'Bearer demo-token' };
        const retired = await invokeExpress(app, {
          method: 'POST', url: `${path}/_batch`, headers,
          body: { thid: 'retired-composition-submit', body: { data: [submittedComposition] } },
        });
        expect(retired.status).toBe(410);
        for (const method of ['POST', 'GET'] as const) {
          const poll = await invokeExpress(app, {
            method, url: `${path}/_batch-response`, headers,
            body: { thid: 'retired-composition-submit' },
          });
          expect(poll.status).toBe(410);
        }
      }

      const internalManager = new CompositionManager(vaultRepository, undefined, tenantManager, kmsService);
      const internalJob = {
        id: REPOSITORY_SAFE_EXAMPLES.resourceUuid, sequence: 0, status: JobStatus.SENT, createdAtTimestamp: Date.now(),
        tenantId: testTenant1TenantId,
        jurisdiction: 'ES',
        sector: GatewaySector.HEALTH_CARE,
        section: 'individual',
        format: 'org.hl7.fhir.r4',
        resourceType: ResourceTypesFhirR4.Composition,
        action: '_batch',
        content: {
          thid: 'internal-composition-batch', jti: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
          iss: EXAMPLE_PROFESSIONAL_DID, aud: EXAMPLE_TENANT_SERVICE_DID,
          type: 'application/bundle-api+json', body: { data: [submittedComposition] },
        },
      } satisfies Parameters<CompositionManager['process']>[0];
      const created = await internalManager.process(structuredClone(internalJob));
      expect(created.body).toMatchObject({ resourceType: 'Bundle', data: [{ response: { status: '201' } }] });

      const overwrite = await internalManager.process({
        ...internalJob, content: { ...internalJob.content, thid: 'internal-composition-overwrite' },
      });
      expect(overwrite.body).toMatchObject({ data: [{ response: { status: '403' } }] });
      expect(JSON.stringify(overwrite.body)).toContain('repeated author URN');

      const thidSearch = 'bundle-search-001';
      const searchResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: thidSearch,
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: {
                  method: 'GET',
                  url: `Bundle?type=document&composition.subject=${encodeURIComponent(subjectDid)}&composition.section=${encodeURIComponent(sectionCode)}`,
                },
              },
            ],
          },
        },
      });
      expect(searchResp.status).toBe(202);

      let searchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: thidSearch },
        });
        if (pollResp.status === 200) {
          searchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(searchPayload?.resourceType).toBe('Bundle');
      expect(searchPayload?.data?.[0]?.response?.status).toBe('200');
      expect(searchPayload?.total).toBeGreaterThanOrEqual(1);
      expect(extractBundleSearchResources(searchPayload).length).toBeGreaterThanOrEqual(1);
    } finally {
      queueAdapter.stop();
    }
  });

  it('supports Bundle/_search for IPS documents while excluding selected sections', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = 'did:web:api.acme.org:individual:ips-excluded-sections-001';
      const ipsType = `${HealthcareCoreSections.PatientSummaryDocument.system}|${HealthcareCoreSections.PatientSummaryDocument.code}`;
      const compositionSectionId = getSubjectScopedSectionId(subjectDid, 'individual', 'composition');
      const practitionerIdentifier = `urn:uuid:${EXAMPLE_KYC_CONTROLLER_USER_UUID}`;
      const practitionerRoleIdentifier = `urn:uuid:${EXAMPLE_KYC_CONTROLLER_UUID}`;

      await vaultRepository.put(tenantVaultId, [{
        id: practitionerRoleIdentifier,
        kind: FhirIpsCreatorKinds.Professional,
        actorIdentifier: practitionerIdentifier,
        authorIdentifier: practitionerRoleIdentifier,
        ownerIdentifier: EXAMPLE_TENANT_SERVICE_DID,
        role: EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN,
        actorDids: [EXAMPLE_PROFESSIONAL_DID],
      } as any], getClinicalCreatorBindingsSectionId());

      await vaultRepository.put(
        tenantVaultId,
        [
          {
            id: 'composition-medications-001',
            '@context': 'org.hl7.fhir.r4',
            'Composition.identifier': 'urn:uuid:composition-medications-001',
            'Composition.subject': subjectDid,
            'Composition.section': HealthcareCoreSections.HistoryOfMedicationUse.attributeValue,
            'Composition.author': EXAMPLE_PROFESSIONAL_DID,
            'Composition.date': '2026-05-16T10:00:00Z',
            'Composition.type': ipsType,
          } as any,
          {
            id: 'composition-allergies-001',
            '@context': 'org.hl7.fhir.r4',
            'Composition.identifier': 'urn:uuid:composition-allergies-001',
            'Composition.subject': subjectDid,
            'Composition.section': HealthcareCoreSections.AllergiesAndIntolerances.attributeValue,
            'Composition.author': EXAMPLE_PROFESSIONAL_DID,
            'Composition.date': '2026-05-16T11:00:00Z',
            'Composition.type': ipsType,
          } as any,
        ],
        compositionSectionId,
      );

      const thidSearch = 'bundle-search-ips-exclude-001';
      const searchResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: thidSearch,
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: {
                  method: 'GET',
                  url:
                    `Bundle?type=document&composition.subject=${encodeURIComponent(subjectDid)}`
                    + `&composition.type=${encodeURIComponent(ipsType)}`
                    + `&composition.section:not=${encodeURIComponent(HealthcareCoreSections.AllergiesAndIntolerances.attributeValue)}`,
                },
              },
            ],
          },
        },
      });
      expect(searchResp.status).toBe(202);

      let searchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: thidSearch },
        });
        if (pollResp.status === 200) {
          searchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(searchPayload?.resourceType).toBe('Bundle');
      expect(searchPayload?.data?.[0]?.response?.status).toBe('200');
      expect(searchPayload?.data?.[0]?.resource?.resourceType).toBe('Bundle');
      expect(searchPayload?.data?.[0]?.resource?.type).toBe('document');
      expect(searchPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.resourceType).toBe('Composition');
      expect(searchPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.section).toHaveLength(1);
      expect(
        searchPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.section?.[0]?.code?.coding?.[0]?.code,
      ).toBe(HealthcareCoreSections.HistoryOfMedicationUse.code);
      expect(searchPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.author)
        .toEqual([{ reference: EXAMPLE_TENANT_SERVICE_DID }]);
      expect(searchPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.attester)
        .toEqual([{
          mode: CompositionAttesterModes.Professional,
          party: { reference: practitionerRoleIdentifier },
        }]);
      expect(searchPayload?.data?.[0]?.resource?.entry).toEqual(expect.arrayContaining([
        expect.objectContaining({
          fullUrl: practitionerIdentifier,
          resource: expect.objectContaining({ resourceType: ResourceTypesFhirR4.Practitioner }),
        }),
        expect.objectContaining({
          fullUrl: practitionerRoleIdentifier,
          resource: expect.objectContaining({ resourceType: ResourceTypesFhirR4.PractitionerRole }),
        }),
      ]));
    } finally {
      queueAdapter.stop();
    }
  });

  it.each(['historical', 'protected', 'different subject', 'ledger rejected', 'versions', 'bundle versions', 'unsigned device collection'])('checks Communication attachment handling for %s', async (storage) => {
    process.env.NODE_ENV = 'test';
    process.env.NETWORK_MODE = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService, blockchainAdapter } = await startServer({
      listen: false,
      ...(storage === 'unsigned device collection' && { patientDeviceCatalog: async () => [] }),
    });
    const server = createServer(app);
    try {
      await new Promise<void>((resolve, reject) => server.listen(0, '127.0.0.1', resolve).once('error', reject));
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing local Gateway address');
      const post = async (url: string, body: unknown) => {
        const response = await fetch(`http://127.0.0.1:${address.port}${url}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
          body: JSON.stringify(body),
        });
        return { status: response.status, text: await response.text() };
      };
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = EXAMPLE_SUBJECT_DID;
      const route = `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4`;
      const pdf = Buffer.from('%PDF-1.7\n%%EOF\n');
      const cid = storage === 'historical'
        // Fixed legacy search value deliberately exercises readback of a historical CID.
        ? 'zb2rhfJk6M9MHiMagUhM6YJ6R7Sx9nN2m7r8cfDkQ2uYbGxZq'
        : buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(pdf).digest());
      const sectionId = getSubjectScopedSectionId(subjectDid, 'individual', 'document-references');
      if (storage === 'unsigned device collection') {
        const thid = 'unsigned-device-collection';
        const collection = { resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.collection,
          entry: [{ resource: { resourceType: ResourceTypesFhirR4.Observation, id: REPOSITORY_SAFE_EXAMPLES.resourceUuid } }] };
        const [, code] = HealthcareCoreSections.MedicalDevices.attributeValue.split('|');
        const submitted = await post(`${route}/Communication/_batch`, {
          thid,
          iss: EXAMPLE_TENANT_SERVICE_DID,
          body: { resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.batch, entry: [{
            request: { method: 'POST', url: ResourceTypesFhirR4.Communication },
            resource: {
              resourceType: ResourceTypesFhirR4.Communication, status: 'completed', subject: { reference: subjectDid },
              topic: { coding: [{ system: FhirCodeSystem.Loinc, code }] },
              payload: [{ contentAttachment: { contentType: 'application/fhir+json', data: Buffer.from(JSON.stringify(collection)).toString('base64') } }],
            },
          }] },
        });
        expect(submitted.status).toBe(202);
        let reply;
        for (let attempt = 0; attempt < 50; attempt += 1) {
          reply = await post(`${route}/Communication/_batch-response`, { thid });
          if (reply.status === 200) break;
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        expect(reply?.status).toBe(200);
        expect(JSON.parse(reply!.text)).toMatchObject({ data: [{ response: { status: '403' } }] });
        for (const section of ['document-references', 'attachments', 'patient-device-observations']) {
          await expect(vaultRepository.listContainersInSection(tenantVaultId, getSubjectScopedSectionId(subjectDid, 'individual', section))).resolves.toEqual([]);
        }
        return;
      }
      if (storage === 'versions' || storage === 'bundle versions') {
        const identifier = `urn:uuid:${REPOSITORY_SAFE_EXAMPLES.resourceUuid}`;
        const jsonBundle = storage === 'bundle versions';
        const versions = jsonBundle
          ? [true, false].map(active => Buffer.from(JSON.stringify({
            resourceType: 'Bundle',
            type: 'document',
            entry: [
              { resource: { resourceType: 'Composition', identifier: { value: identifier }, subject: { reference: subjectDid } } },
              { resource: { resourceType: 'Patient', id: REPOSITORY_SAFE_EXAMPLES.resourceUuid, active } },
            ],
          })))
          : [pdf, Buffer.from('%PDF-1.7\n% second version\n%%EOF\n')];
        const cids = versions.map(bytes =>
          buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()),
        );
        const exchange = async (operation: string, thid: string, body: object) => {
          expect((await post(`${route}/${operation}`, { thid, body })).status).toBe(202);
          for (let attempt = 0; attempt < 50; attempt += 1) {
            const response = await post(`${route}/${operation}-response`, { thid });
            if (response.status === 200) return JSON.parse(response.text);
            await new Promise(resolve => setTimeout(resolve, 50));
          }
          throw new Error(`Timed out waiting for ${operation}`);
        };
        const sendVersion = (thid: string, bytes: Buffer, documentIdentifier: string, sourceDate: string, flat = false) =>
          exchange('Communication/_batch', thid, {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [{
              request: { method: 'POST', url: 'Communication' },
              resource: {
                resourceType: 'Communication',
                status: 'completed',
                subject: { reference: subjectDid },
                payload: [{
                  contentAttachment: {
                    contentType: 'application/fhir+json',
                    data: jsonBundle ? bytes.toString('base64') : Buffer.from(JSON.stringify({
                      resourceType: 'DocumentReference',
                      date: sourceDate,
                      ...(flat ? { meta: { claims: {
                        [DocumentReferenceClaim.Identifier]: [documentIdentifier],
                        [DocumentReferenceClaim.Subject]: [subjectDid],
                      } } } : {
                        identifier: [{ value: documentIdentifier }],
                        subject: { reference: subjectDid },
                      }),
                      content: [{ attachment: { contentType: 'application/pdf', data: bytes.toString('base64') } }],
                    })).toString('base64'),
                  },
                }],
              },
            }],
          });
        const findVersions = async (thid: string) => {
          const result = await exchange('Bundle/_search', thid, {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [{
              request: {
                method: 'GET',
                url: `DocumentReference?subject=${encodeURIComponent(subjectDid)}&identifier=${encodeURIComponent(identifier)}`,
              },
            }],
          });
          expect(result?.data?.[0]?.response?.status).toBe('200');
          return extractBundleSearchResources(result);
        };
        const first = await sendVersion('register-original-document', versions[0], identifier, '2026-04-02T12:00:00Z');
        expect(first?.data?.[0]?.response).toMatchObject({ status: '200' });
        const revised = await sendVersion('register-current-document', versions[1], identifier, '2026-04-01T12:00:00Z', true);
        expect(revised?.data?.[0]?.response).toMatchObject({ status: '200' });
        const replay = await sendVersion('replay-original-document', versions[0], identifier, '2026-04-03T12:00:00Z');
        expect(replay?.data?.[0]?.response).toMatchObject({ status: '200' });
        const rows = await findVersions('search-document-version-history');
        expect(rows).toHaveLength(2);
        expect(new Set(rows.map(row => row.id)).size).toBe(2);
        const metadata = rows.map(row => row.meta as { claims: Record<string, string[]> });
        // A replay and a source-supplied date cannot change registration order.
        expect(metadata.map(item => item.claims[DocumentReferenceClaim.ContentHash][0])).toEqual([cids[1], cids[0]]);
        const attachments = await vaultRepository.getContainersInSection<any>(
          tenantVaultId, getSubjectScopedSectionId(subjectDid, 'individual', 'attachments'),
        );
        const storedBytes = await Promise.all(attachments.map(async attachment =>
          (await kmsService.unprotectConfidentialData<{ claims: Record<string, string[]> }>(attachment, tenantVaultId))
            .claims[DocumentReferenceClaim.ContentData][0],
        ));
        expect(storedBytes).toHaveLength(2);
        expect(storedBytes).toEqual(expect.arrayContaining(versions.map(bytes => bytes.toString('base64'))));
        for (const { claims } of metadata) {
          expect(claims[DocumentReferenceClaim.Identifier]).toEqual([identifier]);
          expect(claims[DocumentReferenceClaim.ContentData]).toBeUndefined();
        }
        return;
      }
      if (storage === 'historical') {
        await vaultRepository.put(tenantVaultId, [{
          id: 'documentreference-001',
          '@context': 'org.hl7.fhir.r4',
          [DocumentReferenceClaim.Subject]: subjectDid,
          [DocumentReferenceClaim.Identifier]: 'urn:uuid:docref-001',
          [DocumentReferenceClaim.ContentHash]: cid,
          [DocumentReferenceClaim.ContentType]: 'application/pdf',
        }], sectionId);
      } else {
        const thid = 'policy-document-projection';
        const referenceUrl = REPOSITORY_SAFE_EXAMPLES.httpsBaseUrl + '/policy.pdf';
        if (storage === 'ledger rejected') {
          expect(blockchainAdapter).toBeInstanceOf(BlockchainAdapterMem);
          (blockchainAdapter as BlockchainAdapterMem).registerArtifactBundle = async () => ({ accepted: 0 });
        }
        const file = { contentType: 'application/pdf', data: pdf.toString('base64') };
        const differentSubject = {
          resourceType: 'DocumentReference',
          subject: { reference: REPOSITORY_SAFE_EXAMPLES.didWeb },
          content: [{ attachment: file }],
        };
        const submittedAttachment = storage === 'different subject'
          ? { contentType: 'application/fhir+json', data: Buffer.from(JSON.stringify(differentSubject)).toString('base64') }
          : file;
        const submit = await post(`${route}/Communication/_batch`, {
            thid,
            body: {
              resourceType: 'Bundle',
              type: 'batch',
              entry: [{
                request: { method: 'POST', url: 'Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  subject: { reference: subjectDid },
                  payload: [
                    { contentAttachment: submittedAttachment },
                    { contentAttachment: { contentType: 'application/pdf', url: referenceUrl } },
                  ],
                },
              }],
            },
        });
        expect(submit.status).toBe(202);
        let completed: any;
        for (let attempt = 0; attempt < 50; attempt += 1) {
          const reply = await post(`${route}/Communication/_batch-response`, { thid });
          if (reply.status === 200) {
            completed = JSON.parse(reply.text);
            break;
          }
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        const persisted = await vaultRepository.listContainersInSection<any>(tenantVaultId, sectionId);
        const attachmentsSectionId = getSubjectScopedSectionId(subjectDid, 'individual', 'attachments');
        const attachments = await vaultRepository.listContainersInSection<any>(tenantVaultId, attachmentsSectionId);
        if (storage === 'different subject') {
          expect(completed?.data?.[0]?.response?.outcome?.issue?.[0]?.diagnostics)
            .toBe('Attachment subject differs from the Communication subject.');
          expect(persisted).toHaveLength(0);
          expect(attachments).toHaveLength(0);
          const channel = getSubjectScopedSectionId(subjectDid, 'individual', DataCollectionIds.communications);
          expect(await vaultRepository.listContainersInSection(tenantVaultId, channel)).toHaveLength(0);
          expect((blockchainAdapter as BlockchainAdapterMem).getConsentAccessBundle(cid)).toBeUndefined();
          return;
        }
        if (storage === 'ledger rejected') {
          expect(completed?.data?.[0]?.response?.outcome?.issue?.[0]?.diagnostics)
            .toBe('PDF evidence ledger registration failed.');
          expect(persisted).toHaveLength(0);
          const channel = getSubjectScopedSectionId(subjectDid, 'individual', DataCollectionIds.communications);
          expect(await vaultRepository.listContainersInSection(tenantVaultId, channel)).toHaveLength(0);
          return;
        }
        expect(completed?.data?.[0]?.response?.status).toBe('200');
        expect(persisted).toHaveLength(2);
        expect(persisted.every(record => record.jwe && !record[DocumentReferenceClaim.ContentData])).toBe(true);
        const decrypted = await Promise.all(persisted.map(record =>
          kmsService.unprotectConfidentialData<{ claims: Record<string, string[]> }>(record, tenantVaultId),
        ));
        const link = decrypted.find(record => record.claims[DocumentReferenceClaim.Location]?.[0] === referenceUrl);
        expect(link?.claims[DocumentReferenceClaim.Location]).toEqual([referenceUrl]);
        expect(link?.claims[DocumentReferenceClaim.ContentHash]).toBeUndefined();
        expect(attachments).toHaveLength(1);
        const attachment = await kmsService.unprotectConfidentialData<{ claims: Record<string, string[]> }>(
          attachments[0], tenantVaultId,
        );
        expect(attachment.claims[DocumentReferenceClaim.ContentData]).toEqual([pdf.toString('base64')]);
        expect(attachment.claims[DocumentReferenceClaim.ContentHash]).toEqual([cid]);
        expect(blockchainAdapter).toBeInstanceOf(BlockchainAdapterMem);
        expect((blockchainAdapter as BlockchainAdapterMem).getConsentAccessBundle(cid)).toEqual({
          cid,
          artifactType: ResourceTypesFhirR4.DocumentReference,
        });
      }

      const thidSearch = `bundle-search-docref-hash-${storage}`;
      const searchResp = await post(`${route}/Bundle/_search`, {
          thid: thidSearch,
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: {
                  method: 'GET',
                  url: `DocumentReference?subject=${encodeURIComponent(subjectDid)}&contenthash=${encodeURIComponent(cid)}`,
                },
              },
            ],
          },
      });
      expect(searchResp.status).toBe(202);

      let searchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await post(`${route}/Bundle/_search-response`, { thid: thidSearch });
        if (pollResp.status === 200) {
          searchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(searchPayload?.resourceType).toBe('Bundle');
      expect(searchPayload?.data?.[0]?.response?.status).toBe('200');
      expect(searchPayload?.data?.[0]?.type).toBe('DocumentReference-search-response-v1.0');
      const matches = extractBundleSearchResources(searchPayload);
      expect(matches).toHaveLength(1);
      if (storage === 'historical') {
        expect(matches[0]?.[DocumentReferenceClaim.ContentHash]).toBe(cid);
      } else {
        const metadata = matches[0].meta as { claims: Record<string, string[]> };
        expect(metadata.claims[DocumentReferenceClaim.ContentHash]).toEqual([cid]);
        expect(metadata.claims[DocumentReferenceClaim.ContentData]).toBeUndefined();
      }
    } finally {
      if (server.listening) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      queueAdapter.stop();
    }
  });

  it('supports Bundle/_search for Communication by identifier, thid, and linked DocumentReference contenthash', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = 'did:web:api.acme.org:individual:123';
      const cid = 'zb2rhfJk6M9MHiMagUhM6YJ6R7Sx9nN2m7r8cfDkQ2uYbGxZq';
      const communicationSectionId = getEnvSectionId(`individual_communications_${createHash('sha256').update(subjectDid, 'utf8').digest('hex')}`);
      const documentReferenceSectionId = getEnvSectionId(`individual_document_references_${createHash('sha256').update(subjectDid, 'utf8').digest('hex')}`);

      await vaultRepository.put(
        tenantVaultId,
        [{
          id: 'communication-001',
          type: 'CommMsgExtended',
          thid: 'permission-thread-001',
          'Communication.identifier': 'comm-permission-001',
          'Communication.subject': subjectDid,
          'Communication.content-reference': 'DocumentReference/documentreference-001',
        } as any],
        communicationSectionId,
      );
      await vaultRepository.put(
        tenantVaultId,
        [{
          id: 'documentreference-001',
          '@context': 'org.hl7.fhir.r4',
          'DocumentReference.subject': subjectDid,
          'DocumentReference.identifier': 'urn:uuid:docref-001',
          'DocumentReference.contenthash': cid,
        } as any],
        documentReferenceSectionId,
      );

      const searchCases = [
        {
          thid: 'bundle-search-communication-id-001',
          url: `Communication?subject=${encodeURIComponent(subjectDid)}&identifier=${encodeURIComponent('comm-permission-001')}`,
        },
        {
          thid: 'bundle-search-communication-thid-001',
          url: `Communication?subject=${encodeURIComponent(subjectDid)}&thid=${encodeURIComponent('permission-thread-001')}`,
        },
        {
          thid: 'bundle-search-communication-cid-001',
          url: `Communication?subject=${encodeURIComponent(subjectDid)}&contenthash=${encodeURIComponent(cid)}`,
        },
      ];

      for (const searchCase of searchCases) {
        const searchResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search`,
          headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
          body: {
            thid: searchCase.thid,
            body: {
              resourceType: 'Bundle',
              type: 'batch',
              entry: [
                {
                  request: {
                    method: 'GET',
                    url: searchCase.url,
                  },
                },
              ],
            },
          },
        });
        expect(searchResp.status).toBe(202);

        let searchPayload: any;
        for (let i = 0; i < 50; i++) {
          const pollResp = await invokeExpress(app, {
            method: 'POST',
            url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Bundle/_search-response`,
            headers: { 'content-type': 'application/json' },
            body: { thid: searchCase.thid },
          });
          if (pollResp.status === 200) {
            searchPayload = JSON.parse(pollResp.text);
            break;
          }
          await new Promise((r) => setTimeout(r, 50));
        }

        expect(searchPayload?.resourceType).toBe('Bundle');
        expect(searchPayload?.data?.[0]?.response?.status).toBe('200');
        expect(searchPayload?.data?.[0]?.type).toBe('Communication-search-response-v1.0');
        const matches = extractBundleSearchResources(searchPayload) as any[];
        expect(matches).toHaveLength(1);
        expect(matches[0]?.['Communication.identifier']).toBe('comm-permission-001');
      }
    } finally {
      queueAdapter.stop();
    }
  });

  it('ingests one canonical Composition per IPS document and discovers its ResearchSubject', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const patientId = REPOSITORY_SAFE_EXAMPLES.resourceUuid;
      const subjectDid = buildIndividualDidWeb({
        providerDidWeb: tenantConfig.didDocument.id,
        secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
        secureIdValueIndividual: buildSecureIdValueIndividual({
          secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: patientId,
        }),
      });
      const individualCollection = await tenantManager.getCollectionName(tenantVaultId);
      expect(individualCollection).toEqual(expect.any(String));
      const patientRecord = await kmsService.protectConfidentialData({
        id: patientId, sequence: 0, status: 'active', content: { claims: { [GatewayClaim.OrganizationDid]: subjectDid } },
      }, tenantVaultId);
      await vaultRepository.put(individualCollection!, [patientRecord], getEnvSectionId('individual'));
      const assignment = `urn:uuid:${EXAMPLE_KYC_CONTROLLER_UUID}`;
      await vaultRepository.put(tenantVaultId, [{
        id: assignment, kind: FhirIpsCreatorKinds.Professional,
        actorIdentifier: `urn:uuid:${EXAMPLE_KYC_CONTROLLER_USER_UUID}`, authorIdentifier: assignment,
        ownerIdentifier: EXAMPLE_INTER_TENANT_ACCESS_CONTRACT_PROVIDER_ORGANIZATION_URN,
        role: EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN, actorDids: [EXAMPLE_PROFESSIONAL_DID],
      }], getClinicalCreatorBindingsSectionId());
      const ipsBundle = loadIpsAllSectionsFixture(subjectDid);
      const pdfDocument = ipsBundle.entry.find((entry: any) => entry.resource.resourceType === ResourceTypesFhirR4.DocumentReference);
      pdfDocument.resource.content[0].attachment.data = EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64;
      const documentReference = {
        resourceType: 'DocumentReference',
        id: 'ips-all-sections-document-reference-001',
        subject: { reference: subjectDid },
        date: '2026-06-26T10:00:00Z',
        description: 'IPS with all sections',
        identifier: [{ system: 'urn:ietf:rfc:3986', value: 'urn:uuid:ips-all-sections-document-reference-001' }],
        content: [
          {
            attachment: {
              contentType: 'application/fhir+json',
              title: 'bundle-ips-all-sections.json',
              data: Buffer.from(JSON.stringify(ipsBundle), 'utf8').toString('base64'),
            },
          },
        ],
      };

      const submitResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-all-sections-communication-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  subject: { reference: subjectDid },
                  sent: '2026-06-26T10:00:00Z',
                  payload: [
                    {
                      contentAttachment: {
                        contentType: 'application/fhir+json',
                        title: 'ips-document-reference.json',
                        data: Buffer.from(JSON.stringify(documentReference), 'utf8').toString('base64'),
                      },
                    },
                  ],
                },
              },
            ],
          },
        },
      });
      expect(submitResp.status).toBe(202);

      let communicationPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-all-sections-communication-001' },
        });
        if (pollResp.status === 200) {
          communicationPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(communicationPayload?.data?.[0]?.response?.status).toBe('200');

      // Ingestion alone never publishes a research twin. The explicit permit
      // below is the independent authorization that creates the projection.
      expect(await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getDigitalTwinSubjectAliasSectionId(),
      )).toHaveLength(0);
      await setResearchDecision('permit', 'initial-permit');

      const aliases = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      const twinSubjectId = aliases.find((alias: any) =>
        alias.sourceSubjectHash === createHash('sha256').update(subjectDid).digest('hex'))?.twinSubjectId;
      const digitalTwinMedicationsSection = getSubjectScopedSectionId(twinSubjectId, 'digitaltwin', 'medications');
      const digitalTwinObservationsSection = getSubjectScopedSectionId(twinSubjectId, 'digitaltwin', 'observations');
      const digitalTwinCompositionSection = getSubjectScopedSectionId(twinSubjectId, 'digitaltwin', 'composition');
      const medicationRecords = await vaultRepository.getContainersInSection<any>(tenantVaultId, digitalTwinMedicationsSection);
      const observationRecords = await vaultRepository.getContainersInSection<any>(tenantVaultId, digitalTwinObservationsSection);
      const compositionRecords = await vaultRepository.getContainersInSection<any>(tenantVaultId, digitalTwinCompositionSection);
      expect(medicationRecords.length).toBeGreaterThan(0);
      expect(observationRecords.length).toBeGreaterThan(0);
      expect(JSON.stringify([...medicationRecords, ...observationRecords, ...compositionRecords])).not.toContain(subjectDid);
      expect(compositionRecords).toHaveLength(1);
      const indexedCompositionSections = compositionRecords.map((record: any) => String(
        record['Composition.section']
        || record['org.hl7.fhir.r4.Composition.section']
        || '',
      ));
      expect(indexedCompositionSections[0].split(',')).toEqual(expect.arrayContaining([
        HealthcareCoreSections.HistoryOfMedicationUse.attributeValue,
        HealthcareCoreSections.VitalSigns.attributeValue,
      ]));
      const researchMedicationCode = String(Object.entries(medicationRecords[0] || {})
        .find(([key]) => key.endsWith('MedicationStatement.code'))?.[1] || '');
      expect(researchMedicationCode).toContain('|');

      async function setResearchDecision(decision: 'permit' | 'deny', suffix: string) {
        const thid = `ips-secondary-use-${suffix}`;
        const claims = {
          '@context': 'org.hl7.fhir.r4',
          [ClaimConsent.subject]: subjectDid,
          [ClaimConsent.actorIdentifier]: 'did:web:research.example.org',
          [ClaimConsent.actorRole]: 'ISCO-08|221',
          [ClaimConsent.decision]: decision,
          [ClaimConsent.status]: ConsentStatuses.Active,
          [ClaimConsent.date]: '2026-08-26',
          [ClaimConsent.purpose]: HealthcareConsentPurposes.Research,
          [ClaimConsent.action]: ServiceCapability.DigitalTwinReader,
          [ClaimConsent.sourceReference]: DEMO_SMART_ACCESS_LOCAL_IDS.researchRoleConsentSourceReference,
        };
        const submit = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Consent/_batch`,
          headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
          body: {
            thid,
            body: {
              resourceType: 'Bundle',
              type: 'batch',
              entry: [{
                request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Consent' },
                resource: { resourceType: 'Consent', meta: { claims } },
              }],
            },
          },
        });
        expect(submit.status).toBe(202);
        for (let attempt = 0; attempt < 50; attempt++) {
          const poll = await invokeExpress(app, {
            method: 'POST',
            url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Consent/_batch-response`,
            headers: { 'content-type': 'application/json' },
            body: { thid },
          });
          if (poll.status === 200) {
            expect(JSON.parse(poll.text).data[0].response.status).toBe('201');
            return;
          }
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        throw new Error(`Consent ${decision} polling did not complete.`);
      }

      await setResearchDecision('deny', 'deny');
      expect(await vaultRepository.getContainersInSection(tenantVaultId, digitalTwinCompositionSection)).toHaveLength(compositionRecords.length);
      expect((await vaultRepository.getContainersInSection(tenantVaultId, digitalTwinMedicationsSection)).length).toBeGreaterThan(0);

      await setResearchDecision('permit', 'permit');
      const rebuiltCompositions = await vaultRepository.getContainersInSection<any>(tenantVaultId, digitalTwinCompositionSection);
      const rebuiltMedications = await vaultRepository.getContainersInSection<any>(tenantVaultId, digitalTwinMedicationsSection);
      expect(rebuiltCompositions).toHaveLength(compositionRecords.length);
      expect(rebuiltCompositions.some((record: any) => String(
        record['Composition.section'] || record['org.hl7.fhir.r4.Composition.section'] || '',
      ).split(',').includes(HealthcareCoreSections.HistoryOfMedicationUse.attributeValue))).toBe(true);
      expect(rebuiltMedications.length).toBeGreaterThan(0);
      expect(rebuiltMedications.some((record) =>
        (record['MedicationStatement.code']
          || record['org.hl7.fhir.api.MedicationStatement.code']
          || record['org.hl7.fhir.r4.MedicationStatement.code'])
          === 'http://snomed.info/sct|108575001',
      )).toBe(true);

      // Step: read the complete fixture back through the authoritative public
      // Communication endpoint. Subject/$summary is only the operation
      // reference inside that request; this test deliberately performs no
      // direct HTTP call to the summary route.
      // Exact Composition references prove that shared Observation/Condition
      // collections do not bleed into unrelated IPS sections and that the
      // Flag and DeviceUseStatement sections survive persistence.
      const completeSummaryResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-all-sections-summary-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [{
              request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
              resource: {
                resourceType: 'Communication',
                status: 'completed',
                subject: { reference: subjectDid },
                payload: [{
                  contentReference: {
                    reference: `individual/org.hl7.fhir.r4/Subject/$summary?subject=${encodeURIComponent(subjectDid)}`,
                  },
                }],
              },
            }],
          },
        },
      });
      expect(completeSummaryResp.status).toBe(202);

      let completeSummaryPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-all-sections-summary-001' },
        });
        if (pollResp.status === 200) {
          completeSummaryPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      const completeSummary = completeSummaryPayload?.data?.[0]?.resource;
      const completeComposition = completeSummary?.entry
        ?.find((bundleEntry: any) => bundleEntry?.resource?.resourceType === 'Composition')
        ?.resource;
      const documentResources = new Map(completeSummary.entry.map((entry: any) => [entry.fullUrl, entry.resource]));
      const exportedPatient = documentResources.get(completeComposition.subject.reference) as any;
      expect(exportedPatient?.id).toEqual(expect.stringMatching(/^[0-9a-f-]{36}$/u));
      expect(exportedPatient.id).not.toBe(patientId);
      const { id: _redundantId, ...receivedPatient } = exportedPatient;
      expect(receivedPatient).toEqual({
        resourceType: 'Patient',
        text: { status: 'generated', div: '<div xmlns="http://www.w3.org/1999/xhtml">Patient</div>' },
      });
      expect(documentResources.get(completeComposition.author[0].reference)).toMatchObject({ resourceType: 'Organization' });
      expect(documentResources.get(completeComposition.attester[0].party.reference)).toMatchObject({
        resourceType: ResourceTypesFhirR4.PractitionerRole,
        code: [{ coding: [{ system: Isco08Hl7CodingSystem, code: readIsco08Code(EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN) }] }],
      });
      expect(completeSummary.identifier).toEqual({ system: CodingSystem.uuid, value: expect.stringMatching(/^urn:uuid:[0-9a-f-]{36}$/u) });
      expect(completeSummary.timestamp).toEqual(expect.stringMatching(/^\d{4}-\d{2}-\d{2}T.*Z$/u));
      expect(completeComposition.identifier.value).toMatch(/^urn:uuid:ips-composition-/u);
      const nativeEntryUrls = new Set(completeSummary.entry.map((entry: any) => entry.fullUrl));
      expect(nativeEntryUrls.size).toBe(completeSummary.entry.length);
      const sourceAttachmentUrls = ipsBundle.entry
        .filter((entry: any) => entry.resource.resourceType === ResourceTypesFhirR4.DocumentReference)
        .flatMap((entry: any) => entry.resource.content.map((content: any) => content.attachment.url))
        .filter(Boolean);
      expect(sourceAttachmentUrls).not.toHaveLength(0);
      const exportedDocumentEntries = completeSummary.entry
        .filter((entry: any) => entry.resource.resourceType === ResourceTypesFhirR4.DocumentReference);
      const exportedAttachmentUrls = exportedDocumentEntries
        .flatMap((entry: any) => entry.resource.content.map((content: any) => content.attachment.url))
        .filter(Boolean);
      expect(exportedAttachmentUrls.sort()).toEqual([...sourceAttachmentUrls].sort());
      const exportedPdf = exportedDocumentEntries.find((entry: any) => entry.resource.id === pdfDocument.resource.id)
        ?.resource.content[0].attachment;
      expect(exportedPdf?.data).toBe(EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64);
      expect(exportedPdf).not.toHaveProperty('id');
      const documentRows = await vaultRepository.listContainersInSection(
        tenantVaultId, getSubjectScopedSectionId(subjectDid, 'individual', 'document-references'),
      );
      expect(JSON.stringify(documentRows)).not.toContain(EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64);
      const storedAttachments = await vaultRepository.listContainersInSection(
        tenantVaultId, getSubjectScopedSectionId(subjectDid, 'individual', 'attachments'),
      );
      expect(storedAttachments).toHaveLength(2);
      expect(JSON.stringify(storedAttachments)).not.toContain(EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64);
      const clinicalDocumentReferences = completeComposition.section
        .flatMap((section: any) => (section.entry ?? []).map((entry: any) => entry.reference));
      for (const { fullUrl } of exportedDocumentEntries) {
        expect(clinicalDocumentReferences).toContain(fullUrl);
      }
      for (const entry of completeSummary.entry) {
        expect(URL.canParse(entry.fullUrl)).toBe(true);
        expect(entry.resource).not.toHaveProperty('meta.claims');
        const { resource } = entry;
        if (resource.resourceType === 'Immunization') {
          expect(resource).not.toHaveProperty('recordedDate');
          expect(resource).not.toHaveProperty('code');
          expect(resource.vaccineCode.coding).not.toHaveLength(0);
        }
        if (resource.resourceType === 'Consent') {
          expect(resource).not.toHaveProperty('subject');
          expect(resource).not.toHaveProperty('code');
          expect(resource).not.toHaveProperty('recordedDate');
          expect(resource.patient.reference).toBe(completeComposition.subject.reference);
        }
        if (resource.resourceType === 'Observation') {
          expect(resource.component).not.toEqual([]);
        }
      }
      for (const section of completeComposition.section) {
        for (const entry of section.entry ?? []) {
          expect(nativeEntryUrls.has(entry.reference)).toBe(true);
        }
      }
      const expectedSectionTypes: Record<string, string[]> = {
        '11450-4': ['Condition', 'Condition'],
        '48765-2': ['AllergyIntolerance'],
        '10160-0': ['MedicationStatement', 'MedicationStatement', 'MedicationStatement'],
        '11369-6': Array(8).fill('Immunization'),
        '30954-2': Array(6).fill('Observation'),
        '47519-4': ['Procedure'],
        '46264-8': ['DeviceUseStatement'],
        '8716-3': Array(3).fill('Observation'),
        '29762-2': Array(2).fill('Observation'),
        '104605-1': ['Flag'],
        '81338-6': ['Consent', 'DocumentReference'],
        '42348-3': ['Consent', 'DocumentReference'],
        '47420-5': ['Condition'],
        '11348-0': ['Condition'],
        '10162-6': ['Observation'],
        '18776-5': ['CarePlan'],
      };
      const resourceTypeByReference = new Map(
        (completeSummary?.entry || []).flatMap((bundleEntry: any) => {
          const resource = bundleEntry?.resource;
          const aliases = [
            bundleEntry?.fullUrl,
            resource?.id,
            resource?.resourceType && resource?.id
              ? `${resource.resourceType}/${resource.id}`
              : undefined,
          ].filter(Boolean);
          return aliases.map((alias: string) => [alias, resource?.resourceType]);
        }),
      );
      expect(completeComposition?.section).toHaveLength(16);
      const allergy = completeSummary.entry.find((entry: any) => entry.resource.resourceType === 'AllergyIntolerance').resource;
      expect(allergy.clinicalStatus.coding[0]).toMatchObject({
        system: 'http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical', code: 'active',
      });
      const condition = completeSummary.entry.find((entry: any) => entry.resource.resourceType === 'Condition').resource;
      expect(condition.verificationStatus.coding[0]).toMatchObject({
        system: 'http://terminology.hl7.org/CodeSystem/condition-ver-status', code: 'confirmed',
      });
      for (const section of completeComposition.section) {
        const code = section?.code?.coding?.[0]?.code;
        expect(section.title).toBe(Object.values(HealthcareCoreSections).find(candidate => candidate.code === code)?.titleEn);
        expect(section.title).toEqual(expect.any(String));
        const types = (section?.entry || [])
          .map((item: any) => resourceTypeByReference.get(item?.reference))
          .filter(Boolean)
          .sort();
        expect(types).toEqual([...(expectedSectionTypes[code] || [])].sort());
      }

      type GraphObservation = {
        id: string; resourceType: string;
        code?: { coding?: Array<{ system?: string; code?: string }> };
        component?: Array<{ code: { coding: Array<{ system: string; code: string }> };
          valueQuantity: { value: number; system: string; code: string } }>;
        hasMember?: Array<{ reference: string }>;
        valueQuantity?: { value?: number; system?: string; code?: string };
      };
      const sourcePanels = (ipsBundle.entry as Array<{ resource: GraphObservation }>)
        .map(entry => entry.resource)
        .filter(resource => resource.resourceType === ResourceTypesFhirR4.Observation && resource.component?.length);
      expect(sourcePanels).toHaveLength(1);
      const summaryEntries = completeSummary.entry as Array<{ fullUrl?: string; resource: GraphObservation }>;
      const resourceByReference = new Map<string, GraphObservation>();
      for (const { fullUrl, resource } of summaryEntries) {
        for (const reference of [fullUrl, resource.id, `${resource.resourceType}/${resource.id}`]) {
          if (reference) resourceByReference.set(reference, resource);
        }
      }
      for (const sourcePanel of sourcePanels) {
        const parent = resourceByReference.get(`${ResourceTypesFhirR4.Observation}/${sourcePanel.id}`);
        expect(parent).not.toHaveProperty('hasMember');
        expect(parent?.component).toHaveLength(sourcePanel.component!.length);
        expect(summaryEntries.some(entry => entry.resource.id?.startsWith(`${sourcePanel.id}-component-`))).toBe(false);
        for (const component of sourcePanel.component!) {
          const coding = component.code.coding[0];
          const child = parent?.component?.find(component => component.code.coding.some(candidate =>
            candidate.system === coding.system && candidate.code === coding.code));
          expect(child?.valueQuantity).toMatchObject({
            value: component.valueQuantity.value,
            system: component.valueQuantity.system,
            code: component.valueQuantity.code,
          });
        }
      }

      const scopedSectionCodes = [
        HealthcareCoreSections.ProblemList.attributeValue,
        HealthcareCoreSections.HistoryOfMedicationUse.attributeValue,
      ];
      const requestedScopedSectionCodes = [
        ...scopedSectionCodes,
        HealthcareCoreSections.AllergiesAndIntolerances.attributeValue,
      ];
      const sectionScopedBearer = createDemoBearer({
        sub: EXAMPLE_SUBJECT_DID,
        scope: `organization/Composition.rs?subject=${encodeURIComponent(subjectDid)}&section=${scopedSectionCodes.join(',')}`,
      });
      const scopedSummaryResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${sectionScopedBearer}` },
        body: {
          thid: 'ips-all-sections-scoped-summary-001',
          body: {
            resourceType: ResourceTypesFhirR4.Bundle,
            type: 'batch',
            entry: [{
              request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
              resource: {
                resourceType: ResourceTypesFhirR4.Communication,
                status: 'completed',
                subject: { reference: subjectDid },
                payload: [{
                  contentReference: {
                    reference: `individual/org.hl7.fhir.r4/Subject/$summary?subject=${encodeURIComponent(subjectDid)}&section=${encodeURIComponent(requestedScopedSectionCodes.join(','))}`,
                  },
                }],
              },
            }],
          },
        },
      });
      expect(scopedSummaryResp.status).toBe(202);

      let scopedSummaryPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-all-sections-scoped-summary-001' },
        });
        if (pollResp.status === 200) {
          scopedSummaryPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      const scopedSummary = scopedSummaryPayload?.data?.[0]?.resource;
      const scopedComposition = scopedSummary?.entry
        ?.find((bundleEntry: any) => bundleEntry?.resource?.resourceType === 'Composition')
        ?.resource;
      const returnedScopedSectionCodes = (scopedComposition?.section || [])
        .map((section: any) => section?.code?.coding?.[0]?.code)
        .sort();
      expect(returnedScopedSectionCodes).toEqual(['10160-0', '11450-4']);
      expect(scopedComposition).not.toHaveProperty('meta.claims');

      const returnedScopedResourceTypes = (scopedSummary?.entry || [])
        .map((bundleEntry: any) => bundleEntry?.resource?.resourceType);
      expect(returnedScopedResourceTypes).toEqual(expect.arrayContaining([
        ResourceTypesFhirR4.Composition,
        ResourceTypesFhirR4.Condition,
        ResourceTypesFhirR4.MedicationStatement,
      ]));
      expect(returnedScopedResourceTypes).not.toContain(ResourceTypesFhirR4.DocumentReference);
      expect(JSON.stringify(scopedSummary)).not.toContain(EXAMPLE_CONSENT_ATTACHMENT_DATA_BASE64);
      for (const attachmentUrl of sourceAttachmentUrls) {
        expect(JSON.stringify(scopedSummary)).not.toContain(attachmentUrl);
      }
      expect(returnedScopedResourceTypes).not.toEqual(expect.arrayContaining([
        ResourceTypesFhirR4.AllergyIntolerance,
        ResourceTypesFhirR4.Immunization,
        ResourceTypesFhirR4.Observation,
        ResourceTypesFhirR4.CarePlan,
        ResourceTypesFhirR4.DocumentReference,
      ]));

      const allergiesSection = 'LOINC|48765-2';
      const sectionSubjectDid = 'did:web:api.acme.org:individual:section-only-allergy-001';
      const clinicalControllerDid = 'did:web:api.acme.org:individual:controller-section-allergy-001';
      const clinicalActorIdentifier = `urn:uuid:${EXAMPLE_KYC_CONTROLLER_USER_UUID}`;
      const clinicalAssignmentIdentifier = `urn:uuid:${EXAMPLE_KYC_CONTROLLER_UUID}`;
      await vaultRepository.put(tenantVaultId, [{
        id: clinicalAssignmentIdentifier,
        kind: FhirIpsCreatorKinds.Professional,
        actorIdentifier: clinicalActorIdentifier,
        authorIdentifier: clinicalAssignmentIdentifier,
        ownerIdentifier: EXAMPLE_TENANT_SERVICE_DID,
        role: EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN,
        actorDids: [clinicalControllerDid],
      } as any], getClinicalCreatorBindingsSectionId());
      await submitConsentRuleAndPoll({
        app,
        tenantId: testTenant1TenantId,
        jurisdiction: 'ES',
        sector: 'health-care',
        format: 'org.hl7.fhir.r4',
        thid: 'allergy-section-explicit-research-permit-001',
        claims: buildDemoResearchPermitByRoleConsent({ subjectDid: sectionSubjectDid }),
      });
      const allergySectionBundle = {
        resourceType: 'Bundle',
        type: 'batch',
        data: [{
          type: 'AllergyIntolerance-edit-request-v1.0',
          resource: {
            resourceType: 'AllergyIntolerance',
            id: 'allergy-section-update-integration-001',
            meta: { claims: {
              '@context': 'org.hl7.fhir.api',
              'AllergyIntolerance.identifier': 'urn:uuid:allergy-section-update-integration-001',
              'AllergyIntolerance.subject': sectionSubjectDid,
              'AllergyIntolerance.category': allergiesSection,
              'AllergyIntolerance.criticality': 'high',
              'AllergyIntolerance.clinical-status': 'active',
              'AllergyIntolerance.onset-datetime': '2026-07-24T09:30:00Z',
            } },
          },
        }],
      };

      const submitSectionUpdate = async (status: 'preliminary' | 'final', suffix: string): Promise<any> => {
        const thid = `allergy-section-update-integration-${suffix}`;
        const sectionUpdateResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
          headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
          body: {
            thid,
            iss: clinicalControllerDid,
            body: {
              resourceType: 'Bundle',
              type: 'batch',
              entry: [{
                request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  meta: { claims: {
                    '@context': 'org.hl7.fhir.r4',
                    'Communication.subject': sectionSubjectDid,
                    'Composition.section': allergiesSection,
                    'Composition.status': status,
                    'Composition.author': EXAMPLE_TENANT_SERVICE_DID,
                    'Composition.attester': clinicalAssignmentIdentifier,
                    'Composition.attester-mode': CompositionAttesterModes.Professional,
                  } },
                  subject: { reference: sectionSubjectDid },
                  payload: [{ contentAttachment: {
                    contentType: 'application/fhir+json',
                    title: 'allergies-section.json',
                    data: Buffer.from(JSON.stringify(allergySectionBundle), 'utf8').toString('base64'),
                  } }],
                },
              }],
            },
          },
        });
        expect(sectionUpdateResp.status).toBe(202);
        for (let i = 0; i < 50; i++) {
          const pollResp = await invokeExpress(app, {
            method: 'POST',
            url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
            headers: { 'content-type': 'application/json' },
            body: { thid },
          });
          if (pollResp.status === 200) return JSON.parse(pollResp.text);
          await new Promise((r) => setTimeout(r, 50));
        }
        throw new Error(`Section update ${status} polling did not complete.`);
      };

      // Step 1: keep a preliminary section update in the individual plane only.
      const preliminarySectionPayload = await submitSectionUpdate('preliminary', 'preliminary');
      expect(preliminarySectionPayload?.data?.[0]?.response?.status).toBe('200');
      const sectionAliases = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      const sectionTwinSubjectId = sectionAliases.find((alias: any) =>
        alias.sourceSubjectHash === createHash('sha256').update(sectionSubjectDid).digest('hex'))?.twinSubjectId;
      expect(await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getSubjectScopedSectionId(sectionTwinSubjectId, 'digitaltwin', 'allergies'),
      )).toHaveLength(0);
      expect(await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getSubjectScopedSectionId(sectionTwinSubjectId, 'digitaltwin', 'composition'),
      )).toHaveLength(0);

      // Step 2: finalization makes unchanged clinical content research-eligible.
      const sectionUpdatePayload = await submitSectionUpdate('final', 'final');
      expect(sectionUpdatePayload?.data?.[0]?.response?.status).toBe('200');
      const allergyRecords = await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getSubjectScopedSectionId(sectionTwinSubjectId, 'digitaltwin', 'allergies'),
      );
      const updatedCompositionRecords = await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getSubjectScopedSectionId(sectionTwinSubjectId, 'digitaltwin', 'composition'),
      );
      expect(allergyRecords.some((record: any) =>
        (record['AllergyIntolerance.subject'] || record['org.hl7.fhir.api.AllergyIntolerance.subject']) === sectionTwinSubjectId,
      )).toBe(true);
      expect(updatedCompositionRecords.some((record: any) =>
        record['Composition.section'] === allergiesSection
        || record['org.hl7.fhir.r4.Composition.section'] === allergiesSection,
      )).toBe(true);

      // Step 3: read the finalized section-only update through the canonical summary
      // contract and prove the claims-first AllergyIntolerance is returned.
      const summaryResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'allergy-section-summary-integration-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            data: [{
              type: 'Communication',
              resource: {
                resourceType: 'Communication',
                meta: {
                  claims: {
                    '@context': 'org.hl7.fhir.api',
                    'Communication.status': 'completed',
                    'Communication.subject': sectionSubjectDid,
                    'Communication.sender': 'did:web:provider.example.org',
                    'Communication.content-reference':
                      'individual/org.hl7.fhir.api/Subject/$summary',
                    'Communication.content-attachment-type': 'application/fhir+json',
                    'Communication.content-attachment-data': Buffer.from(JSON.stringify({
                      resourceType: 'Parameters',
                      parameter: [
                        { name: 'subject', valueString: sectionSubjectDid },
                        { name: 'section', valueString: allergiesSection },
                      ],
                    }), 'utf8').toString('base64'),
                  },
                },
              },
            }],
          },
        },
      });
      expect(summaryResp.status).toBe(202);

      let summaryPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'allergy-section-summary-integration-001' },
        });
        if (pollResp.status === 200) {
          summaryPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(summaryPayload?.data?.[0]?.type).toBe('Bundle-summary-response-v1.0');
      expect(summaryPayload?.data?.[0]?.resource?.type).toBe('document');
      const allergySummaryEntry = summaryPayload?.data?.[0]?.resource?.entry
        ?.find((entry: any) => entry?.resource?.resourceType === 'AllergyIntolerance');
      expect(allergySummaryEntry?.resource?.meta?.claims).toMatchObject({
        'AllergyIntolerance.identifier': 'urn:uuid:allergy-section-update-integration-001',
        'AllergyIntolerance.subject': sectionSubjectDid,
        'AllergyIntolerance.criticality': 'high',
        'AllergyIntolerance.clinical-status': 'active',
        'AllergyIntolerance.onset-datetime': '2026-07-24T09:30:00Z',
      });

      const researchAliases = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      const twinFor = (source: string) => researchAliases.find((alias: any) =>
        alias.sourceSubjectHash === createHash('sha256').update(source).digest('hex'))?.twinSubjectId;
      const searchCases = [
        {
          // Basic portal search: sections are repeated, text is
          // resource-agnostic and an omitted date-to is resolved by GW.
          thid: 'ips-all-sections-basic-text-date-search-001',
          expectedSubject: twinFor(subjectDid),
          parameters: [
            { name: 'section', valueString: HealthcareCoreSections.HistoryOfMedicationUse.attributeValue },
            { name: 'section', valueString: HealthcareCoreSections.Results.attributeValue },
            { name: 'date-from', valueDate: '2024-01-01' },
            { name: 'text', valueString: researchMedicationCode },
          ],
        },
        {
          thid: 'ips-all-sections-vs-search-001',
          expectedSubject: twinFor(subjectDid),
          parameters: [
            { name: 'section', valueString: HealthcareCoreSections.VitalSigns.attributeValue },
            { name: 'Observation.code', valueString: 'http://loinc.org|85354-9' },
          ],
        },
        {
          // One Parameters request intersects the subjects found in two
          // resource-family collections before the ResearchSubject response.
          thid: 'ips-multi-family-intersection-search-001',
          expectedSubject: twinFor(subjectDid),
          parameters: [
            { name: 'section', valueString: HealthcareCoreSections.HistoryOfMedicationUse.attributeValue },
            { name: 'section', valueString: HealthcareCoreSections.VitalSigns.attributeValue },
            { name: 'MedicationStatement.code', valueString: researchMedicationCode },
            { name: 'Observation.code', valueString: 'http://loinc.org|85354-9' },
          ],
        },
        {
          thid: 'allergy-section-update-search-001',
          expectedSubject: twinFor(sectionSubjectDid),
          parameters: [
            { name: 'section', valueString: allergiesSection },
            {
              name: 'AllergyIntolerance.criticality',
              valueString: 'high',
            },
          ],
        },
      ];

      for (const searchCase of searchCases) {
        const searchResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_search`,
          headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
          body: {
            thid: searchCase.thid,
            body: {
              resourceType: 'Parameters',
              parameter: searchCase.parameters,
            },
          },
        });
        expect(searchResp.status).toBe(202);

        let searchPayload: any;
        for (let i = 0; i < 50; i++) {
          const pollResp = await invokeExpress(app, {
            method: 'POST',
            url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_batch-response`,
            headers: { 'content-type': 'application/json' },
            body: { thid: searchCase.thid },
          });
          if (pollResp.status === 200) {
            searchPayload = JSON.parse(pollResp.text);
            break;
          }
          await new Promise((r) => setTimeout(r, 50));
        }

        expect(searchPayload?.resourceType).toBe('Bundle');
        expect(searchPayload?.data?.[0]?.type).toBe('ResearchSubject-search-response-v1.0');
        const matches = extractBundleSearchResources(searchPayload) as any[];
        expect(matches.length).toBeGreaterThanOrEqual(1);
        const firstMatch = matches[0];
        const containedComposition = firstMatch?.contained?.find(
          (resource: any) => resource.resourceType === 'Composition',
        );
        expect(containedComposition?.resourceType).toBe('Composition');
        expect(
          containedComposition?.subject?.reference,
        ).toBe(searchCase.expectedSubject);
      }

      // Step 4: the authenticated actor for the stored assignment deletes one
      // exact version through
      // the normal FHIR batch DELETE entry; the request has no resource body.
      // Authorization invariant: both creator and Communication.subject match.
      // Persistence invariant: the next operational summary and synchronized
      // twin view omit the fact while their lifecycle contracts stay distinct.
      const individualAllergySectionId = getSubjectScopedSectionId(sectionSubjectDid, 'individual', 'allergies');
      const storedAllergy = await vaultRepository.get<any>(
        tenantVaultId,
        'allergy-section-update-integration-001',
        individualAllergySectionId,
      );
      expect(storedAllergy?.['Composition.author']).toBe(EXAMPLE_TENANT_SERVICE_DID);
      expect(storedAllergy?.['Composition.attester']).toBe(clinicalAssignmentIdentifier);
      const storedAllergyVersion = storedAllergy?.['AllergyIntolerance.meta.versionId'];
      expect(storedAllergyVersion).toBeTruthy();

      const deleteBundle = {
        resourceType: 'Bundle',
        type: 'batch',
        entry: [{
          request: {
            method: 'DELETE',
            url: 'AllergyIntolerance/allergy-section-update-integration-001',
            ifMatch: `W/"${storedAllergyVersion}"`,
          },
        }],
      };
      const deleteResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'allergy-section-delete-integration-001',
          iss: clinicalControllerDid,
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [{
              request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
              resource: {
                resourceType: 'Communication',
                status: 'completed',
                meta: { claims: {
                  '@context': 'org.hl7.fhir.r4',
                  'Communication.subject': sectionSubjectDid,
                  'Composition.section': allergiesSection,
                } },
                subject: { reference: sectionSubjectDid },
                payload: [{ contentAttachment: {
                  contentType: 'application/fhir+json',
                  title: 'allergies-section-delete.json',
                  data: Buffer.from(JSON.stringify(deleteBundle), 'utf8').toString('base64'),
                } }],
              },
            }],
          },
        },
      });
      expect(deleteResp.status).toBe(202);

      let deletePayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'allergy-section-delete-integration-001' },
        });
        if (pollResp.status === 200) {
          deletePayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(deletePayload?.data).toEqual(expect.arrayContaining([
        expect.objectContaining({
          id: 'allergy-section-update-integration-001',
          response: { status: '204' },
        }),
      ]));
      expect(await vaultRepository.get<any>(
        tenantVaultId,
        'allergy-section-update-integration-001',
        individualAllergySectionId,
      )).toBeUndefined();
      expect((await vaultRepository.getContainersInSection<any>(
        tenantVaultId,
        getSubjectScopedSectionId(sectionTwinSubjectId, 'digitaltwin', 'allergies'),
      )).some((record: any) =>
        (record['AllergyIntolerance.identifier'] || record['org.hl7.fhir.api.AllergyIntolerance.identifier'])
          === 'urn:uuid:allergy-section-update-integration-001')).toBe(false);

      const summaryAfterDeleteResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'allergy-section-summary-after-delete-integration-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            data: [{
              type: 'Communication',
              resource: {
                resourceType: 'Communication',
                meta: { claims: {
                  '@context': 'org.hl7.fhir.api',
                  'Communication.status': 'completed',
                  'Communication.subject': sectionSubjectDid,
                  'Communication.sender': 'did:web:provider.example.org',
                  'Communication.content-reference': 'individual/org.hl7.fhir.api/Subject/$summary',
                  'Communication.content-attachment-type': 'application/fhir+json',
                  'Communication.content-attachment-data': Buffer.from(JSON.stringify({
                    resourceType: 'Parameters',
                    parameter: [
                      { name: 'subject', valueString: sectionSubjectDid },
                      { name: 'section', valueString: allergiesSection },
                    ],
                  }), 'utf8').toString('base64'),
                } },
              },
            }],
          },
        },
      });
      expect(summaryAfterDeleteResp.status).toBe(202);
      let summaryAfterDeletePayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.api/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'allergy-section-summary-after-delete-integration-001' },
        });
        if (pollResp.status === 200) {
          summaryAfterDeletePayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(summaryAfterDeletePayload?.data?.[0]?.resource?.entry?.some((summaryEntry: any) =>
        summaryEntry?.resource?.resourceType === 'AllergyIntolerance'
        && summaryEntry?.resource?.id === 'allergy-section-update-integration-001')).toBe(false);

      const purgeThid = 'ips-index-provider-offboarding-001';
      const purgeSubmit = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/ResearchSubject/_purge`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: purgeThid,
          body: {
            resourceType: 'Parameters',
            parameter: [{ name: 'subject', valueString: subjectDid }],
          },
        },
      });
      expect(purgeSubmit.status).toBe(202);
      let purgePayload: any;
      for (let i = 0; i < 50; i++) {
        const poll = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/ResearchSubject/_purge-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: purgeThid },
        });
        if (poll.status === 200) {
          purgePayload = JSON.parse(poll.text);
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      expect(purgePayload?.parameter).toEqual([{ name: 'purged', valueBoolean: true }]);
      expect(await vaultRepository.getContainersInSection(tenantVaultId, digitalTwinCompositionSection)).toHaveLength(compositionRecords.length);
      const aliasesAfterPurge = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      expect(aliasesAfterPurge.some((alias: any) => alias.twinSubjectId === twinSubjectId)).toBe(false);

      await setResearchDecision('permit', 'permit-after-provider-return');
      const aliasesAfterReturn = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      const replacementTwinSubjectId = aliasesAfterReturn.find((alias: any) =>
        alias.sourceSubjectHash === createHash('sha256').update(subjectDid).digest('hex'))?.twinSubjectId;
      expect(replacementTwinSubjectId).toMatch(/^urn:uuid:/);
      expect(replacementTwinSubjectId).not.toBe(twinSubjectId);
      expect(await vaultRepository.getContainersInSection(tenantVaultId, digitalTwinCompositionSection)).toHaveLength(compositionRecords.length);
    } finally {
      queueAdapter.stop();
    }
  });

  it('stores one researcher working-selection Composition and finds it by Composition.meta-tag', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = await getOrCreateDigitalTwinSubjectId({
        vaultRepository,
        tenantVaultId,
        sourceSubject: 'did:web:api.acme.org:individual:research-selection-subject-001',
      });
      const hostedOrganizationDid = buildOrganizationDidWeb({
        hostDidWeb: `did:web:${EXAMPLE_HOST_PUBLIC_HOSTNAME}`,
        tenantId: testTenant1TenantId,
        jurisdiction: 'ES',
        version: EXAMPLE_ROUTE_VERSION,
        sector: 'health-care',
      });
      const operationalEmployeeDid = buildProfessionalDidWeb({
        organizationDidWeb: hostedOrganizationDid,
        email: ExampleEmployeeEmails.SharedProfessional,
        role: ExampleEmployeeRoles.Doctor,
      });
      const selectionCompositionId = 'research-selection-01JZ4CV2G1X2M5Y8Y3V4W6Q7R8';
      const selectionTag = {
        id: 'Composition.meta.tag[0]',
        system: 'urn:research:tag:score',
        code: '10',
      };

      const saveResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/Composition/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'researcher-selection-composition-save-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [{
              type: 'Composition',
              request: {
                method: 'POST',
                url: 'digitaltwin/org.hl7.fhir.r4/Composition',
              },
              resource: {
                resourceType: 'Composition',
                id: selectionCompositionId,
                meta: {
                  claims: {
                    '@context': 'org.hl7.fhir.r4',
                    '@type': 'Composition:ResearcherWorkingSelection',
                    'Composition.identifier': selectionCompositionId,
                    'Composition.subject': subjectDid,
                    'Composition.section': HealthcareCoreSections.HistoryOfMedicationUse.attributeValue,
                    'Composition.type': HealthcareCoreSections.PatientSummaryDocument.attributeValue,
                    'Composition.author': operationalEmployeeDid,
                    'Composition.date': '2026-07-01T10:00:00Z',
                  },
                  tag: [selectionTag],
                },
              },
            }],
          },
        },
      });
      expect(saveResp.status).toBe(202);

      let savePayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/Composition/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'researcher-selection-composition-save-001' },
        });
        if (pollResp.status === 200) {
          savePayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(savePayload?.data?.[0]?.response?.status).toBe('201');

      const searchResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_search`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'researcher-selection-composition-search-001',
          body: {
            resourceType: 'Parameters',
            parameter: [
              { name: 'section', valueString: HealthcareCoreSections.HistoryOfMedicationUse.attributeValue },
              { name: 'Composition.meta-tag', valueCoding: { system: 'urn:research:tag:score', code: '10' } },
            ],
          },
        },
      });
      expect(searchResp.status).toBe(202);

      let searchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'researcher-selection-composition-search-001' },
        });
        if (pollResp.status === 200) {
          searchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(searchPayload?.resourceType).toBe('Bundle');
      expect(searchPayload?.data?.[0]?.type).toBe('ResearchSubject-search-response-v1.0');
      const matches = extractBundleSearchResources(searchPayload) as any[];
      expect(matches).toHaveLength(1);
      expect(matches[0]?.resourceType).toBe('ResearchSubject');
      const containedSelection = matches[0]?.contained?.find((resource: any) => resource.resourceType === 'Composition');
      expect(containedSelection?.id).toBe(selectionCompositionId);
      expect(containedSelection?.meta?.tag?.[0]?.system).toBe('urn:research:tag:score');
      expect(containedSelection?.meta?.tag?.[0]?.code).toBe('10');
    } finally {
      queueAdapter.stop();
    }
  });

  // Journey: 1. ingest one veterinary document for an animal; 2. project it
  // under explicit research consent; 3. discover its ResearchSubject; 4.
  // materialize R4 and claims-first summaries.
  // Authorization invariant: only the consented pseudonymous animal subject is
  // materialized. Persistence invariant: exact codes survive; untrusted source
  // display/text and private search fields never surface. Retrospective
  // terminology reconciliation after consent enablement remains separate.
  it('materializes a veterinary digital twin through Communication -> ResearchSubject/$summary', async () => {
    process.env.NODE_ENV = 'test';
    process.env.DB_PROVIDER = 'mem';
    process.env.STORAGE_PROVIDER = 'mem';
    process.env.QUEUE_PROVIDER = 'mem';
    process.env.SECTORS_ALLOWED = 'health-care';
    process.env.ORG_HOST_LEGAL_NAME = 'Gateway Host Services';
    process.env.ORG_HOST_JURISDICTION = 'ES';
    process.env.ORG_HOST_ID_TYPE = 'TAX';
    process.env.ORG_HOST_ID_VALUE = 'A0011223344';
    process.env.ORG_HOST_ADMIN_EMAIL = 'admin@host.com';
    process.env.ORG_HOST_ADMIN_UID = 'host-admin-001';
    process.env.ORG_HOST_ADMIN_ROLE = 'ISCO-08|1111';
    process.env.SECURITY_MODE = 'demo';
    process.env.JSON_LEGACY = 'true';
    process.env.DEMO_ALLOW_INSECURE_BEARER = 'true';

    resetServerConfig();

    const { app, queueAdapter, tenantManager, vaultRepository, kmsService } = await startServer({ listen: false });
    try {
      const hostBootstrapClaims = {
        [SchemaOrgOrganizationClaim.AddressCountry]: process.env.ORG_HOST_JURISDICTION,
        [SchemaOrgOrganizationClaim.IdentifierType]: process.env.ORG_HOST_ID_TYPE,
        [SchemaOrgOrganizationClaim.IdentifierValue]: process.env.ORG_HOST_ID_VALUE,
        [SchemaOrgServiceClaim.Category]: GatewaySector.SYSTEM,
      };
      const hostCollectionName = resolveHostPhysicalCollectionName();
      const tenantClaims = testPayloadCreateTenant1.body.data[0].resource.meta.claims as any;
      const tenantVaultId = getTenantVaultId(tenantClaims[SchemaOrgServiceClaim.Category], testTenant1TenantId);

      const tenantConfig = {
        claims: tenantClaims,
        didConfig: { service: initializeTenantServicesConfig(GatewaySector.HEALTH_CARE) },
        didDocument: { id: 'did:web:api.acme.org', '@context': 'https://www.w3.org/ns/did/v1' },
      };

      await kmsService.provisionKeys(tenantVaultId);
      const secureTenantRecord = await kmsService.protectConfidentialData(
        { id: tenantVaultId, sequence: 0, content: tenantConfig } as any,
        'host',
      );
      await vaultRepository.put(hostCollectionName, [secureTenantRecord as any], getEnvSectionId('tenants'));
      await tenantManager.getTenant(tenantVaultId);

      const subjectDid = 'did:web:api.acme.org:individual:twin-materialization-001';
      const ipsBundle = buildVeterinaryResearchSummaryFixture(subjectDid);
      const sourceMedication = ipsBundle.entry.find(
        (bundleEntry: any) => bundleEntry?.resource?.resourceType === ResourceTypesFhirR4.MedicationStatement,
      )?.resource;
      const sourceObservation = ipsBundle.entry.find(
        (bundleEntry: any) => bundleEntry?.resource?.resourceType === ResourceTypesFhirR4.Observation,
      )?.resource;
      const sourceMedicationCoding = sourceMedication?.medicationCodeableConcept?.coding?.[0];
      const sourceObservationCoding = sourceObservation?.code?.coding?.[0];
      const medicationCodeToken = `${sourceMedicationCoding.system}|${sourceMedicationCoding.code}`;
      const observationCodeToken = `${sourceObservationCoding.system}|${sourceObservationCoding.code}`;
      const documentReference = {
        resourceType: 'DocumentReference',
        id: 'animal-twin-materialization-document-reference-001',
        subject: { reference: subjectDid },
        date: '2026-06-26T10:00:00Z',
        description: 'Veterinary twin materialization source',
        identifier: [{ system: 'urn:ietf:rfc:3986', value: 'urn:uuid:animal-twin-materialization-document-reference-001' }],
        content: [
          {
            attachment: {
              contentType: 'application/fhir+json',
              title: 'veterinary-research-summary.json',
              data: Buffer.from(JSON.stringify(ipsBundle), 'utf8').toString('base64'),
            },
          },
        ],
      };

      const ingestResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-twin-materialization-ingest-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  subject: { reference: subjectDid },
                  sent: '2026-06-26T10:00:00Z',
                  payload: [
                    {
                      contentAttachment: {
                        contentType: 'application/fhir+json',
                        title: 'ips-document-reference.json',
                        data: Buffer.from(JSON.stringify(documentReference), 'utf8').toString('base64'),
                      },
                    },
                  ],
                },
              },
            ],
          },
        },
      });
      expect(ingestResp.status).toBe(202);

      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/individual/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-twin-materialization-ingest-001' },
        });
        if (pollResp.status === 200) break;
        await new Promise((r) => setTimeout(r, 50));
      }

      await submitConsentRuleAndPoll({
        app,
        tenantId: testTenant1TenantId,
        jurisdiction: 'ES',
        sector: 'health-care',
        format: 'org.hl7.fhir.r4',
        thid: 'ips-twin-materialization-explicit-permit-001',
        claims: buildDemoResearchPermitByRoleConsent({ subjectDid }),
      });

      const aliases = await vaultRepository.getContainersInSection<any>(tenantVaultId, getDigitalTwinSubjectAliasSectionId());
      const twinSubjectId = aliases.find((alias: any) =>
        alias.sourceSubjectHash === createHash('sha256').update(subjectDid).digest('hex'))?.twinSubjectId;

      const searchResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_search`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-twin-materialization-search-001',
          body: {
            resourceType: 'Parameters',
            parameter: [
              { name: 'section', valueString: HealthcareCoreSections.HistoryOfMedicationUse.attributeValue },
              { name: 'MedicationStatement.code', valueString: medicationCodeToken },
            ],
          },
        },
      });
      expect(searchResp.status).toBe(202);

      let searchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/ResearchSubject/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-twin-materialization-search-001' },
        });
        if (pollResp.status === 200) {
          searchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      const matches = extractBundleSearchResources(searchPayload) as any[];
      expect(matches.length).toBeGreaterThanOrEqual(1);
      const matchedSubject = matches[0]?.contained?.find(
        (resource: any) => resource.resourceType === 'Composition',
      )?.subject?.reference;
      expect(matchedSubject).toBe(twinSubjectId);

      const r4MaterializeResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-twin-materialization-r4-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: { method: 'POST', url: 'digitaltwin/org.hl7.fhir.r4/Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  subject: { reference: twinSubjectId },
                  sent: '2026-06-26T11:00:00Z',
                  payload: [
                    {
                      contentReference: {
                        reference: `digitaltwin/org.hl7.fhir.r4/ResearchSubject/$summary?subject=${encodeURIComponent(twinSubjectId)}`,
                      },
                    },
                  ],
                },
              },
            ],
          },
        },
      });
      expect(r4MaterializeResp.status).toBe(202);

      let r4Payload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.r4/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-twin-materialization-r4-001' },
        });
        if (pollResp.status === 200) {
          r4Payload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(r4Payload?.data?.[0]?.type).toBe('Bundle-summary-response-v1.0');
      expect(r4Payload?.data?.[0]?.resource?.resourceType).toBe('Bundle');
      expect(r4Payload?.data?.[0]?.resource?.type).toBe('document');
      expect(r4Payload?.data?.[0]?.resource?.entry?.[0]?.fullUrl).toMatch(/^urn:uuid:/);
      expect(r4Payload?.data?.[0]?.resource?.entry?.[0]?.resource?.resourceType).toBe('Composition');
      expect(
        r4Payload?.data?.[0]?.resource?.entry?.some((entry: any) => entry?.resource?.resourceType === 'MedicationStatement'),
      ).toBe(true);
      expect(
        r4Payload?.data?.[0]?.resource?.entry?.some((entry: any) => entry?.resource?.resourceType === 'Observation'),
      ).toBe(true);
      const r4Medication = r4Payload?.data?.[0]?.resource?.entry
        ?.map((entry: any) => entry?.resource)
        .find((resource: any) => resource?.resourceType === ResourceTypesFhirR4.MedicationStatement);
      const r4Observation = r4Payload?.data?.[0]?.resource?.entry
        ?.map((entry: any) => entry?.resource)
        .find((resource: any) => resource?.resourceType === ResourceTypesFhirR4.Observation);
      expect(r4Medication?.medicationCodeableConcept).toEqual({
        coding: [{
          system: sourceMedicationCoding.system,
          code: sourceMedicationCoding.code,
          userSelected: sourceMedicationCoding.userSelected,
        }],
      });
      expect(r4Observation?.code).toEqual({
        coding: [{
          system: sourceObservationCoding.system,
          code: sourceObservationCoding.code,
          userSelected: sourceObservationCoding.userSelected,
        }],
      });

      const apiMaterializeResp = await invokeExpress(app, {
        method: 'POST',
        url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.api/Communication/_batch`,
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo-token' },
        body: {
          thid: 'ips-twin-materialization-api-001',
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: { method: 'POST', url: 'digitaltwin/org.hl7.fhir.api/Communication' },
                resource: {
                  resourceType: 'Communication',
                  id: 'ips-twin-materialization-api-request',
                  meta: {
                    claims: {
                      '@context': 'org.hl7.fhir.api',
                      [CommunicationClaim.Status]: 'completed',
                      [CommunicationClaim.Subject]: twinSubjectId,
                      [CommunicationClaim.Sent]: '2026-06-26T11:05:00Z',
                      [CommunicationClaim.ContentReference]: 'digitaltwin/org.hl7.fhir.api/ResearchSubject/$summary',
                      [CommunicationClaim.ContentAttachmentType]: 'application/fhir+json',
                      [CommunicationClaim.ContentAttachmentData]: Buffer.from(JSON.stringify({
                        resourceType: 'Parameters',
                        parameter: [
                          { name: 'subject', valueString: twinSubjectId },
                          {
                            name: 'section',
                            valueString: HealthcareCoreSections.HistoryOfMedicationUse.attributeValue,
                          },
                          {
                            name: 'section',
                            valueString: HealthcareCoreSections.VitalSigns.attributeValue,
                          },
                        ],
                      }), 'utf8').toString('base64'),
                    },
                  },
                },
              },
            ],
          },
        },
      });
      expect(apiMaterializeResp.status).toBe(202);

      let apiPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: `/${testTenant1TenantId}/cds-ES/v1/health-care/digitaltwin/org.hl7.fhir.api/Communication/_batch-response`,
          headers: { 'content-type': 'application/json' },
          body: { thid: 'ips-twin-materialization-api-001' },
        });
        if (pollResp.status === 200) {
          apiPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(apiPayload?.data?.[0]?.type).toBe('Bundle-summary-response-v1.0');
      expect(apiPayload?.data?.[0]?.resource?.resourceType).toBe('Bundle');
      expect(apiPayload?.data?.[0]?.resource?.entry?.[0]?.fullUrl).toMatch(/^urn:uuid:/);
      expect(apiPayload?.data?.[0]?.resource?.entry?.[0]?.resource?.section?.[0]?.entry?.length)
        .toBeGreaterThan(0);
      const apiMedication = apiPayload?.data?.[0]?.resource?.entry
        ?.find((entry: any) => entry?.resource?.resourceType === ResourceTypesFhirR4.MedicationStatement)
        ?.resource;
      const apiObservation = apiPayload?.data?.[0]?.resource?.entry
        ?.find((entry: any) => entry?.resource?.resourceType === ResourceTypesFhirR4.Observation)
        ?.resource;
      expect(apiMedication?.meta?.claims).toMatchObject({
        'MedicationStatement.code': medicationCodeToken,
      });
      expect(apiMedication?.meta?.claims).not.toHaveProperty('MedicationStatement.code-display');
      expect(apiMedication?.meta?.claims).not.toHaveProperty('MedicationStatement.code-text');
      expect(apiObservation?.meta?.claims).toMatchObject({
        'Observation.code': observationCodeToken,
      });
      expect(apiObservation?.meta?.claims).not.toHaveProperty('Observation.code-display');
      expect(apiObservation?.meta?.claims).not.toHaveProperty('Observation.code-text');
      for (const materializedResource of [apiMedication, apiObservation]) {
        expect(materializedResource?.meta?.claims).not.toHaveProperty('indexed');
        expect(JSON.stringify(materializedResource)).not.toContain('__digitalTwinSearch');
      }
      const apiMedicationEntry = apiPayload?.data?.[0]?.resource?.entry
        ?.find((entry: any) => entry?.resource?.resourceType === 'MedicationStatement');
      expect(Object.keys(apiMedicationEntry.resource).sort()).toEqual(['id', 'meta', 'resourceType']);
      expect(apiMedicationEntry.resource.meta.claims).toBeDefined();
      expect(apiMedicationEntry.resource.meta.claims['MedicationStatement.subject']).toBe(twinSubjectId);
    } finally {
      queueAdapter.stop();
    }
  });
});
