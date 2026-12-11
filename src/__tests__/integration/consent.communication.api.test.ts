// Flow contract: authorize a controller, read three grouped Consent grants, narrow and restore the jurisdictions through the Consent route, then withdraw each grant from both persisted views.
import { resolveHostPhysicalCollectionName } from '../../config/storage-layout';
import { createHash } from 'node:crypto';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
// Flow contract: locally authored Consent projections require one cryptographically verified actor and dual-profile search readback.
import { extractBundleSearchResources } from "sos-sdk-core-ts/gateway-response-reader";
import { invokeExpress } from './helpers/invokeExpress';
import { getTenantVaultId, generateTenantCollectionNameFromClaims } from '../../utils/tenant';
import { SchemaOrgOrganizationClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { HealthcareConsentActions } from 'sos-data-utils-ts/gateway-profile-values';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { getHealthcareRoleByClaim, HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { testPayloadCreateTenant1 } from '../data/end-to-end.data';
import { initializeTenantServicesConfig } from '../../utils/services';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { startServer, resetServerConfig } from '../../server';
import { getEnvSectionId } from '../../utils/section-env';
import { getIndividualSectionId, getSubjectScopedSectionId } from '../../utils/individual-sections';
import { ClaimConsent } from "fhir-data-utils-ts/claims";
import { ConsentDecisions, ConsentStatuses } from "fhir-data-utils-ts/claims";
import { getClaimValue } from '../../utils/claims';
import { testTenant1TenantId } from '../data/organization.data';
import { KnownClaimNamespaces } from 'sos-data-utils-ts/gateway-transport-values';
import {
  EXAMPLE_CONSENT_DATE,
  EXAMPLE_EMAIL_PROFESSIONAL,
  EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN,
  EXAMPLE_HEALTHCARE_JURISDICTION,
  EXAMPLE_PROVIDER_ORGANIZATION_DID,
  EXAMPLE_SECONDARY_EU_COUNTRY,
  EXAMPLE_SUBJECT_DID,
} from 'sos-data-utils-ts/gateway-flow-examples';
import { configureAuthenticatedTestActor } from './helpers/authenticated-test-actor';
import { CommunicationClaim } from "fhir-data-utils-ts/claims";
import {
  PUBLIC_HEALTH_STATISTICS_CONSENT_PURPOSE,
  PUBLIC_HEALTH_STATISTICS_REPORT,
} from '../../utils/public-health-statistics';

const ODRL_MEDIA_TYPE = 'application/odrl+json';
const FHIR_JSON_MEDIA_TYPE = 'application/fhir+json';

function buildCommunicationBatchPath(
  tenantId: string,
  jurisdiction: string,
  sector: string,
  format: string,
  action: '_batch' | '_batch-response',
): string {
  return `/${tenantId}/cds-${jurisdiction}/v1/${sector}/individual/${format}/Communication/${action}`;
}

function buildIdentifierUuidForTesting(
  resourceType: 'consent',
  qualifier: 'professional' | 'organization' | 'jurisdictions' | 'draft' | 'statistics',
  sequence: number,
): string {
  return `urn:uuid:${resourceType}-${qualifier}-${String(sequence).padStart(3, '0')}`;
}

describe('Consent via Communication API (integration)', () => {
  afterEach(() => {
    resetServerConfig();
  });

  it('ingests three separate consent permissions via Communication and persists readable consent projections', async () => {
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
    const authenticatedActor = await configureAuthenticatedTestActor();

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
      const tenantVaultId = getTenantVaultId(
        tenantClaims[SchemaOrgServiceClaim.Category],
        testTenant1TenantId,
      );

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
      const consentBundleSummaryNote = 'Bundle of Consents containing: 0 personal consents, 1 professional consent, 1 organizational consent, 1 jurisdictional consent.';
      const allSectionsWildcard = '*';
      const communicationFormat = KnownClaimNamespaces['org.hl7.fhir.r4'];
      const consentClaimsContext = KnownClaimNamespaces['org.hl7.fhir.api'];
      const makeAttachment = (agreement: string) => Buffer.from(
        JSON.stringify({ agreement }),
        'utf8',
      ).toString('base64');
      const makeConsentResource = (
        identifier: string,
        actorIdentifier: string,
        purpose: string,
        action: string,
        attachmentData: string,
      ) => ({
        resourceType: 'Consent',
        status: 'active',
        meta: {
          claims: {
            '@context': consentClaimsContext,
            [ClaimConsent.decision]: ConsentDecisions.Permit,
            [ClaimConsent.subject]: subjectDid,
            [ClaimConsent.identifier]: identifier,
            [ClaimConsent.grantee]: actorIdentifier,
            [ClaimConsent.date]: EXAMPLE_CONSENT_DATE,
            [ClaimConsent.purpose]: purpose,
            [ClaimConsent.action]: action,
            [ClaimConsent.actorIdentifier]: actorIdentifier,
            [ClaimConsent.actorRole]: EXAMPLE_HEALTHCARE_ACTOR_ROLE_PHYSICIAN,
            [ClaimConsent.attachmentContentType]: ODRL_MEDIA_TYPE,
            [ClaimConsent.attachmentData]: attachmentData,
          },
        },
      });

      const consent1 = makeConsentResource(
        buildIdentifierUuidForTesting('consent', 'professional', 1),
        EXAMPLE_EMAIL_PROFESSIONAL,
        HealthcareConsentPurposes.Treatment,
        allSectionsWildcard,
        makeAttachment('professional full IPS access'),
      );
      const consent2 = makeConsentResource(
        buildIdentifierUuidForTesting('consent', 'organization', 1),
        EXAMPLE_PROVIDER_ORGANIZATION_DID,
        HealthcareConsentPurposes.EmergencyTreatment,
        HealthcareConsentActions.PatientSummaryDocument,
        makeAttachment('organization emergency treatment access'),
      );
      const consent3 = makeConsentResource(
        buildIdentifierUuidForTesting('consent', 'jurisdictions', 1),
        `${EXAMPLE_HEALTHCARE_JURISDICTION},${EXAMPLE_SECONDARY_EU_COUNTRY}`,
        HealthcareConsentPurposes.EmergencyTreatment,
        HealthcareConsentActions.PatientSummaryDocument,
        makeAttachment('jurisdiction emergency treatment access'),
      );

      const thidBatch = 'communication-consent-batch-001';
      const submitResp = await invokeExpress(app, {
        method: 'POST',
        url: buildCommunicationBatchPath(
          testTenant1TenantId,
          EXAMPLE_HEALTHCARE_JURISDICTION,
          GatewaySector.HEALTH_CARE,
          communicationFormat,
          '_batch',
        ),
        headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
        body: {
          thid: thidBatch,
          body: {
            resourceType: 'Bundle',
            type: 'batch',
            entry: [
              {
                request: { method: 'POST', url: 'individual/org.hl7.fhir.r4/Communication' },
                resource: {
                  resourceType: 'Communication',
                  status: 'completed',
                  meta: {
                    claims: {
                      '@context': communicationFormat,
                      'Communication.subject': subjectDid,
                      'Communication.sent': '2026-05-22T10:00:00Z',
                    },
                  },
                  subject: { reference: subjectDid },
                  sent: '2026-05-22T10:00:00Z',
                  note: [{ text: consentBundleSummaryNote }],
                  payload: [
                    {
                      contentAttachment: {
                        contentType: FHIR_JSON_MEDIA_TYPE,
                        title: 'consent-professional.json',
                        data: Buffer.from(JSON.stringify(consent1), 'utf8').toString('base64'),
                      },
                    },
                    {
                      contentAttachment: {
                        contentType: FHIR_JSON_MEDIA_TYPE,
                        title: 'consent-organization.json',
                        data: Buffer.from(JSON.stringify(consent2), 'utf8').toString('base64'),
                      },
                    },
                    {
                      contentAttachment: {
                        contentType: FHIR_JSON_MEDIA_TYPE,
                        title: 'consent-jurisdictions.json',
                        data: Buffer.from(JSON.stringify(consent3), 'utf8').toString('base64'),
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

      let batchPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: buildCommunicationBatchPath(
            testTenant1TenantId,
            EXAMPLE_HEALTHCARE_JURISDICTION,
            GatewaySector.HEALTH_CARE,
            communicationFormat,
            '_batch-response',
          ),
          headers: { 'content-type': 'application/json' },
          body: { thid: thidBatch },
        });
        if (pollResp.status === 200) {
          batchPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(batchPayload?.resourceType).toBe('Bundle');
      expect(batchPayload?.data?.[0]?.response?.status).toBe('200');

      const attachments = await vaultRepository.getContainersInSection<{ id: string; contentType?: string }>(
        tenantVaultId,
        getIndividualSectionId(subjectDid, 'attachments'),
      );
      const rules = await vaultRepository.getContainersInSection(
        tenantVaultId,
        getIndividualSectionId(subjectDid, 'rules'),
      );
      const consents = await vaultRepository.getContainersInSection(
        tenantVaultId,
        getSubjectScopedSectionId(subjectDid, 'individual', 'consents'),
      );

      const expectedConsentAttachmentIds = [consent1, consent2, consent3].map(({ meta: { claims } }) =>
        createHash('sha3-384').update(Buffer.from(claims[ClaimConsent.attachmentData], 'base64')).digest('hex'),
      );
      expect(attachments.filter(attachment => attachment.contentType === ODRL_MEDIA_TYPE).map(({ id }) => id).sort())
        .toEqual(expectedConsentAttachmentIds.sort());
      expect(attachments.filter(attachment => attachment.contentType === ResourceTypesFhirR4.DocumentReference))
        .toHaveLength(3);
      expect(attachments).toHaveLength(6);
      expect(rules).toHaveLength(3);
      expect(consents).toHaveLength(3);
      expect(rules.map((rule: any) => getClaimValue(rule, ClaimConsent.identifier)).sort()).toEqual([
        buildIdentifierUuidForTesting('consent', 'jurisdictions', 1),
        buildIdentifierUuidForTesting('consent', 'organization', 1),
        buildIdentifierUuidForTesting('consent', 'professional', 1),
      ]);
      expect(rules.every((rule: any) => !getClaimValue(rule, ClaimConsent.attachmentData))).toBe(true);
      expect(consents.map((consent: any) => getClaimValue(consent, ClaimConsent.identifier)).sort()).toEqual([
        buildIdentifierUuidForTesting('consent', 'jurisdictions', 1),
        buildIdentifierUuidForTesting('consent', 'organization', 1),
        buildIdentifierUuidForTesting('consent', 'professional', 1),
      ]);
      expect(consents.map((consent: any) => getClaimValue(consent, ClaimConsent.actorIdentifier)).sort()).toEqual([
        `${EXAMPLE_HEALTHCARE_JURISDICTION},${EXAMPLE_SECONDARY_EU_COUNTRY}`,
        EXAMPLE_PROVIDER_ORGANIZATION_DID,
        EXAMPLE_EMAIL_PROFESSIONAL,
      ]);
      expect(consents.map((consent: any) => getClaimValue(consent, ClaimConsent.purpose)).sort()).toEqual([
        HealthcareConsentPurposes.EmergencyTreatment,
        HealthcareConsentPurposes.EmergencyTreatment,
        HealthcareConsentPurposes.Treatment,
      ].sort());
      const physician = getHealthcareRoleByClaim(HealthcareActorRoles.Physician);
      expect(physician).toBeDefined();
      const canonicalPhysicianRole = `${physician!.codingSystem}|${physician!.code}`;
      expect(consents.map((consent: any) => getClaimValue(consent, ClaimConsent.actorRole))).toEqual([
        canonicalPhysicianRole,
        canonicalPhysicianRole,
        canonicalPhysicianRole,
      ]);

      // A request uses the same FHIR Consent vocabulary as the eventual rule,
      // but `draft` keeps it inbox-only until the controller accepts it.
      const draftConsentBase = makeConsentResource(
        buildIdentifierUuidForTesting('consent', 'draft', 1),
        EXAMPLE_EMAIL_PROFESSIONAL,
        HealthcareConsentPurposes.Treatment,
        HealthcareConsentActions.PatientSummaryDocument,
        makeAttachment('draft professional access request'),
      );
      const draftConsent = {
        ...draftConsentBase,
        status: ConsentStatuses.Draft,
        meta: {
          ...draftConsentBase.meta,
          claims: {
            ...draftConsentBase.meta.claims,
            [ClaimConsent.status]: ConsentStatuses.Draft,
          },
        },
      };
      const draftConsentBundle = {
        resourceType: 'Bundle',
        type: 'batch',
        entry: [{
          request: { method: 'POST', url: 'Consent' },
          resource: draftConsent,
        }],
      };
      const thidDraft = 'communication-consent-draft-001';
      const draftSubmitResp = await invokeExpress(app, {
        method: 'POST',
        url: buildCommunicationBatchPath(
          testTenant1TenantId,
          EXAMPLE_HEALTHCARE_JURISDICTION,
          GatewaySector.HEALTH_CARE,
          communicationFormat,
          '_batch',
        ),
        headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
        body: {
          thid: thidDraft,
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
                  contentAttachment: {
                    contentType: FHIR_JSON_MEDIA_TYPE,
                    title: 'draft-consent-request.json',
                    data: Buffer.from(JSON.stringify(draftConsentBundle), 'utf8').toString('base64'),
                  },
                }],
              },
            }],
          },
        },
      });
      expect(draftSubmitResp.status).toBe(202);

      let draftPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: buildCommunicationBatchPath(
            testTenant1TenantId,
            EXAMPLE_HEALTHCARE_JURISDICTION,
            GatewaySector.HEALTH_CARE,
            communicationFormat,
            '_batch-response',
          ),
          headers: { 'content-type': 'application/json' },
          body: { thid: thidDraft },
        });
        if (pollResp.status === 200) {
          draftPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(draftPayload?.data?.[0]?.response?.status).toBe('200');
      expect(await vaultRepository.getContainersInSection(
        tenantVaultId,
        getIndividualSectionId(subjectDid, 'rules'),
      )).toHaveLength(3);

      const thidRead = 'communication-consent-read-001';
      const readResp = await invokeExpress(app, {
        method: 'POST',
        url: buildCommunicationBatchPath(
          testTenant1TenantId,
          EXAMPLE_HEALTHCARE_JURISDICTION,
          GatewaySector.HEALTH_CARE,
          communicationFormat,
          '_batch',
        ),
        headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
        body: {
          thid: thidRead,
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
                  payload: [
                    {
                      contentReference: {
                        reference: 'individual/org.hl7.fhir.api/Subject/_search',
                      },
                      contentAttachment: {
                        contentType: FHIR_JSON_MEDIA_TYPE,
                        title: 'subject-consent-search-parameters.json',
                        data: Buffer.from(JSON.stringify({
                          resourceType: 'Parameters',
                          parameter: [
                            { name: 'subject', valueString: subjectDid },
                          ],
                        }), 'utf8').toString('base64'),
                      },
                    },
                  ],
                },
              },
            ],
          },
        },
      });
      expect(readResp.status).toBe(202);

      let readPayload: any;
      for (let i = 0; i < 50; i++) {
        const pollResp = await invokeExpress(app, {
          method: 'POST',
          url: buildCommunicationBatchPath(
            testTenant1TenantId,
            EXAMPLE_HEALTHCARE_JURISDICTION,
            GatewaySector.HEALTH_CARE,
            communicationFormat,
            '_batch-response',
          ),
          headers: { 'content-type': 'application/json' },
          body: { thid: thidRead },
        });
        if (pollResp.status === 200) {
          readPayload = JSON.parse(pollResp.text);
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }

      expect(readPayload?.resourceType).toBe('Bundle');
      expect(readPayload?.data?.[0]?.response?.status).toBe('200');
      expect(readPayload?.data?.[0]?.type).toBe('Subject-search-response-v1.0');
      expect(extractBundleSearchResources(readPayload)).toHaveLength(3);

      const communications = await vaultRepository.getContainersInSection(
        tenantVaultId,
        getSubjectScopedSectionId(subjectDid, 'individual', 'communications'),
      );
      expect(communications).toHaveLength(3);
      const readableCommunicationClaims = await Promise.all(communications.map(async (communication: any) => {
        const content = await kmsService.unprotectConfidentialData<any>(communication, tenantVaultId);
        return content?.claims;
      }));
      expect(
        readableCommunicationClaims.some((claims: any) => claims?.[CommunicationClaim.NoteText] === consentBundleSummaryNote),
      ).toBe(true);

      const statisticalOpposition = makeConsentResource(
        buildIdentifierUuidForTesting('consent', 'statistics', 1),
        tenantConfig.didDocument.id,
        PUBLIC_HEALTH_STATISTICS_CONSENT_PURPOSE,
        PUBLIC_HEALTH_STATISTICS_REPORT,
        makeAttachment('public-health statistical opposition'),
      );
      const oppositionClaims = {
        ...statisticalOpposition.meta.claims,
        [ClaimConsent.decision]: ConsentDecisions.Deny,
        [ClaimConsent.status]: ConsentStatuses.Active,
      };
      const consentPath = `/${testTenant1TenantId}/cds-${EXAMPLE_HEALTHCARE_JURISDICTION}/v1/${GatewaySector.HEALTH_CARE}/individual/${communicationFormat}/Consent`;
      const oppositionThread = 'statistical-opposition-001';
      const oppositionSubmit = await invokeExpress(app, {
        method: 'POST',
        url: `${consentPath}/_batch`,
        headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
        body: {
          thid: oppositionThread,
          body: {
            resourceType: ResourceTypesFhirR4.Bundle,
            type: 'batch',
            entry: [{
              request: { method: 'POST', url: `individual/${communicationFormat}/Consent` },
              resource: { resourceType: ResourceTypesFhirR4.Consent, meta: { claims: oppositionClaims } },
            }],
          },
        },
      });
      expect(oppositionSubmit.status).toBe(202);

      let oppositionResult: unknown;
      for (let attempt = 0; attempt < 50; attempt++) {
        const response = await invokeExpress(app, {
          method: 'POST',
          url: `${consentPath}/_batch-response`,
          headers: { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader },
          body: { thid: oppositionThread },
        });
        if (response.status === 200) {
          oppositionResult = JSON.parse(response.text);
          break;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      expect(oppositionResult).toMatchObject({ data: [{ response: { status: '201' } }] });
      const savedRules = await vaultRepository.getContainersInSection(
        tenantVaultId, getIndividualSectionId(subjectDid, 'rules'),
      );
      const statisticalRule = savedRules.find(rule =>
        getClaimValue(rule, ClaimConsent.action) === PUBLIC_HEALTH_STATISTICS_REPORT);
      expect(statisticalRule).toBeDefined();
      expect(getClaimValue(statisticalRule!, ClaimConsent.decision)).toBe(ConsentDecisions.Deny);
      expect(getClaimValue(statisticalRule!, ClaimConsent.subject)).toBe(subjectDid);
      expect(getClaimValue(statisticalRule!, ClaimConsent.actorIdentifier)).toBe(tenantConfig.didDocument.id);
      expect(savedRules).toHaveLength(4);

      const writeConsent = async (resource: typeof consent3, method: 'POST' | 'DELETE', sequence: number) => {
        const thid = `direct-consent-lifecycle-${sequence}`;
        const headers = { 'content-type': 'application/json', authorization: authenticatedActor.authorizationHeader };
        const submitted = await invokeExpress(app, {
          method: 'POST', url: `${consentPath}/_batch`, headers,
          body: { thid, body: {
            resourceType: ResourceTypesFhirR4.Bundle, type: 'batch',
            entry: [{ request: { method, url: `individual/${communicationFormat}/Consent` }, resource }],
          } },
        });
        expect(submitted.status).toBe(202);
        for (let i = 0; i < 50; i++) {
          const response = await invokeExpress(app, {
            method: 'POST', url: `${consentPath}/_batch-response`, headers, body: { thid },
          });
          if (response.status === 200) return JSON.parse(response.text).data[0].response;
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        throw new Error('Consent lifecycle response timed out');
      };
      const grantedJurisdictions = async (section: string) => {
        const rows = await vaultRepository.getContainersInSection(tenantVaultId, section);
        return rows.filter(rule => getClaimValue(rule, ClaimConsent.identifier) === consent3.meta.claims[ClaimConsent.identifier])
          .map(rule => getClaimValue(rule, ClaimConsent.actorIdentifier));
      };
      const originalJurisdictions = consent3.meta.claims[ClaimConsent.actorIdentifier];
      const narrowed = {
        ...consent3,
        meta: { claims: {
          ...consent3.meta.claims,
          [ClaimConsent.status]: ConsentStatuses.Active,
          [ClaimConsent.actorIdentifier]: EXAMPLE_HEALTHCARE_JURISDICTION,
          [ClaimConsent.grantee]: EXAMPLE_HEALTHCARE_JURISDICTION,
          [ClaimConsent.attachmentData]: makeAttachment('one jurisdiction emergency treatment access'),
        } },
      };
      const ruleSections = [
        getIndividualSectionId(subjectDid, 'rules'),
        getSubjectScopedSectionId(subjectDid, 'individual', 'consents'),
      ];
      expect(await writeConsent(narrowed, 'POST', 1)).toMatchObject({ status: '201' });
      for (const section of ruleSections) expect(await grantedJurisdictions(section)).toEqual([EXAMPLE_HEALTHCARE_JURISDICTION]);
      const restored = { ...consent3, meta: { claims: { ...consent3.meta.claims, [ClaimConsent.status]: ConsentStatuses.Active } } };
      expect(await writeConsent(restored, 'POST', 2)).toMatchObject({ status: '201' });
      for (const section of ruleSections) expect(await grantedJurisdictions(section)).toEqual([originalJurisdictions]);
      for (const [sequence, resource] of [restored, consent2, consent1].entries()) {
        expect(await writeConsent(resource, 'DELETE', sequence + 3)).toMatchObject({ status: '204' });
      }
      for (const section of ruleSections) {
        const remaining = await vaultRepository.getContainersInSection(tenantVaultId, section);
        expect(remaining.map(rule => getClaimValue(rule, ClaimConsent.identifier))).toEqual([
          oppositionClaims[ClaimConsent.identifier],
        ]);
      }
    } finally {
      queueAdapter.stop();
    }
  });
});
