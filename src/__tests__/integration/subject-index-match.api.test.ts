// Flow contract: 1. Authenticate the portal service before resolving patient evidence. 2. Bind the launch purpose to the registered SMART client, recheck the exact ICA organization and its expiry and map only approved source role and identifier codes. 3. Evaluate provider Consent and audit before exposing a match. 4. Withhold patient details on denial or unavailable evidence.
import express from 'express';
import request from 'supertest';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { HealthcarePermissionSummarySections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareActorRoles, ISCO08_CODING_SYSTEM } from 'sos-data-utils-ts/healthcare-roles';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { SubjectIndexAccessManager } from '../../managers/SubjectIndexAccessManager';
import { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import { InMemoryEnvelopeAdapter } from '../../services/kms-envelope-adapter';
import { InMemoryWrappedKeyRepository } from '../../services/wrapped-key-repository';
import { KmsService } from '../../services/KmsService';
import { getIndividualSectionId } from '../../utils/individual-sections';
import { jest } from '@jest/globals';
import { SUBJECT_INDEX_MATCH_EXAMPLE as example } from '../../api-examples/subject-index.examples';
import { createSubjectIndexMatchRouter, type SubjectIndexMatchOptions } from '../../routes/subject-index-match';

const authorization = 'Bearer synthetic-index-service-test-credential';
const emergencyLaunch = { clientId: 'synthetic-emergency-client', purpose: HealthcareConsentPurposes.EmergencyTreatment };
const fixedTime = Date.parse('2026-12-11T17:20:00Z');

function fixture(resolver?: SubjectIndexMatchOptions['resolve']) {
  const resolve = jest.fn<SubjectIndexMatchOptions['resolve']>()
    .mockResolvedValue({ status: 'matched', indexProviderDid: 'did:web:index.example.test',
      subjectReference: 'did:web:index.example.test:individual:multibase:zSubject', grantedScopes: ['private-scope'],
      grantedSections: ['LOINC|48765-2'], summary: { resourceType: 'Bundle', type: 'document', entry: [] } });
  const verifyOrganization = jest.fn<SubjectIndexMatchOptions['verifyOrganization']>().mockResolvedValue(example.organization);
  const app = express();
  app.use(createSubjectIndexMatchRouter({
    serviceToken: authorization.slice(7), network: 'test-network', now: () => fixedTime, resolve: resolver ?? resolve, verifyOrganization,
    profiles: {
      [example.identity.issuer]: {
        sector: 'health-care',
        clientPurposes: { [example.launch.clientId]: HealthcareConsentPurposes.Treatment, [emergencyLaunch.clientId]: emergencyLaunch.purpose },
        sections: ['LOINC|48765-2'],
        roles: { 'http://snomed.info/sct|59058001': 'ISCO-08|2211' },
        identifierSystems: { [example.identifiers[0].system]: { codingSystem: example.identifiers[0].codingSystem, jurisdiction: 'CA-AB' } },
      },
    },
  }));
  return { app, resolve, verifyOrganization };
}

it('authenticates the caller and forwards only bound evidence to the provider', async () => {
  const { app, resolve, verifyOrganization } = fixture();
  const response = await request(app).post('/ehr-patient-matches/resolve').set('Authorization', authorization).send(example);
  expect(response.status).toBe(200);
  expect(response.body).toEqual({
    status: 'matched', indexProviderDid: 'did:web:index.example.test', subjectReference: 'did:web:index.example.test:individual:multibase:zSubject',
    summary: { resourceType: 'Bundle', type: 'document', entry: [] },
  });
  expect(verifyOrganization).toHaveBeenCalledWith({ domain: 'clinic.example.test', jurisdiction: 'CA-BC', sector: 'health-care' });
  expect(resolve).toHaveBeenCalledWith(expect.objectContaining({
    actor: expect.objectContaining({ jurisdiction: 'CA-BC', role: `${ISCO08_CODING_SYSTEM}|2211` }),
    identifiers: [{ codingSystem: example.identifiers[0].codingSystem, jurisdiction: 'CA-AB', codeValue: example.identifiers[0].value }],
    sections: ['LOINC|48765-2'],
    purpose: HealthcareConsentPurposes.Treatment,
  }));
});

it('denies unauthorized clients, unknown roles, forged namespace and ICA mismatch without resolving the patient', async () => {
  const { app, resolve, verifyOrganization } = fixture();
  const post = () => request(app).post('/ehr-patient-matches/resolve');
  expect((await post().send(example)).status).toBe(401);
  expect((await post().set('Authorization', authorization).send({
    ...example, assignment: { ...example.assignment, codes: [{ system: 'client:unspecified', code: 'doctor' }] },
  })).status).toBe(403);
  expect((await post().set('Authorization', authorization).send({
    ...example, identifiers: [{ ...example.identifiers[0], jurisdiction: 'CA-BC' }],
  })).status).toBe(403);
  expect((await post().set('Authorization', authorization).send({
    ...example, organization: { ...example.organization, network: 'network' },
  })).status).toBe(403);
  verifyOrganization.mockResolvedValueOnce({ ...example.organization, jurisdiction: 'CA-ON' });
  expect((await post().set('Authorization', authorization).send(example)).status).toBe(403);
  expect(resolve).not.toHaveBeenCalled();
});

it('rejects unsupported summary formats before verifying a clinic or resolving a patient', async () => {
  const { app, resolve, verifyOrganization } = fixture();
  const response = await request(app).post('/ehr-patient-matches/resolve')
    .query({ summaryFormat: 'org.hl7.fhir.r5' })
    .set('Authorization', authorization).send(example);
  expect(response.status).toBe(400);
  expect(response.body).toEqual({ status: 'invalid-format' });
  expect(verifyOrganization).not.toHaveBeenCalled();
  expect(resolve).not.toHaveBeenCalled();
});

it('prevents a routine or unknown SMART client from asserting emergency purpose', async () => {
  const { app, resolve } = fixture();
  const post = (launch: typeof example.launch) => request(app).post('/ehr-patient-matches/resolve')
    .set('Authorization', authorization).send({ ...example, launch });
  expect((await post({ ...emergencyLaunch, clientId: example.launch.clientId })).status).toBe(403);
  expect((await post({ ...emergencyLaunch, clientId: 'unregistered-client' })).status).toBe(403);
  expect((await post(emergencyLaunch)).status).toBe(200);
  expect(resolve).toHaveBeenCalledTimes(1);
  expect(resolve).toHaveBeenCalledWith(expect.objectContaining({ purpose: HealthcareConsentPurposes.EmergencyTreatment }));
});

it('returns a bare denial or unavailable result without any candidate or exception details', async () => {
  const { app, resolve } = fixture();
  resolve.mockResolvedValueOnce({ status: 'denied' }).mockRejectedValueOnce(new Error('private identifier'));
  const post = () => request(app).post('/ehr-patient-matches/resolve').set('Authorization', authorization).send(example);
  const denied = await post();
  expect(denied.status).toBe(403);
  expect(denied.body).toEqual({ status: 'denied' });
  const unavailable = await post();
  expect(unavailable.status).toBe(503);
  expect(unavailable.body).toEqual({ status: 'unavailable' });
});


it('reads only the permitted clinical section through HTTP and commits decryptable permit and deny audits', async () => {
  const vault = new VaultMemRepository();
  const indexDid = 'did:web:index.example.test';
  const subjectReference = `${indexDid}:individual:multibase:zSubject`;
  const vaultId = 'health-care_index';
  const indexCollection = 'physical_subject_index';
  const tenantCache = new TenantsCacheManager(vault, () => kms, 'index');
  const kms: KmsService = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenantCache, {
    wrappedKeyRepository: new InMemoryWrappedKeyRepository(), envelopeAdapter: new InMemoryEnvelopeAdapter(),
  });
  try {
    await kms.init();
    await kms.provisionKeys(vaultId);
    const manager = new SubjectIndexAccessManager(vault, kms, {
      getCollectionName: async () => indexCollection,
      getTenantDid: async () => indexDid,
      isTenantOperational: async () => true,
    }, () => new Date(fixedTime));
    const { app } = fixture(input => manager.resolve(input, async () => ({
      subjectReference, providerDid: indexDid, sector: 'health-care', tenantVaultId: vaultId,
    })));
    const rule = {
      id: 'summary-consent',
      [ClaimConsent.subject]: subjectReference,
      [ClaimConsent.status]: ConsentStatuses.Active,
      [ClaimConsent.decision]: ConsentDecisions.Permit,
      [ClaimConsent.actorIdentifier]: 'urn:iso:3166-2:CA-BC',
      [ClaimConsent.actorRole]: HealthcareActorRoles.GeneralistMedicalPractitioner,
      [ClaimConsent.action]: buildScopeSmartCompositionAccess({ subjectDid: subjectReference, sections: ['LOINC|48765-2'] }),
      [ClaimConsent.purpose]: HealthcareConsentPurposes.Treatment,
    };
    const consentSection = getIndividualSectionId(subjectReference, 'rules');
    await vault.put(vaultId, [rule], consentSection);
    const allergies = HealthcarePermissionSummarySections.AllergiesAndIntolerances.attributeValue;
    const medications = HealthcarePermissionSummarySections.HistoryOfMedicationUse.attributeValue;
    await vault.put(vaultId, [
      { id: 'allergy-composition', 'Composition.subject': subjectReference, 'Composition.section': allergies },
      {
        id: 'medication-composition', 'Composition.subject': subjectReference, 'Composition.section': medications,
        'Composition.author': 'Practitioner/withheld-author',
      },
    ], getIndividualSectionId(subjectReference, 'composition'));
    await vault.put(vaultId, [{
      id: 'allowed-allergy', 'Composition.section': allergies,
      'AllergyIntolerance.patient': subjectReference, 'AllergyIntolerance.code-text': 'Synthetic allergy',
    }, {
      id: 'unclassified-allergy', 'AllergyIntolerance.patient': subjectReference,
    }, {
      id: 'misfiled-allergy', 'Composition.section': allergies,
      'AllergyIntolerance.patient': 'Patient/different-subject',
    }], getIndividualSectionId(subjectReference, DataCollectionIds.allergies));
    await vault.put(vaultId, [{
      id: 'withheld-medication', 'Composition.section': medications, 'MedicationStatement.subject': subjectReference,
    }], getIndividualSectionId(subjectReference, DataCollectionIds.medications));
    const post = (launch = example.launch) => request(app).post('/ehr-patient-matches/resolve')
      .set('Authorization', authorization).send({ ...example, launch });
    const permitted = await post();
    expect(permitted.status).toBe(200);
    expect(permitted.body).toMatchObject({
      status: 'matched', subjectReference, indexProviderDid: indexDid,
      summary: { resourceType: 'Bundle', type: 'document', entry: [
        { resource: { resourceType: 'Composition', section: [{ code: { coding: [{ code: '48765-2' }] } }] } },
        { resource: { resourceType: 'AllergyIntolerance', id: 'allowed-allergy', code: { text: 'Synthetic allergy' } } },
      ] },
    });
    expect(JSON.stringify(permitted.body.summary)).not.toMatch(/withheld-|unclassified-allergy|misfiled-allergy|Composition\.section/);

    await vault.put(vaultId, [{ ...rule, [ClaimConsent.status]: ConsentStatuses.Inactive }], consentSection);
    const denied = await post();
    expect(denied.status).toBe(403);
    expect(denied.body).toEqual({ status: 'denied' });
    const legacyRule = { ...rule, [ClaimConsent.purpose]: '' };
    await vault.put(vaultId, [legacyRule], consentSection);
    expect((await post(emergencyLaunch)).status).toBe(403);
    const emergencyRule = { ...rule, [ClaimConsent.purpose]: HealthcareConsentPurposes.EmergencyTreatment };
    await vault.put(vaultId, [emergencyRule], consentSection);
    expect((await post()).status).toBe(403);
    const emergency = await post(emergencyLaunch);
    expect(emergency.status).toBe(200);
    expect(emergency.body.summary).toMatchObject({ entry: [{ resource: { resourceType: 'Composition' } }, { resource: { id: 'allowed-allergy' } }] });

    const audit = await vault.getContainersInSection<ConfidentialStorageDoc>(indexCollection,
      getIndividualSectionId(subjectReference, 'index_audit'));
    expect(audit).toHaveLength(5);
    expect(audit.every(record => record.jwe && !record.content)).toBe(true);
    const receipts = await Promise.all(audit.map(record =>
      kms.unprotectConfidentialData<{ claims: Record<string, string> }>(record, vaultId)));
    expect(receipts.map(receipt => receipt.claims['AuditEvent.outcome']).sort()).toEqual(['0', '0', '4', '4', '4']);
    expect(receipts.some(receipt => receipt.claims['AuditEvent.outcome'] === '0'
      && receipt.claims['AuditEvent.purposeOfEvent'] === HealthcareConsentPurposes.EmergencyTreatment)).toBe(true);
    expect(JSON.stringify(receipts)).not.toContain(example.identifiers[0].value);
  } finally {
    kms.destroy();
  }
});
