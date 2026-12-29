// Flow contract: an already-authenticated professional can learn an indexed subject only when a current scoped controller rule permits a read and the provider commits a private audit record.
import { describe, expect, it, jest } from '@jest/globals';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { buildSubjectIdentifierAssetId } from 'sos-data-utils-ts/subject-identity';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { SubjectIndexAccessManager } from '../../../managers/SubjectIndexAccessManager';
import { getIndividualSectionId } from '../../../utils/individual-sections';

const providerDid = 'did:web:index.example.test';
const subject = `${providerDid}:individual:multibase:zSubject`;
const sector = 'health-care';
const collectionName = 'physical_index_vault';
const tenantVaultId = 'health-care_index';
const organizationDid = 'did:web:hospital.example.test';
const section = 'LOINC|48765-2';
const otherSection = 'LOINC|10160-0';
const clock = () => new Date('2026-12-11T17:15:00Z');
const scope = buildScopeSmartCompositionAccess({ subjectDid: subject, sections: [section] });
const purpose = HealthcareConsentPurposes.Treatment;
const role = HealthcareActorRoles.MedicalDoctors;

function rule(target: string, status: string = ConsentStatuses.Active, decision: string = ConsentDecisions.Permit) {
  return {
    id: `${target}-${decision}`,
    [ClaimConsent.identifier]: `${target}-${decision}`,
    [ClaimConsent.subject]: subject,
    [ClaimConsent.status]: status,
    [ClaimConsent.decision]: decision,
    [ClaimConsent.actorIdentifier]: target,
    [ClaimConsent.actorRole]: role,
    [ClaimConsent.action]: scope,
    [ClaimConsent.purpose]: purpose,
  };
}

async function setup(...rules: ReturnType<typeof rule>[]) {
  const vault = new VaultMemRepository();
  await vault.put(tenantVaultId, rules, getIndividualSectionId(subject, 'rules'));
  const protectConfidentialData = jest.fn(async ({ id, status }: ConfidentialStorageDoc, _vault: string): Promise<ConfidentialStorageDoc> =>
    ({ id, sequence: 0, status, jwe: { ciphertext: 'synthetic-ciphertext' } }));
  const vaultRead = jest.spyOn(vault, 'getContainersInSection');
  const manager = new SubjectIndexAccessManager(vault, {
    protectConfidentialData,
    unprotectConfidentialData: async () => { throw new Error('This fixture has no encrypted attachment.'); },
  }, {
    getCollectionName: async () => collectionName,
    getTenantDid: async () => providerDid,
    isTenantOperational: async () => true,
  }, clock);
  const request = {
    patient: { subjectReference: subject, providerDid, tenantVaultId, sector },
    actor: {
      id: 'urn:example:verified-professional', organizationDid, role, sector, jurisdiction: 'CA-BC',
      verifiedEmail: 'doctor@example.test', verifiedUntil: '2026-12-11T17:18:00Z',
    },
    purpose,
    sections: [section, otherSection],
  };
  return { manager, request, vault, vaultRead, protectConfidentialData };
}

describe('SubjectIndexAccessManager', () => {
  it.each(['urn:iso:3166:CA', 'urn:iso:3166-2:CA-BC', organizationDid, 'doctor@example.test'])(
    'releases only the permitted section after protected audit for %s', async target => {
      const { manager, request, vault, protectConfidentialData } = await setup(rule(target));
      await expect(manager.evaluate(request)).resolves.toEqual({ status: 'matched', subjectReference: subject,
        indexProviderDid: providerDid, grantedScopes: [scope], grantedSections: [section] });
      expect(protectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({
        content: expect.objectContaining({ claims: expect.objectContaining({
          'AuditEvent.outcome': '0', 'AuditEvent.agent.who': request.actor.id,
        }) }),
      }), tenantVaultId);
      const stored = await vault.getContainersInSection(collectionName, getIndividualSectionId(subject, 'index_audit'));
      expect(stored).toHaveLength(1);
      expect(JSON.stringify(stored)).not.toContain(request.actor.id);
    },
  );

  it.each([
    ['sibling subdivision', [rule('urn:iso:3166-2:CA-AB')], {}],
    ['different role', [rule('urn:iso:3166:CA')], { role: HealthcareActorRoles.NursingProfessional }],
    ['revoked grant', [rule('urn:iso:3166:CA', ConsentStatuses.Inactive)], {}],
    ['direct denial', [rule('urn:iso:3166:CA'), rule('doctor@example.test', ConsentStatuses.Active, ConsentDecisions.Deny)], {}],
    ['expired ICA evidence', [rule('urn:iso:3166:CA')], { verifiedUntil: '2026-12-11T17:14:00Z' }],
    ['different sector', [rule('urn:iso:3166:CA')], { sector: 'animal-care' }],
  ] as const)('audits and withholds the subject on %s', async (_name, rules, actor) => {
    const { manager, request, protectConfidentialData, vaultRead } = await setup(...rules);
    await expect(manager.evaluate({ ...request, actor: { ...request.actor, ...actor } })).resolves.toEqual({ status: 'denied' });
    expect(protectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({
      content: expect.objectContaining({ claims: expect.objectContaining({ 'AuditEvent.outcome': '4' }) }),
    }), tenantVaultId);
    if ('sector' in actor || 'verifiedUntil' in actor) expect(vaultRead).not.toHaveBeenCalled();
  });

  it('requires an exact registered index destination for a cross-sector read', async () => {
    const { manager, request } = await setup(rule(organizationDid));
    const crossSector = { ...request, actor: { ...request.actor, sector: 'onehealth-research' } };
    const registered = { providerDid, sector: request.patient.sector };
    const authorized = { ...crossSector, index: registered };
    await expect(manager.evaluate(crossSector)).resolves.toMatchObject({ status: 'denied' });
    await expect(manager.evaluate(authorized)).resolves.toMatchObject({ status: 'matched', grantedSections: [section] });
    await expect(manager.evaluate({ ...authorized, index: { ...registered, providerDid: 'did:web:other.example.test' } }))
      .resolves.toMatchObject({ status: 'denied' });
    await expect(manager.evaluate({ ...authorized, index: { ...registered, sector: 'animal-research' } }))
      .resolves.toMatchObject({ status: 'denied' });
  });

  it('derives the alias with the identifier issuer jurisdiction and evaluates against the clinician subdivision', async () => {
    const { manager, request } = await setup(rule('urn:iso:3166-2:CA-BC'));
    const identifier = { codingSystem: 'org.hl7.terminology.CodeSystem.v2-0203.JHN', jurisdiction: 'CA-AB', codeValue: 'synthetic-case' };
    const lookup = jest.fn(async (_alias: string) => request.patient);
    const { patient, ...access } = request;
    await expect(manager.resolve({ ...access, identifiers: [identifier] }, lookup)).resolves.toMatchObject({
      status: 'matched', subjectReference: patient.subjectReference, grantedScopes: [scope],
    });
    expect(lookup).toHaveBeenCalledWith(buildSubjectIdentifierAssetId(identifier));
  });

  it.each([true, false])('uses native FHIR only when a required allergy status is present (%s)', async hasClinicalStatus => {
    const { manager, request, vault } = await setup(rule('urn:iso:3166:CA'));
    const { patient, ...access } = request;
    const identifier = { codingSystem: 'org.hl7.terminology.CodeSystem.v2-0203.JHN', jurisdiction: 'CA-AB', codeValue: 'synthetic-case' };
    const resolution = { ...access, identifiers: [identifier], summaryFormat: 'org.hl7.fhir.r4' as const };
    await vault.put(tenantVaultId, [{
      id: 'synthetic-composition', 'Composition.subject': subject,
      'Composition.section': `${section},${otherSection}`,
    }], getIndividualSectionId(subject, 'composition'));
    await vault.put(tenantVaultId, [{
      id: 'synthetic-allergy', 'Composition.section': section,
      'AllergyIntolerance.patient': subject, 'AllergyIntolerance.code-text': 'Synthetic allergy',
      ...(hasClinicalStatus && { 'AllergyIntolerance.clinical-status': 'active' }),
    }], getIndividualSectionId(subject, DataCollectionIds.allergies));
    await vault.put(tenantVaultId, [{
      id: 'excluded-medication', 'Composition.section': otherSection, 'MedicationStatement.subject': subject,
    }], getIndividualSectionId(subject, DataCollectionIds.medications));

    const result = await manager.resolve(resolution, async () => patient);
    if (!hasClinicalStatus) {
      expect(result).toMatchObject({ status: 'matched', summary: { type: 'document' } });
      expect(result).not.toHaveProperty('summaryFormat');
      return;
    }
    expect(result).toMatchObject({
      status: 'matched', subjectReference: subject, summaryFormat: 'org.hl7.fhir.r4',
      summary: { type: 'document', identifier: { system: expect.any(String), value: expect.any(String) }, timestamp: expect.any(String) },
    });
    if (result.status !== 'matched' || !result.summary) throw new Error('Expected an authorized summary');
    const entries = new Map(result.summary.entry.map((entry: { fullUrl: string; resource: Record<string, any> }) => [entry.fullUrl, entry.resource]));
    const composition = result.summary.entry[0].resource;
    expect(entries.size).toBe(4);
    expect(entries.get(composition.subject.reference)).toMatchObject({ resourceType: 'Patient' });
    expect(entries.get(composition.author[0].reference)).toMatchObject({ resourceType: 'Device' });
    expect(composition.section).toHaveLength(1);
    expect(entries.get(composition.section[0].entry[0].reference)).toMatchObject({
      resourceType: 'AllergyIntolerance', code: { text: 'Synthetic allergy' }, patient: composition.subject,
    });
    expect(JSON.stringify(result.summary)).not.toContain(subject);
    expect(JSON.stringify(result.summary)).not.toContain('excluded-medication');
  });

  it('withholds lookup details if the complete set of candidate identifiers cannot be resolved', async () => {
    const { manager, request } = await setup(rule('urn:iso:3166:CA'));
    const identifier = { codingSystem: 'org.hl7.terminology.CodeSystem.v2-0203.JHN', jurisdiction: 'CA-AB', codeValue: 'synthetic-case' };
    const { patient, ...access } = request;
    const lookup = jest.fn<(_alias: string) => Promise<typeof patient | undefined>>()
      .mockResolvedValueOnce(patient)
      .mockRejectedValueOnce(new Error('provider unavailable'));
    await expect(manager.resolve({ ...access, identifiers: [identifier, { ...identifier, codeValue: 'second' }] }, lookup))
      .rejects.toThrow('provider unavailable');
  });

  it('withholds permitted access if persisting the audit fails', async () => {
    const { manager, request, vault } = await setup(rule('urn:iso:3166:CA'));
    jest.spyOn(vault, 'put').mockResolvedValueOnce(false);
    await expect(manager.evaluate(request)).rejects.toThrow('subject_index_audit_write_failed');
  });
});
