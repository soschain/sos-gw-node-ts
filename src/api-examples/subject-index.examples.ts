export const SUBJECT_INDEX_MATCH_EXAMPLE = {
  launch: { clientId: 'synthetic-treatment-client', purpose: 'TREAT' },
  identity: { issuer: 'https://ehr.example.test', subject: 'synthetic-actor' },
  organization: {
    domain: 'clinic.example.test', organizationDid: 'did:web:clinic.example.test', jurisdiction: 'CA-BC',
    sector: 'health-care', network: 'test-network', verifiedUntil: '2026-12-11T18:00:00Z',
  },
  assignment: {
    evidenceKind: 'practitioner-role', practitionerReference: 'Practitioner/example',
    roleReference: 'PractitionerRole/example', organizationReference: 'Organization/example',
    codes: [{ system: 'http://snomed.info/sct', code: '59058001' }],
  },
  identifiers: [{
    system: 'urn:oid:1.2.3.4.5', codingSystem: 'org.hl7.terminology.CodeSystem.v2-0203.JHN',
    jurisdiction: 'CA-AB', value: 'synthetic-patient-id',
  }],
};
