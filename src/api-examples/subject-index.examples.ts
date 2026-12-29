import { normalizeIndividualIdentifierType, SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';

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

export const SUBJECT_SCOPED_IDENTIFIER_EXAMPLE = {
  system: new URL('/hospital-a/patient-id', REPOSITORY_SAFE_EXAMPLES.httpsBaseUrl).href,
  codingSystem: normalizeIndividualIdentifierType(SecureIdTypesIndividual.PatientIdentifier),
  jurisdiction: 'CA-BC',
  value: 'Chart-ab0123',
};
const scopedDeleteParameters = {
  card: REPOSITORY_SAFE_EXAMPLES.didWeb,
  'coding-system': SUBJECT_SCOPED_IDENTIFIER_EXAMPLE.codingSystem,
  jurisdiction: SUBJECT_SCOPED_IDENTIFIER_EXAMPLE.jurisdiction,
  'code-value': SUBJECT_SCOPED_IDENTIFIER_EXAMPLE.value,
  'identifier-system': SUBJECT_SCOPED_IDENTIFIER_EXAMPLE.system,
};

export const SUBJECT_SCOPED_DELETE_EXAMPLE = {
  jti: REPOSITORY_SAFE_EXAMPLES.resourceUuid,
  thid: 'remove-one-assigned-chart-link',
  iss: scopedDeleteParameters.card,
  aud: REPOSITORY_SAFE_EXAMPLES.subjectCardProviders.humanIndexDid,
  type: 'application/didcomm-plain+json',
  body: {
    resourceType: 'Parameters',
    parameter: Object.entries(scopedDeleteParameters).map(([name, valueString]) => ({ name, valueString })),
  },
};
