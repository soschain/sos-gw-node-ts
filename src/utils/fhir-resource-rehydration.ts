import { randomUUID } from 'crypto';
import { canonicalizeFhirClaims, getClaimValue } from './claims';
import { normalizeReference, tokenToCoding } from './fhir-data-utils';
import { determineResourceId } from './resource';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { identifierFromValue } from 'fhir-data-utils-ts/converters';
import { FHIR_IPS_CLINICAL_CODED_OPTION_SETS } from 'fhir-data-utils-ts/clinical-artifact-coded-options';
import { DIGITAL_TWIN_SEARCH_CLAIM_PREFIX } from './digital-twin-research-projection';
import { projectGatewayIndexedClaimsToNative } from './gateway-clinical-profile';

const PATIENT_REFERENCE_RESOURCE_TYPES = new Set<string>([
  ResourceTypesFhirR4.AllergyIntolerance,
  ResourceTypesFhirR4.Immunization,
  ResourceTypesFhirR4.RelatedPerson,
]);

const EFFECTIVE_FIELD_BY_RESOURCE_TYPE = Object.freeze<Record<string, string>>({
  [ResourceTypesFhirR4.MedicationStatement]: 'effectiveDateTime',
  [ResourceTypesFhirR4.Observation]: 'effectiveDateTime',
  [ResourceTypesFhirR4.DocumentReference]: 'date',
});

const NATIVE_R4_CLINICAL_TYPES = new Set<string>([
  ResourceTypesFhirR4.AllergyIntolerance, ResourceTypesFhirR4.Condition, ResourceTypesFhirR4.Consent,
  ResourceTypesFhirR4.Immunization, ResourceTypesFhirR4.Procedure, ResourceTypesFhirR4.CarePlan,
]);

function bindNativeR4Statuses(resource: Record<string, any>): void {
  for (const [field, claim] of [['clinicalStatus', 'clinical-status'], ['verificationStatus', 'verification-status']]) {
    const optionSet = FHIR_IPS_CLINICAL_CODED_OPTION_SETS[`${resource.resourceType}.${claim}`];
    const concept = resource[field];
    if (!optionSet || !Array.isArray(concept?.coding)) continue;
    resource[field] = {
      ...concept,
      coding: concept.coding.map((coding: { code?: string; system?: string }) =>
        !coding.system && optionSet.options.some(option => option.code === coding.code)
          ? { ...coding, system: optionSet.system }
          : coding),
    };
  }
}

/**
 * Persistence-envelope properties that describe the stored record rather than
 * its FHIR business content. A similarly named resource claim remains valid:
 * for example, bare `status` is excluded while `Observation.status` survives.
 */
const STORAGE_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'id',
  'audit',
  'indexed',
  'meta',
  'tag',
  'status',
  'sequence',
  'contentType',
  'content',
]);

function buildCodeableConcept(params: {
  text?: string;
  codeToken?: string;
  codeDisplay?: string;
  userSelected?: string;
}): Record<string, any> | undefined {
  const { text, codeToken, codeDisplay, userSelected } = params;
  if (!text && !codeToken && !codeDisplay && !userSelected) return undefined;

  return {
    ...(text ? { text } : {}),
    ...(codeToken || codeDisplay || userSelected
      ? {
          coding: [{
            ...(codeToken ? tokenToCoding(codeToken) : {}),
            ...(codeDisplay ? { display: codeDisplay } : {}),
            ...(userSelected ? { userSelected: userSelected === 'true' } : {}),
          }],
        }
      : {}),
  };
}

/**
 * Materializes one public FHIR resource from a protected projected record.
 *
 * Canonical resource claims remain authoritative. In particular, coded
 * clinical meaning is reconstructed from `<Resource>.code = system|code`, its
 * selected `code-display`, and its confirmed local `code-text`. Those labels
 * are preserved source evidence, not authoritative terminology; a research
 * consumer resolves standardized labels again from the code.
 * Persistence envelopes and private derived search properties are never copied
 * into `resource.meta.claims` or promoted into clinical text.
 */
export function buildFhirResourceFromIndexedClaims(
  resourceType: string,
  record: Record<string, any>,
  nativeR4 = false,
): Record<string, any> {
  // Historical indexes may still carry version-specific FHIR prefixes. Read
  // them for migration compatibility, but expose and persist only the stable
  // FHIR API search-parameter namespace.
  const claims = canonicalizeFhirClaims(Object.fromEntries(
    Object.entries(record || {}).filter(([key]) =>
      !STORAGE_ENVELOPE_KEYS.has(key)
      && !String(key).startsWith(DIGITAL_TWIN_SEARCH_CLAIM_PREFIX)),
  ));
  const subject =
    normalizeReference(getClaimValue<string>(claims, `${resourceType}.subject`))
    || normalizeReference(getClaimValue<string>(claims, `${resourceType}.patient`));
  const identifier = normalizeReference(
    getClaimValue<string>(claims, `${resourceType}.identifier`)
    || getClaimValue<string>(claims, `${resourceType}.identifier.value`),
  );
  const codeToken = normalizeReference(getClaimValue<string>(claims, `${resourceType}.code`));
  const status = normalizeReference(getClaimValue<string>(claims, `${resourceType}.status`));
  const noteText = normalizeReference(getClaimValue<string>(claims, `${resourceType}.note`));
  const effective = normalizeReference(
    getClaimValue<string>(claims, `${resourceType}.effective`)
    || getClaimValue<string>(claims, `${resourceType}.effectiveDateTime`)
    || getClaimValue<string>(claims, `${resourceType}.date`),
  );
  const codeText = normalizeReference(getClaimValue<string>(claims, `${resourceType}.code-text`));
  const codeDisplay = normalizeReference(
    getClaimValue<string>(claims, `${resourceType}.code-display`),
  );
  const medicationText = normalizeReference(getClaimValue<string>(claims, `${ResourceTypesFhirR4.MedicationStatement}.medication-text`));
  const language = normalizeReference(getClaimValue<string>(claims, `${resourceType}.language`));
  const userSelected = normalizeReference(getClaimValue<string>(claims, `${resourceType}.user-selected`));

  const projected = projectGatewayIndexedClaimsToNative(resourceType, claims);
  const resource: Record<string, any> = {
    ...projected,
    resourceType,
    id: String(record?.id || determineResourceId(identifier || randomUUID(), process.env.NODE_ENV)),
    meta: {
      ...(projected?.meta && typeof projected.meta === 'object' ? projected.meta : {}),
      claims,
    },
  };

  if (nativeR4 && NATIVE_R4_CLINICAL_TYPES.has(resourceType)) {
    bindNativeR4Statuses(resource);
    return resource;
  }

  if (identifier) {
    resource.identifier = [identifierFromValue(identifier)];
  }
  if (subject) {
    const subjectField = PATIENT_REFERENCE_RESOURCE_TYPES.has(resourceType) ? 'patient' : 'subject';
    resource[subjectField] = { reference: subject };
  }
  if (status) {
    resource.status = status;
  }
  if (language) {
    resource.language = language;
  }
  if (effective) {
    const effectiveField = EFFECTIVE_FIELD_BY_RESOURCE_TYPE[resourceType] || 'recordedDate';
    resource[effectiveField] = effective;
  }
  if (noteText) {
    resource.note = [{ text: noteText }];
  }

  if (resourceType === ResourceTypesFhirR4.MedicationStatement) {
    const medicationCodeableConcept = buildCodeableConcept({
      text: medicationText || codeText,
      codeToken,
      codeDisplay,
      userSelected,
    });
    if (medicationCodeableConcept) {
      resource.medicationCodeableConcept = medicationCodeableConcept;
    }
  } else {
    const code = buildCodeableConcept({
      text: codeText,
      codeToken,
      codeDisplay,
      userSelected,
    });
    if (code) {
      resource.code = code;
    }
  }

  if (resourceType === ResourceTypesFhirR4.DocumentReference) {
    const contentType = normalizeReference(getClaimValue<string>(claims, 'DocumentReference.contenttype'));
    const description = normalizeReference(getClaimValue<string>(claims, 'DocumentReference.description'));
    const contentHash = normalizeReference(getClaimValue<string>(claims, 'DocumentReference.contenthash'));
    const location = normalizeReference(getClaimValue<string>(claims, 'DocumentReference.location'));
    if (description) resource.description = description;
    resource.content = [{
      attachment: {
        ...(contentType ? { contentType } : {}),
        ...(location ? { url: location } : {}),
        ...(contentHash ? { id: contentHash } : {}),
      },
    }];
    if (subject) {
      resource.subject = { reference: subject };
    }
    if (effective) {
      resource.date = effective;
    }
  }

  if (resourceType === ResourceTypesFhirR4.DeviceUseStatement) {
    const deviceReference = normalizeReference(
      getClaimValue<string>(claims, 'DeviceUseStatement.device'),
    );
    const deviceDisplay = normalizeReference(
      getClaimValue<string>(claims, 'DeviceUseStatement.device-display'),
    );
    if (deviceReference || deviceDisplay) {
      resource.device = {
        ...(deviceReference ? { reference: deviceReference } : {}),
        ...(deviceDisplay ? { display: deviceDisplay } : {}),
      };
    }
    const recordedOn = normalizeReference(
      getClaimValue<string>(claims, 'DeviceUseStatement.recordedon'),
    );
    const timingDateTime = normalizeReference(
      getClaimValue<string>(claims, 'DeviceUseStatement.timing-datetime'),
    );
    if (recordedOn) resource.recordedOn = recordedOn;
    if (timingDateTime) resource.timingDateTime = timingDateTime;
  }

  if (resourceType === ResourceTypesFhirR4.OperationOutcome) {
    resource.issue = Array.isArray(record?.issue) ? record.issue : [];
  }

  return resource;
}
