import { Isco08Hl7CodingSystem, isIsco08CodingSystem } from 'antifraud-data-utils-ts/isco-08';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import { buildFlatClaimResourceEntry, CodingSystem, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { observationFlatGraphToFhirR4 } from 'fhir-data-utils-ts/converters';
import { ObservationClaim } from 'fhir-data-utils-ts/vital-sign-observations';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { DocumentReferenceClaim } from 'fhir-data-utils-ts/claims';
import { buildFhirResourceFromIndexedClaims } from './fhir-resource-rehydration';
import { getClaimValue } from './claims';
import { isProjectedDocumentReference, readClinicalDocumentPdf } from './projected-document-reference';
import { getSubjectScopedSectionId, SubjectSectionScope } from './individual-sections';
import { determineResourceId } from './resource';
import {
  extractTokenCode,
  normalizeReference,
  pickLatestIsoDate,
  resolveBundleEntryFullUrl,
  resolveBundleEntryKey,
  tokenToCoding,
} from './fhir-data-utils';
import { TWIN_COMPOSITION_SECTION_RESOURCE_CONFIG } from '../managers/TwinCompositionManager';
import { canonicalizeFhirClaims } from './claims';
import { SupportedFhirIngestionFormat } from './fhir-ingestion';
import { randomUUID } from 'crypto';
import { validate as validateUuid } from 'uuid';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { FhirIpsCreatorKinds, type ClinicalCreatorBinding } from 'sos-data-utils-ts/clinical-creator-contract';
import { buildFhirIpsCreatorProvenance, resolveClinicalCreatorBinding } from 'sos-sdk-core-ts/clinical-creator';
import { getClinicalCreatorBindingsSectionId } from './clinical-creator-binding';
export { getClinicalCreatorBindingsSectionId } from './clinical-creator-binding';

type BuildConsolidatedIpsBundleDocumentParams = {
  vaultRepository: Pick<IVaultRepository, 'listContainersInSection'>;
  tenantVaultId: string;
  subject: string;
  scope: SubjectSectionScope;
  requiredSections: string[];
  excludedSections: string[];
  requiredTypes: string[];
  exactSectionMembership?: boolean;
  nativeR4?: boolean;
  clinicalAttachments?: {
    vaultRepository: Pick<IVaultRepository, 'get'>;
    kmsService: Pick<IKmsService, 'unprotectConfidentialData'>;
  };
  hasCurrentPatient?: () => Promise<boolean>;
};

type ClinicalDocumentEntries = Map<string, { fullUrl?: string; resource: Record<string, any> }>;

function restoreNativeObservationComponents(
  entries: ClinicalDocumentEntries,
  sourceRecords: Map<string, Record<string, any>>,
  sectionRefs: Map<string, Set<string>>,
): void {
  const observationType = ResourceTypesFhirR4.Observation;
  const byReference = new Map<string, string | undefined>();
  for (const [key, { resource }] of entries) {
    const reference = `${resource.resourceType}/${resource.id}`;
    byReference.set(reference, byReference.has(reference) ? undefined : key);
  }
  const components = new Set<string>();

  for (const entry of entries.values()) {
    const { resource } = entry;
    if (resource.resourceType !== observationType || !resource.hasMember?.length || resource.component?.length) continue;
    const members: string[] = resource.hasMember.map(({ reference }: { reference: string }) => reference);
    const memberKeys = members.map(reference => byReference.get(reference));
    const children = memberKeys.map(memberKey => memberKey ? entries.get(memberKey)?.resource : undefined);
    const parentSubject = getClaimValue(resource.meta?.claims, ObservationClaim.Subject);
    if (!parentSubject || !children.every((child, index): child is Record<string, any> => {
      const memberKey = memberKeys[index];
      return Boolean(child && memberKey && child.resourceType === observationType && !child.status
        && !child.hasMember?.length && !child.component?.length
        && sourceRecords.get(memberKey)?.audit?.componentParentRecordId === resource.id
        && getClaimValue(child.meta?.claims, ObservationClaim.Subject) === parentSubject);
    })) continue;

    const graph = [resource, ...children].map(observation => buildFlatClaimResourceEntry({
      entryId: observation.id,
      resourceType: observationType,
      claims: Object.fromEntries(Object.entries(observation.meta.claims).filter((entry): entry is [string, string] =>
        entry[0].startsWith(`${observationType}.`) && typeof entry[1] === 'string')),
    }));
    const restored = observationFlatGraphToFhirR4(graph, resource.id);
    const { hasMember: _members, ...native } = resource;
    entry.resource = { ...native, component: restored.component };
    for (const memberKey of memberKeys) if (memberKey) components.add(memberKey);
  }

  for (const key of components) {
    entries.delete(key);
    for (const references of sectionRefs.values()) references.delete(key);
  }
}

function ensureSection(sectionRefs: Map<string, Set<string>>, sectionToken: string): void {
  if (!sectionRefs.has(sectionToken)) {
    sectionRefs.set(sectionToken, new Set<string>());
  }
}

function addSectionReference(sectionRefs: Map<string, Set<string>>, sectionToken: string, reference: string): void {
  ensureSection(sectionRefs, sectionToken);
  sectionRefs.get(sectionToken)!.add(reference);
}

function matchesRequiredTypes(actualType: string, requiredTypes: string[]): boolean {
  if (!requiredTypes.length) return true;
  const actualCode = extractTokenCode(actualType);
  return requiredTypes.some((requiredType) => extractTokenCode(requiredType) === actualCode);
}

function matchesSectionToken(actual: string, expected: string, exact = false): boolean {
  const split = (value: string): { system: string; code: string } => {
    const normalized = String(value || '').trim();
    const delimiter = normalized.lastIndexOf('|');
    const rawSystem = delimiter >= 0 ? normalized.slice(0, delimiter) : '';
    let system = rawSystem.toLowerCase().replace(/\/$/, '');
    if (system === 'loinc' || system === 'http://loinc.org') system = 'http://loinc.org';
    if (['snomed', 'snomedct', 'http://snomed.info/sct'].includes(system)) {
      system = 'http://snomed.info/sct';
    }
    return {
      system,
      code: extractTokenCode(normalized).toLowerCase(),
    };
  };
  const left = split(actual);
  const right = split(expected);
  return left.code === right.code
    && (exact ? !!left.system && left.system === right.system : !left.system || !right.system || left.system === right.system);
}

function belongsToSection(
  record: Record<string, any>,
  sectionToken: string,
  allowImplicitMembership: boolean,
  exact = false,
): boolean {
  const memberships = String(
    getClaimValue<string>(record, 'Composition.section') || '',
  )
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  // A legacy single-section ingestion stored the resource in the section's
  // dedicated collection without repeating Composition.section. That is
  // unambiguous only while reconstructing exactly one Composition section.
  if (memberships.length === 0) return allowImplicitMembership;
  return memberships.some((membership) => matchesSectionToken(membership, sectionToken, exact));
}

function collectCompositionProvenance(
  record: Record<string, any>,
  authorRefs: Set<string>,
  attesters: Map<string, { mode: string; party: { reference: string }; time?: string }>,
  compositionDates: string[],
): void {
  const authorReference = normalizeReference(getClaimValue<string>(record, 'Composition.author'));
  if (authorReference) authorRefs.add(authorReference);

  const attesterReferences = splitClaimValues(getClaimValue<string>(record, 'Composition.attester'));
  const attesterModes = splitClaimValues(getClaimValue<string>(record, 'Composition.attester-mode'));
  const attesterTimes = splitClaimValues(getClaimValue<string>(record, 'Composition.attester-time'));
  attesterReferences.forEach((reference, index) => {
    const mode = attesterModes[index] || attesterModes[0];
    if (!mode) return;
    const time = attesterTimes[index] || attesterTimes[0];
    const value = { mode, party: { reference }, ...(time ? { time } : {}) };
    attesters.set(`${mode}\u0000${reference}\u0000${time || ''}`, value);
  });

  const compositionDate = normalizeReference(getClaimValue<string>(record, 'Composition.date'));
  if (compositionDate) compositionDates.push(compositionDate);
}

/**
 * Reconstructs the authorized FHIR document graph for one subject summary.
 * Section membership comes from persisted `Composition.section`; supporting
 * DocumentReferences are disclosed only when they inherit an authorized
 * direct or transitive document relationship.
 */
export async function buildConsolidatedIpsBundleDocument(
  params: BuildConsolidatedIpsBundleDocumentParams,
): Promise<Record<string, any>> {
  const exact = params.exactSectionMembership ?? false;
  if (exact && params.requiredSections.length === 0) throw new Error('Exact section projection requires at least one section.');
  const permittedSection = (token: string) =>
    !params.excludedSections.some(excluded => matchesSectionToken(token, excluded, exact))
    && (!params.requiredSections.length || params.requiredSections.some(required => matchesSectionToken(token, required, exact)));
  const compositionSectionId = getSubjectScopedSectionId(params.subject, params.scope, 'composition');
  const compositionRecords = await params.vaultRepository.listContainersInSection(params.tenantVaultId, compositionSectionId);

  const sectionRefs = new Map<string, Set<string>>();
  const bundleEntries: ClinicalDocumentEntries = new Map();
  const sectionProvenanceRecords = new Map<string, Record<string, any>>();
  const authorRefs = new Set<string>();
  const attesters = new Map<string, { mode: string; party: { reference: string }; time?: string }>();
  const compositionDates: string[] = [];
  const includedSectionTokens = new Set<string>();

  for (const compositionRecord of compositionRecords as Array<Record<string, any>>) {
    const compositionType = String(
      getClaimValue<string>(compositionRecord, 'Composition.type') || '',
    ).trim();
    if (!matchesRequiredTypes(compositionType, params.requiredTypes)
      || (exact && getClaimValue(compositionRecord, 'Composition.subject') !== params.subject)) continue;

    const sectionTokens = String(
      getClaimValue<string>(compositionRecord, 'Composition.section') || '',
    ).split(',').map((value) => value.trim()).filter(Boolean);
    for (const sectionToken of sectionTokens) {
      if (!permittedSection(sectionToken)) continue;
      includedSectionTokens.add(sectionToken);
      ensureSection(sectionRefs, sectionToken);
    }

    if (!exact || (sectionTokens.length > 0 && sectionTokens.every(permittedSection))) {
      collectCompositionProvenance(compositionRecord, authorRefs, attesters, compositionDates);
    }
  }

  const allowImplicitSectionMembership = !exact && includedSectionTokens.size === 1;
  for (const sectionToken of includedSectionTokens) {
    const configuredSection = exact
      ? Object.keys(TWIN_COMPOSITION_SECTION_RESOURCE_CONFIG).find(token => matchesSectionToken(sectionToken, token, true))
      : sectionToken;
    const projectionConfigs = configuredSection ? TWIN_COMPOSITION_SECTION_RESOURCE_CONFIG[configuredSection] || [] : [];
    for (const projectionConfig of projectionConfigs) {
      for (const collectionIdSuffix of projectionConfig.collectionIds) {
        const resourceSectionId = getSubjectScopedSectionId(params.subject, params.scope, collectionIdSuffix);
        const resourceRecords = await params.vaultRepository.listContainersInSection(params.tenantVaultId, resourceSectionId);
        for (const resourceRecord of resourceRecords) {
          // Observation and Condition collections are shared by several IPS
          // sections. The resource's own Composition.section claim is the
          // authoritative membership authored during document ingestion.
          if (!belongsToSection(resourceRecord, sectionToken, allowImplicitSectionMembership, exact)) continue;
          if (exact && !isRecordForSubject(resourceRecord, projectionConfig.resourceType, params.subject)) continue;
          const resource = buildFhirResourceFromIndexedClaims(projectionConfig.resourceType, resourceRecord, params.nativeR4);
          const entryKey = resolveBundleEntryKey(undefined, resource);
          // One identifier is one logical clinical resource. Repeated vault
          // rows are historical storage versions; the latest listed row is
          // the current summary representation.
          bundleEntries.set(entryKey, {
            fullUrl: resolveBundleEntryFullUrl(undefined, { resource }),
            resource,
          });
          sectionProvenanceRecords.set(entryKey, resourceRecord);
          addSectionReference(sectionRefs, sectionToken, entryKey);
        }
      }
    }
  }

  // Section writes persist Composition-compatible provenance with each data
  // resource. Only the latest row for a logical resource contributes to the
  // materialized document, matching the entry de-duplication above.
  for (const provenanceRecord of sectionProvenanceRecords.values()) {
    collectCompositionProvenance(provenanceRecord, authorRefs, attesters, compositionDates);
  }
  if (params.nativeR4) restoreNativeObservationComponents(bundleEntries, sectionProvenanceRecords, sectionRefs);
  const documentReferenceSectionId = getSubjectScopedSectionId(params.subject, params.scope, DataCollectionIds.documentReferences);
  const documentReferenceRecords = await params.vaultRepository.listContainersInSection(params.tenantVaultId, documentReferenceSectionId);
  for (const documentReferenceRecord of documentReferenceRecords) {
    // Protected Communication attachments have no assignment to an IPS section.
    if (isProjectedDocumentReference(documentReferenceRecord)) continue;
    const matchingSectionTokens = Array.from(includedSectionTokens)
      .filter((sectionToken) => belongsToSection(documentReferenceRecord, sectionToken, false, exact));
    if (params.requiredSections.length > 0 && matchingSectionTokens.length === 0) {
      continue;
    }
    if (exact && !isRecordForSubject(documentReferenceRecord, ResourceTypesFhirR4.DocumentReference, params.subject)) continue;
    const resource = buildFhirResourceFromIndexedClaims(ResourceTypesFhirR4.DocumentReference, documentReferenceRecord);
    const entryKey = resolveBundleEntryKey(undefined, resource);
    if (!bundleEntries.has(entryKey)) {
      const attachment = resource.content?.[0]?.attachment;
      const contentHash = getClaimValue<string>(canonicalizeFhirClaims(documentReferenceRecord), DocumentReferenceClaim.ContentHash);
      if (params.clinicalAttachments && params.nativeR4 && params.scope === 'individual' && matchingSectionTokens.length
        && attachment?.contentType === 'application/pdf' && contentHash
        && isRecordForSubject(documentReferenceRecord, ResourceTypesFhirR4.DocumentReference, params.subject)) {
        const data = await readClinicalDocumentPdf({
          ...params.clinicalAttachments, tenantVaultId: params.tenantVaultId, subject: params.subject,
          documentId: documentReferenceRecord.id, contentHash,
        });
        if (data) {
          attachment.data = data;
          if (attachment.id === contentHash) delete attachment.id;
        }
      }
      bundleEntries.set(entryKey, {
        fullUrl: resolveBundleEntryFullUrl(undefined, { resource }),
        resource,
      });
    }
    for (const sectionToken of matchingSectionTokens) {
      addSectionReference(sectionRefs, sectionToken, entryKey);
    }
  }

  // Only a summary with authorized clinical entries can attest that the
  // requested subject currently resolves in this vault's patient index.
  if ([...sectionRefs.values()].some(references => references.size > 0) && await params.hasCurrentPatient?.()) {
    bundleEntries.set(params.subject, {
      fullUrl: params.subject,
      resource: { resourceType: ResourceTypesFhirR4.Patient, id: randomUUID() },
    });
  }

  const compositionId = `ips-composition-${determineResourceId(params.subject, process.env.NODE_ENV)}`;
  const compositionIdentifier = `urn:uuid:${compositionId}`;
  const compositionSectionTokens = Array.from(sectionRefs.keys());
  const exportedAuthorRefs = new Set<string>();
  let bindings: ClinicalCreatorBinding[] = [];
  if (authorRefs.size > 0) {
    const storedBindings = await params.vaultRepository.listContainersInSection(
      params.tenantVaultId,
      getClinicalCreatorBindingsSectionId(),
    );
    bindings = (storedBindings as unknown[]).filter(isClinicalCreatorBinding);
    for (const operationalAuthor of authorRefs) {
      const binding = resolveClinicalCreatorBinding(bindings, { actorDid: operationalAuthor });
      if (!binding) {
        exportedAuthorRefs.add(operationalAuthor);
        continue;
      }
      const provenance = buildBindingProvenance(binding);
      exportedAuthorRefs.add(provenance.authorReference);
      for (const attester of provenance.attesters) {
        attesters.set(
          `${attester.mode}\u0000${attester.party.reference}\u0000${attester.time || ''}`,
          { ...attester, party: { ...attester.party } },
        );
      }
      for (const entry of provenance.entries) {
        bundleEntries.set(entry.fullUrl, { fullUrl: entry.fullUrl, resource: { ...entry.resource } });
      }
    }
  }
  for (const attester of attesters.values()) {
    const binding = bindings.find(candidate => candidate.authorIdentifier === attester.party.reference);
    if (!binding) continue;
    for (const entry of buildBindingProvenance(binding).entries) {
      bundleEntries.set(entry.fullUrl, { fullUrl: entry.fullUrl, resource: { ...entry.resource } });
    }
  }
  const compositionClaims: Record<string, any> = {
    '@context': Format.FHIR_API,
    'Composition.identifier': compositionIdentifier,
    'Composition.subject': params.subject,
    'Composition.type': HealthcareCoreSections.PatientSummaryDocument.attributeValue,
    'Composition.date': pickLatestIsoDate(compositionDates),
    'Composition.section': compositionSectionTokens.join(','),
  };
  if (exportedAuthorRefs.size > 0) {
    compositionClaims['Composition.author'] = Array.from(exportedAuthorRefs).join(',');
  }
  const exportedAttesters = Array.from(attesters.values());
  if (exportedAttesters.length > 0) {
    compositionClaims['Composition.attester'] = exportedAttesters.map(value => value.party.reference).join(',');
    compositionClaims['Composition.attester-mode'] = exportedAttesters.map(value => value.mode).join(',');
    const times = exportedAttesters.map(value => value.time || '');
    if (times.some(Boolean)) compositionClaims['Composition.attester-time'] = times.join(',');
  }
  const compositionResource: Record<string, any> = {
    resourceType: ResourceTypesFhirR4.Composition,
    id: compositionId,
    identifier: { value: compositionIdentifier },
    status: 'final',
    meta: {
      claims: compositionClaims,
    },
    type: {
      coding: [{
        system: HealthcareCoreSections.PatientSummaryDocument.system,
        code: HealthcareCoreSections.PatientSummaryDocument.code,
        ...(!params.nativeR4 && { display: 'Patient summary Document' }),
      }],
    },
    subject: { reference: params.subject },
    date: compositionClaims['Composition.date'],
    title: 'International Patient Summary',
    section: compositionSectionTokens.map((sectionToken) => {
      const coding = tokenToCoding(sectionToken);
      const title = params.nativeR4
        ? Object.values(HealthcareCoreSections).find(section =>
          section.system === coding.system && section.code === coding.code)?.titleEn
        : undefined;
      return {
        ...(title && { title }),
        code: { coding: [coding] },
        entry: Array.from(sectionRefs.get(sectionToken) || []).map((reference) => ({ reference })),
      };
    }),
    ...(exportedAuthorRefs.size > 0 ? {
      author: Array.from(exportedAuthorRefs).map((reference) => ({ reference })),
    } : {}),
    ...(exportedAttesters.length > 0 ? { attester: exportedAttesters } : {}),
  };

  return {
    resourceType: ResourceTypesFhirR4.Bundle,
    type: 'document',
    identifier: { system: CodingSystem.uuid, value: `urn:uuid:${randomUUID()}` },
    timestamp: new Date().toISOString(),
    entry: [
      {
        fullUrl: compositionIdentifier,
        resource: compositionResource,
      },
      ...Array.from(bundleEntries.entries()).map(([reference, entry]) => ({
        fullUrl: entry.fullUrl || reference,
        resource: entry.resource,
      })),
    ],
  };
}

function isRecordForSubject(record: RecordBase, resourceType: string, subject: string): boolean {
  const references = [
    getClaimValue(record, `${resourceType}.subject`),
    getClaimValue(record, `${resourceType}.patient`),
  ].filter(Boolean);
  return references.length > 0 && references.every(reference => reference === subject);
}

function splitClaimValues(value: unknown): string[] {
  return String(value || '').split(',').map(item => item.trim()).filter(Boolean);
}

function buildBindingProvenance(binding: ClinicalCreatorBinding) {
  return binding.kind === FhirIpsCreatorKinds.Professional
    ? buildFhirIpsCreatorProvenance({
        kind: binding.kind,
        actorIdentifier: binding.actorIdentifier,
        authorIdentifier: binding.authorIdentifier,
        organizationReference: binding.ownerIdentifier,
        role: binding.role,
      })
    : binding.kind === FhirIpsCreatorKinds.IndividualMember
      ? buildFhirIpsCreatorProvenance({
          kind: binding.kind,
          actorIdentifier: binding.actorIdentifier,
          authorIdentifier: binding.authorIdentifier,
          subjectReference: binding.ownerIdentifier,
          role: binding.role,
        })
      : buildFhirIpsCreatorProvenance({
          kind: binding.kind,
          actorIdentifier: binding.actorIdentifier,
          authorIdentifier: binding.authorIdentifier,
          subjectReference: binding.ownerIdentifier,
        });
}

function isClinicalCreatorBinding(value: unknown): value is ClinicalCreatorBinding {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return typeof record.kind === 'string'
    && typeof record.actorIdentifier === 'string'
    && typeof record.authorIdentifier === 'string'
    && typeof record.ownerIdentifier === 'string'
    && typeof record.role === 'string';
}

function nativeR4SummaryDocument(bundle: Record<string, any>): Record<string, any> {
  const referenceUrls = new Map<string, string | undefined>();
  const usedUrls = new Set<string>();
  const entries = (bundle.entry as Array<{ fullUrl: string; resource: Record<string, any> }>).map(entry => {
    const { fullUrl: previousUrl, resource } = entry;
    const portableUrl = previousUrl.startsWith('urn:uuid:')
      ? validateUuid(previousUrl.slice(9))
      : /^https?:\/\//iu.test(previousUrl) && URL.canParse(previousUrl) && !previousUrl.includes('/_history/');
    const patientUrl = resource.resourceType === ResourceTypesFhirR4.Patient && validateUuid(resource.id)
      ? `urn:uuid:${resource.id}`
      : undefined;
    const preferredUrl = patientUrl ?? (portableUrl ? previousUrl : undefined);
    const fullUrl = preferredUrl && !usedUrls.has(preferredUrl) ? preferredUrl : `urn:uuid:${randomUUID()}`;
    usedUrls.add(fullUrl);
    // Clinical sections can reference the stored business identifier, while a
    // native resource can reference the same entry by its logical resource ID.
    const aliases = new Set([previousUrl, resolveBundleEntryKey(undefined, resource), `${resource.resourceType}/${resource.id}`]);
    for (const alias of aliases) {
      referenceUrls.set(alias, referenceUrls.has(alias) ? undefined : fullUrl);
    }
    return { fullUrl, resource };
  });

  function projectValue(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(projectValue);
    if (!value || typeof value !== 'object') return value;

    const source = value as Record<string, unknown>;
    const projected: Record<string, unknown> = {};
    for (const [key, field] of Object.entries(source)) {
      if (Array.isArray(field) && field.length === 0) continue;
      if (key === 'reference' && typeof field === 'string') {
        const fullUrl = referenceUrls.get(field);
        if (fullUrl === undefined && referenceUrls.has(field)) {
          throw new Error('FHIR R4 summary has an ambiguous document reference.');
        }
        projected[key] = fullUrl ?? field;
      } else if (key === 'meta' && typeof source.resourceType === 'string' && field && typeof field === 'object') {
        const { claims: _operationalClaims, ...meta } = field as Record<string, unknown>;
        if (Object.keys(meta).length) projected.meta = projectValue(meta);
      } else if (key === 'system' && typeof source.code === 'string'
        && typeof field === 'string' && !URL.canParse(field) && isIsco08CodingSystem(field)) {
        projected.system = Isco08Hl7CodingSystem;
      } else {
        projected[key] = projectValue(field);
      }
    }
    return projected;
  }

  return {
    ...bundle,
    entry: entries.map(entry => {
      const resource = projectValue(entry.resource) as Record<string, unknown>;
      if (resource.resourceType === ResourceTypesFhirR4.Patient
        && typeof resource.id === 'string' && Object.keys(resource).length === 2) {
        // A receiver can remove the redundant ID while retaining the fullUrl.
        resource.text = { status: 'generated', div: '<div xmlns="http://www.w3.org/1999/xhtml">Patient</div>' };
      }
      return { ...entry, resource };
    }),
  };
}

export function projectSummaryBundleByFormat(
  bundle: Record<string, any>,
  format: SupportedFhirIngestionFormat,
  individualSummary: boolean,
): Record<string, any> {
  if (format === 'org.hl7.fhir.r4' && individualSummary) {
    return nativeR4SummaryDocument(bundle);
  }
  if (format !== 'org.hl7.fhir.api') {
    return bundle;
  }

  return {
    resourceType: ResourceTypesFhirR4.Bundle,
    type: bundle.type || 'document',
    entry: Array.isArray(bundle.entry)
      ? bundle.entry.map((entry: any) => {
        const resource = entry?.resource || {};
        const claims = resource?.meta?.claims && typeof resource.meta.claims === 'object'
          ? canonicalizeFhirClaims(resource.meta.claims as Record<string, any>)
          : {};
        const isComposition = resource?.resourceType === ResourceTypesFhirR4.Composition;
        return {
          fullUrl: String(entry?.fullUrl || '').trim() || `urn:uuid:${String(resource?.id || randomUUID())}`,
          resource: {
            resourceType: String(resource?.resourceType || 'Resource'),
            id: String(resource?.id || ''),
            meta: {
              claims,
            },
            ...(isComposition ? {
              status: resource.status,
              type: resource.type,
              subject: resource.subject,
              date: resource.date,
              title: resource.title,
              section: resource.section,
              author: resource.author,
              attester: resource.attester,
            } : {}),
          },
        };
      })
      : [],
  };
}
