import { randomUUID } from 'node:crypto';
import { AllergyIntoleranceVerificationStatuses, ClaimConsent, ConsentDecisions, HealthcareConsentPurposes, ResourceTypesFhirR4, type ConsentRule } from 'fhir-data-utils-ts';
import { buildScopeSmartCompositionAccess, deriveGrantedSmartScopes } from 'sos-data-utils-ts/consent-smart-scopes';
import { isIso3166CountryCode, isIso3166SubdivisionForCountry } from 'sos-data-utils-ts/iso-jurisdictions';
import { buildSubjectIdentifierAssetId } from 'sos-data-utils-ts/subject-identity';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { FHIR_IPS_CLINICAL_CODED_OPTION_SETS } from 'fhir-data-utils-ts/clinical-artifact-coded-options';
import type { ConfidentialStorageDoc, RecordBase } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from './ITenantsManager';
import { buildConsolidatedIpsBundleDocument, projectSummaryBundleByFormat } from '../utils/ips-bundle';
import { getClaimValue } from '../utils/claims';
import { getIndividualSectionId } from '../utils/individual-sections';

type VerifiedIndexProfessional = Readonly<{
  id: string;
  organizationDid: string;
  role: string;
  sector: string;
  jurisdiction: string;
  verifiedEmail?: string;
  verifiedUntil: string;
}>;

type ActiveIndexPatient = Readonly<{
  subjectReference: string;
  providerDid: string;
  tenantVaultId: string;
  sector: string;
}>;

/** Exact destination of an authenticated, registered EHR transport. */
export type RegisteredSubjectIndex = Readonly<{ providerDid: string; sector: string }>;

type SubjectIndexAccess = Readonly<{
  actor: VerifiedIndexProfessional;
  patient: ActiveIndexPatient;
  index?: RegisteredSubjectIndex;
  purpose: string;
  sections: readonly string[];
}>;

export type SubjectIndexResolutionRequest = Omit<SubjectIndexAccess, 'patient'> & Readonly<{
  identifiers: readonly Parameters<typeof buildSubjectIdentifierAssetId>[0][];
  summaryFormat?: typeof Format.FHIR_R4;
}>;

const DENIED = { status: 'denied' } as const;

function hasInvalidNativeAllergyStatus(resource: Record<string, any>): boolean {
  if (resource.resourceType !== ResourceTypesFhirR4.AllergyIntolerance) return false;
  const verification = FHIR_IPS_CLINICAL_CODED_OPTION_SETS['AllergyIntolerance.verification-status'];
  const clinical = FHIR_IPS_CLINICAL_CODED_OPTION_SETS['AllergyIntolerance.clinical-status'];
  const enteredInError = resource.verificationStatus?.coding?.some((coding: { system?: string; code?: string }) =>
    coding.system === verification.system && coding.code === AllergyIntoleranceVerificationStatuses.EnteredInError);
  return enteredInError
    ? resource.clinicalStatus !== undefined
    : !resource.clinicalStatus?.coding?.some((coding: { system?: string; code?: string }) =>
      coding.system === clinical.system && clinical.options.some(option => option.code === coding.code));
}

/**
 * Evaluates the provider's standing Consent rules after authentication and
 * active-patient resolution. The calling service supplies verified evidence
 * and the authorized purpose. This manager cannot initiate break-glass access.
 */
export class SubjectIndexAccessManager {
  constructor(
    private readonly vault: Pick<IVaultRepository, 'get' | 'getContainersInSection' | 'listContainersInSection' | 'put'>,
    private readonly kms: Pick<IKmsService, 'protectConfidentialData' | 'unprotectConfidentialData'>,
    private readonly tenants: Pick<ITenantsManager, 'getCollectionName' | 'getTenantDid' | 'isTenantOperational'>,
    private readonly clock = () => new Date(),
  ) {}

  async resolve(input: SubjectIndexResolutionRequest, lookup: (assetId: string) => Promise<ActiveIndexPatient | undefined>) {
    if (!input.identifiers.length || input.identifiers.length > 16) return DENIED;
    const aliases = new Set(input.identifiers.map(buildSubjectIdentifierAssetId));
    const results = await Promise.all([...aliases].map(assetId => lookup(assetId)));
    const patients = new Map(
      results.flatMap(patient => patient ? [[patient.subjectReference, patient] as const] : []),
    );
    if (patients.size === 0) return { status: 'no-link' } as const;
    if (patients.size > 1) return { status: 'ambiguous' } as const;
    const [patient] = patients.values();
    return this.readSummary({ ...input, patient });
  }

  async readSummary(input: SubjectIndexAccess & Pick<SubjectIndexResolutionRequest, 'summaryFormat'>) {
    const { patient } = input;
    const match = await this.evaluate(input);
    if (match.status !== 'matched') return match;
    const nativeR4 = input.summaryFormat === Format.FHIR_R4;
    const projection = {
      vaultRepository: this.vault,
      tenantVaultId: patient.tenantVaultId,
      subject: patient.subjectReference,
      scope: 'individual' as const,
      requiredSections: match.grantedSections,
      excludedSections: [],
      requiredTypes: [],
      exactSectionMembership: true,
    };
    if (nativeR4) {
      // The resolver already established an active patient in this exact index.
      const bundle = await buildConsolidatedIpsBundleDocument({
        ...projection, nativeR4: true, hasCurrentPatient: async () => true,
        clinicalAttachments: { vaultRepository: this.vault, kmsService: this.kms },
      });
      if (!bundle.entry.some(({ resource }: { resource: Record<string, unknown> }) => resource.resourceType === ResourceTypesFhirR4.Patient)) {
        return { ...match, summaryFormat: Format.FHIR_R4, summary: undefined };
      }
      const composition = bundle.entry[0].resource;
      if (!composition.author?.length) {
        const id = randomUUID();
        const reference = `urn:uuid:${id}`;
        bundle.entry.push({
          fullUrl: reference,
          resource: {
            resourceType: ResourceTypesFhirR4.Device,
            id,
            deviceName: [{ name: 'FHIR summary assembler', type: 'user-friendly-name' }],
          },
        });
        composition.author = [{ reference }];
      }
      if (!bundle.entry.some(({ resource }: { resource: Record<string, any> }) => hasInvalidNativeAllergyStatus(resource))) {
        return { ...match, summaryFormat: Format.FHIR_R4, summary: projectSummaryBundleByFormat(bundle, Format.FHIR_R4, true) };
      }
    }
    const bundle = await buildConsolidatedIpsBundleDocument(projection);
    const summary = {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: 'document' as const,
      entry: bundle.entry.map(({ fullUrl, resource }: Record<string, any>) => {
        const { meta, ...publicResource } = resource;
        return { fullUrl, resource: publicResource };
      }),
    };
    return { ...match, summary };
  }

  async evaluate(input: SubjectIndexAccess): Promise<
    typeof DENIED | { status: 'matched'; subjectReference: string; indexProviderDid: string; grantedScopes: string[]; grantedSections: string[] }
  > {
    const { actor, patient, purpose, sections, index } = input;
    const { tenantVaultId, subjectReference, providerDid, sector } = patient;
    const prefix = `${providerDid}:individual:multibase:`;
    if (!subjectReference.startsWith(prefix)
      || !/^z[1-9A-HJ-NP-Za-km-z]+$/.test(subjectReference.slice(prefix.length))
      || !tenantVaultId.startsWith(`${sector}_`)
      || await this.tenants.getTenantDid(tenantVaultId) !== providerDid
      || !await this.tenants.isTenantOperational(tenantVaultId)) return DENIED;

    const collection = await this.tenants.getCollectionName(tenantVaultId);
    if (!collection) throw new Error('subject_index_vault_unavailable');

    const now = this.clock();
    const verifiedJurisdiction = isIso3166CountryCode(actor.jurisdiction)
      || isIso3166SubdivisionForCountry(actor.jurisdiction, actor.jurisdiction.slice(0, 2));
    const indexBound = index ? index.providerDid === providerDid && index.sector === sector : actor.sector === sector;
    const validEvidence = indexBound && verifiedJurisdiction && !!actor.id && !!actor.role
      && /^did:web:[A-Za-z0-9.:%_-]{1,240}$/.test(actor.organizationDid)
      && Date.parse(actor.verifiedUntil) > now.getTime();
    const supportedPurpose = purpose === HealthcareConsentPurposes.Treatment
      || purpose === HealthcareConsentPurposes.EmergencyTreatment;
    const exactSections = sections.length > 0 && sections.every(value => /^[^,|*\s]+\|[^,|*\s]+$/.test(value));
    let grantedScopes: string[] = [];
    let grantedSections: string[] = [];
    if (validEvidence && supportedPurpose && exactSections) {
      const rules = await this.vault.getContainersInSection<ConsentRule & RecordBase>(
        tenantVaultId, getIndividualSectionId(subjectReference, 'rules'),
      );
      // Legacy permits without a purpose continue to cover regular treatment.
      // Emergency consumption requires a controller permit naming that purpose.
      const eligibleRules = purpose === HealthcareConsentPurposes.EmergencyTreatment
        ? rules.filter(rule => getClaimValue(rule, ClaimConsent.decision) !== ConsentDecisions.Permit
          || getClaimValue(rule, ClaimConsent.purpose) === purpose)
        : rules;
      ({ grantedScopes, grantedSections } = deriveGrantedSmartScopes(eligibleRules, {
        requestedScopes: buildScopeSmartCompositionAccess({ subjectDid: subjectReference, sections: [...sections] }),
        actor: {
          actorKind: 'professional',
          did: actor.id,
          email: actor.verifiedEmail,
          organizationDid: actor.organizationDid,
          jurisdiction: actor.jurisdiction,
        },
        actorRole: actor.role,
        purpose,
        now,
      }));
    }

    const allowed = grantedScopes.length > 0;
    const audit: ConfidentialStorageDoc = {
      id: randomUUID(),
      sequence: 0,
      status: 'active',
      content: {
        claims: {
          'AuditEvent.action': 'R',
          'AuditEvent.recorded': now.toISOString(),
          'AuditEvent.outcome': allowed ? '0' : '4',
          'AuditEvent.agent.who': actor.id,
          'AuditEvent.source.observer': providerDid,
          'AuditEvent.entity.what': subjectReference,
          'AuditEvent.purposeOfEvent': purpose,
        },
      },
    };
    const protectedAudit = await this.kms.protectConfidentialData(audit, tenantVaultId);
    if (protectedAudit.content || !protectedAudit.jwe) throw new Error('subject_index_audit_protection_failed');
    if (!await this.vault.put(collection, [protectedAudit], getIndividualSectionId(subjectReference, 'index_audit'))) {
      throw new Error('subject_index_audit_write_failed');
    }

    return allowed ? { status: 'matched', indexProviderDid: providerDid, subjectReference, grantedScopes, grantedSections } : DENIED;
  }
}
