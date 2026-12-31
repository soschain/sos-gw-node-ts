import { getPublicApiBaseUrls } from '../utils/host-public-origin';
import { createHash, randomUUID } from 'node:crypto';
import { professionalAssurance, type VerifiedPresentationIdentity } from '../services/LedgerPresentationVerifier';
import { clinicalDeviceRoleAllowed, parseClinicalDeviceAssignmentScope, parseDelegatedDeviceReadScope, requestsClinicalDeviceAssignment } from '../services/clinical-device-assignment-scope';
import { individualMemberAssurance, loadRegisteredIndividualMemberAuthority, registeredIndividualControllerMethods } from '../services/registered-individual-member-authority';
import { openDeviceLicenseDocument } from '../utils/device-license-storage';
import { getOrganizationDidFromIndividualDid } from 'sos-data-utils-ts/individual-did-routing';
import { parseAnimalCardDidWeb } from 'sos-data-utils-ts/animal-card-interoperability';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import { parsePrintedHumanCardLocator } from 'sos-data-utils-ts/printed-card-identity';
import { parsePersonalImagingStudyScope } from 'sos-data-utils-ts/personal-imaging-study-contract';
import { supportsPersonalImagingStudySector } from '../services/personal-imaging-study-authorization';
// src/managers/OpenIdAuthManager.ts
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';

import { IJobProcessor } from './registry';
import { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from './ITenantsManager';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { Content } from 'antifraud-data-utils-ts/cryptography';
import { getTenantVaultId, getTenantVaultIdFromIss } from '../utils/tenant';
import { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { getClaimValue } from '../utils/claims';
import { parseActorFromSub } from 'sos-data-utils-ts/actor-identity';
import { getServiceControllerCredentialFromVpToken } from 'sos-data-utils-ts/vp-token';
import { getIndividualSectionId } from '../utils/individual-sections';
import { verifyPinnedJwt, type ClearingHouseService, type IClearingHouseService, type ClearingHouseVerificationRequest } from '../services/ClearingHouseService';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import { ReplayProtectionStoreMem, type IReplayProtectionStore } from '../adapters/replay-protection-store';
import { tryGetJwkThumbprint } from '../utils/ledger-organization-registration-helpers';
import { isLocalDemoSecurityMode } from '../security/runtime-security-policy';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';
import { expandConsentActorRoles, normalizeConsentActorRole } from '../utils/consent';
import { getMatchingInterTenantAccessContractFromVpToken } from 'sos-data-utils-ts/inter-tenant-access-contract';
import { getMatchingSubjectIdentityBindingFromVpToken } from 'sos-data-utils-ts/subject-identity-binding';
import { calculateJwkThumbprint, compactVerify, decodeProtectedHeader, importJWK, type JWK } from 'jose';
import { getEnvSectionId } from '../utils/section-env';
import { ServiceCapability } from 'sos-data-utils-ts/service-capabilities';
import { HealthcareActorRoleCodes, HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { buildScopeSmartCompositionAccess, deriveGrantedSmartScopes } from 'sos-data-utils-ts/consent-smart-scopes';
import type { ConsentRule } from 'fhir-data-utils-ts';
import { ClaimConsent, ConsentDecisions, ConsentStatuses } from 'fhir-data-utils-ts';
import { getMatchingIndividualMemberCredentialFromVpToken } from 'sos-data-utils-ts/individual-smart';
import { getMatchingProfessionalCredentialFromVpToken } from 'sos-data-utils-ts/professional-smart';
import { DeviceBindingStatuses, type DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { getOrCreateDigitalTwinSubjectId } from '../utils/digital-twin-research-projection';
import { getMatchingIndividualControllerCredentialFromVpToken } from '../utils/individual-controller-smart';
import { parseTenantUrn } from '../utils/urn';
import { parseProfessionalDidIdentity } from '../utils/professional-did-identity';
import { hasActiveProfessionalIdentityAndLicense } from '../utils/professional-license';
import type {
  BreakGlassAuthorization,
  BreakGlassAuthorizer,
  BreakGlassRequest,
} from '../security/break-glass';
import { hasCurrentBreakGlassConsent } from '../security/break-glass';
import {
  RESEARCH_STUDY_CONSENT_SECTION,
  RESEARCH_STUDY_SECTION,
  buildResearchStudyControllerImportScope,
  buildResearchStudyAccessScope,
  canonicalPractitionerRoleFromAuthor,
  type ResearchStudyConsentRecord,
} from './ResearchStudyConsentManager';
import { getClinicalCreatorBindingsSectionId } from '../utils/clinical-creator-binding';
import type { ClinicalCreatorBinding } from 'sos-data-utils-ts/clinical-creator-contract';
import { readClaimsOnlyContent, type FlatClaims } from '../utils/fhir-flat-claims';
import {
  LICENSE_STATUS_ACTIVE,
  LICENSE_USER_CLASS_INDIVIDUAL,
  SUBJECT_SECTION_INDIVIDUAL,
} from '../constants/domain';
import { isIso3166CountryCode, isIso3166SubdivisionForCountry } from 'sos-data-utils-ts/iso-jurisdictions';
import { jurisdictionGrantCovers } from 'sos-data-utils-ts/professional-access-policy';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { normalizePublicAliasList } from 'antifraud-data-utils-ts/public-aliases';
import { getAuthenticatedJobActorIdentifiers } from '../utils/authenticated-job-actor';
import { normalizeIndexedEmail, normalizeIndexedPhone } from '../utils/indexed-contact';
import { buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { parseConsentActorToken } from 'sos-data-utils-ts/consent-coverage';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';

type TokenRequestBody = {
  client_id?: string;
  client_assertion?: string;
  client_assertion_type?: string;
  scope?: string;
  sub?: string;
  expires_in?: number;
  token_type?: string;
  purpose?: string;
  vp_token?: string;
  presentation_submission?: any;
  acr_values?: string | string[];
  break_glass?: BreakGlassRequest;
};

type AccessProofResult = {
  mode: 'vp_token' | 'external_research_bearer' | 'registered_individual_controller';
  acr: string;
  amr: string[];
  vpHash?: string;
  ledgerVerified: boolean;
};

type ParsedPermission = {
  raw: string;
  capability: string;
  resourceType: string;
  operations: string[];
  filters: Record<string, string[]>;
};

type OpenIdAuthSecurityOptions = {
  cryptography?: ICryptography;
  replayProtectionStore?: IReplayProtectionStore;
  apiBaseUrl?: string;
  legacyPublicUrls?: readonly string[];
  resolveClientRegistrationVault?: (actorDid: string, requestedVaultId: string) => Promise<string>;
  clinicalDeviceVerifier?: IClearingHouseService;
  resolveRemoteWorkforceVerifier?: (tenantDid: string, clinicDid: string) => Pick<ClearingHouseService, 'verifyRegisteredWorkforce' | 'recheckRegisteredWorkforce'> | undefined;
  resolveClinicalDevicePatient?: (input: Readonly<{ vaultId: string; subjectDid: string }>) => Promise<Readonly<{
    kind: 'person' | 'animal'; reference: string; cardAliases?: readonly string[];
  }> | undefined>;
};

const medicalDevicesSection = normalizeCodeSystemAndValue(HealthcareCoreSections.MedicalDevices.attributeValue);

// Existing veterinary clients can request named sections for the printed card itself.
// Whole-record access requires the registered responder and indexed-patient binding.
function isSectionLimitedVeterinaryEmergencyScope(scope: string, subject: string): boolean {
  const [capability, query, extra] = scope.split('?');
  const resource = `organization/${ResourceTypesFhirR4.Composition}`;
  if ((capability !== `${resource}.r` && capability !== `${resource}.rs`) || !query || extra !== undefined || /\s/u.test(scope)) {
    return false;
  }
  const selectors = new URLSearchParams(query);
  const sections = selectors.get('section');
  return selectors.size === 2 && selectors.get('subject') === subject
    && Boolean(sections?.split(',').every(section => section.trim() && !section.includes('*')));
}

function patientDeviceProfessionalContact(
  actorDid: string,
  acr: string | undefined,
  permissions: readonly ParsedPermission[],
): string | undefined {
  if (acr !== professionalAssurance) return undefined;
  const isDeviceRoot = ({ resourceType, filters }: ParsedPermission) =>
    resourceType === ResourceTypesFhirR4.Composition
    && filters.section?.length === 1 && filters.section[0] === medicalDevicesSection
    && Object.keys(filters).length === 1;
  if (!permissions.some(isDeviceRoot) || !permissions.every(permission => isDeviceRoot(permission)
    || (permission.resourceType === ResourceTypesFhirR4.Observation
      && permission.filters.device?.length === 1 && Object.keys(permission.filters).length === 1))) return undefined;
  return parseProfessionalDidIdentity(actorDid)?.stableActorIdentifier;
}

export class OpenIdAuthManager implements IJobProcessor {
  private readonly assertionReplay: IReplayProtectionStore;
  constructor(
    private readonly kmsService: IKmsService,
    private readonly tenantsCacheManager: ITenantsManager,
    private readonly vaultRepository: IVaultRepository,
    private readonly clearingHouseService: IClearingHouseService,
    private readonly breakGlassAuthorizer?: BreakGlassAuthorizer,
    private readonly securityOptions: OpenIdAuthSecurityOptions = {},
  ) { this.assertionReplay = securityOptions.replayProtectionStore || new ReplayProtectionStoreMem(); }

  public async process(job: JobRequest): Promise<IDecodedDidcommPayload> {
    const thid = job.content?.thid;
    if (!thid) {
      throw new ManagerError('Missing thid in token request.', IssueType.Required);
    }
    if (!job.tenantId || !job.sector) {
      throw new ManagerError('Missing tenantId or sector in token request.', IssueType.Required);
    }
    if (!job.jurisdiction) {
      throw new ManagerError('Missing jurisdiction in token request.', IssueType.Required);
    }

    const body = (job.content?.body || {}) as TokenRequestBody;
    const clientId = body.client_id?.trim();
    let scope = body.scope?.trim();
    if (!scope) {
      throw new ManagerError("Missing 'scope' in token request body.", IssueType.Required);
    }

    const sub = body.sub?.trim();
    if (!sub) {
      throw new ManagerError("Missing 'sub' in token request body.", IssueType.Required);
    }

    const acrValues = this.normalizeAcrValues(body.acr_values);
    if (acrValues.length === 0) {
      throw new ManagerError("Missing 'acr_values' in token request body.", IssueType.Required);
    }

    // --- Gateway SMART Scope Extension: Context Pinning ---
  // Delegated requests require a root scope item of the form:
    //   organization/Composition.<cruds>?subject=<did:web:...:individual:<id>>[&section=*|<code>[,<code>...]]
    // An omitted section means the backend's default permitted set for that subject.
    const clinicalDevice = parseClinicalDeviceAssignmentScope(scope);
    const personalImagingSubject = parsePersonalImagingStudyScope(scope);
    if (!clinicalDevice && requestsClinicalDeviceAssignment(scope)) {
      throw new ManagerError('Invalid standalone clinical device assignment scope.', IssueType.Forbidden);
    }
    const requestedPermissions = clinicalDevice ? [] : this.parseRequestedScopePermissions(scope);
    const standaloneSubject = clinicalDevice?.subject ?? personalImagingSubject;
    const requestedTarget = standaloneSubject
      ? { subject: standaloneSubject, study: undefined }
      : this.extractPinnedSubjectAndSections(scope);
    let { subject } = requestedTarget;
    const { study } = requestedTarget;
    const tenantVaultId = getTenantVaultId(job.sector, job.tenantId);
    const tenantExists = await this.tenantsCacheManager.tenantExists(tenantVaultId);
    if (!tenantExists) throw new ManagerError(`Tenant vault not found: ${tenantVaultId}`, IssueType.NotFound);
    const issuerDidDoc = await this.tenantsCacheManager.getDidDocument(tenantVaultId);
    const issuerDid = issuerDidDoc?.id || job.content?.aud;
    if (!issuerDid) {
      throw new ManagerError('Could not resolve token issuer DID.', IssueType.Exception);
    }

    const actor = parseActorFromSub(sub);
    const professionalDidIdentity = parseProfessionalDidIdentity(actor.sub);
    const clinicDid = professionalDidIdentity?.organizationDid;
    const patientWideEmergency = Boolean(body.break_glass)
      && scope === buildScopeSmartCompositionAccess({ subjectDid: subject, sections: ['*'] });
    const delegatedDeviceRead = !body.break_glass && parseDelegatedDeviceReadScope(scope);
    const printedDeviceRead = Boolean(delegatedDeviceRead && (parseAnimalCardDidWeb(subject) || parsePrintedHumanCardLocator(subject)));
    const configuredRemoteVerifier = (clinicalDevice || patientWideEmergency || delegatedDeviceRead)
      && clinicDid && clinicDid !== issuerDid && this.tenantsCacheManager.findTenantVaultIdByDid
      ? this.securityOptions.resolveRemoteWorkforceVerifier?.(issuerDid, clinicDid) : undefined;
    const remoteVerifier = configuredRemoteVerifier && clinicDid && !await this.tenantsCacheManager.findTenantVaultIdByDid?.(clinicDid)
      ? configuredRemoteVerifier : undefined;
    const registeredDeviceProfile = remoteVerifier ? undefined : await this.validateClientAssertion({
      body,
      clientId,
      issuerDid,
      tenantVaultId,
      requestUrl: this.securityOptions.apiBaseUrl ? new URL(`/${job.tenantId}/cds-${job.jurisdiction}/v1/${job.sector}/identity/openid/smart/token`, this.securityOptions.apiBaseUrl).href : undefined,
    });
    if (study || clinicalDevice || remoteVerifier || printedDeviceRead) {
      const tenantJurisdiction = String(await this.tenantsCacheManager.getTenantJurisdiction?.(tenantVaultId) || '').trim();
      if (!tenantJurisdiction || tenantJurisdiction.toUpperCase() !== String(job.jurisdiction).trim().toUpperCase()) {
        throw new ManagerError('SMART route jurisdiction does not match the tenant jurisdiction.', IssueType.Forbidden);
      }
    }

    // --- Consent Rule Check (MVP) ---
    // This is a minimal permission gate to support unit/integration tests.
    // A stricter implementation should:
    // - verify the request signature and bind `sub` to a registered employee/practitioner identity,
    // - parse all scope items and map to rule semantics (resource-level + section-level),
    // - apply deny-overrides and purpose logic.
    const tenantControllerDids = Array.isArray(issuerDidDoc?.controller)
      ? issuerDidDoc.controller
      : issuerDidDoc?.controller ? [issuerDidDoc.controller] : [];
    const isCurrentTenantController = tenantControllerDids
      .map((value) => String(value || '').trim())
      .includes(actor.sub);
    if (study
      && scope === buildResearchStudyControllerImportScope(study)
      && !isCurrentTenantController) {
      throw new ManagerError('ResearchStudy create scope requires a current tenant controller.', IssueType.Forbidden);
    }
    const tenantIdentifierUrn = await this.tenantsCacheManager.getTenantIdentifierUrn?.(tenantVaultId);
    const routeTenantIdentifiers = new Set([
      job.tenantId,
      parseTenantUrn(String(tenantIdentifierUrn || ''))?.idValue,
    ].map((value) => String(value || '').trim().toUpperCase()).filter(Boolean));
    const isSameTenantProfessional = actor.memberKind !== 'individual'
      && Boolean(professionalDidIdentity)
      && routeTenantIdentifiers.has(String(professionalDidIdentity?.organizationIdentifier || '').toUpperCase());
    const purpose = body.purpose?.trim();
    if (study && purpose !== HealthcareConsentPurposes.Research) {
      throw new ManagerError('ResearchStudy SMART requires the HRESCH purpose.', IssueType.Forbidden);
    }
    const requestedCapabilities = this.extractRequestedCapabilities(scope);
    const isInterTenantResearchAccess = requestedCapabilities.some((capability) =>
      capability === ServiceCapability.DigitalTwinReader
      || capability === ServiceCapability.DigitalTwinProvider
    );
    const vpToken = body.vp_token?.trim();
    if (clinicalDevice && ((!remoteVerifier && (!this.securityOptions.clinicalDeviceVerifier || !registeredDeviceProfile?.clientId))
      || !vpToken || body.break_glass || purpose !== HealthcareConsentPurposes.Treatment)) {
      throw new ManagerError('A registered professional presentation for treatment is required for clinical device assignment.', IssueType.Forbidden);
    }
    let remoteWorkforce: Awaited<ReturnType<ClearingHouseService['verifyRegisteredWorkforce']>> | undefined;
    const printedDevicePatient = printedDeviceRead
      ? await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId: tenantVaultId, subjectDid: subject })
      : undefined;
    if (printedDeviceRead && (!professionalDidIdentity || !printedDevicePatient?.reference.startsWith(`${issuerDid}:individual:multibase:`)
      || !clinicalDeviceRoleAllowed(professionalDidIdentity.role, printedDevicePatient.kind)
      || !await this.tenantsCacheManager.isTenantOperational(tenantVaultId)
      || purpose !== HealthcareConsentPurposes.Treatment || (!remoteVerifier && !registeredDeviceProfile?.clientId))) {
      throw new ManagerError('Printed device reads require a registered professional and an active patient at the issuing index.', IssueType.Forbidden);
    }
    if (remoteVerifier && professionalDidIdentity && clinicDid) {
      if (!await this.tenantsCacheManager.isTenantOperational(tenantVaultId)) {
        throw new ManagerError('The patient index is inactive.', IssueType.Forbidden);
      }
      const presentation = vpToken;
      const clientAssertion = body.client_assertion?.trim();
      if (!clientId || !clientAssertion || !presentation || actor.sub !== sub
        || !this.isSupportedClientAssertionType(body.client_assertion_type?.trim() || '')
        || acrValues.length !== 1 || acrValues[0] !== professionalAssurance) {
        throw new ManagerError('Remote clinical access requires a registered workforce assertion and presentation.', IssueType.Forbidden);
      }
      const patient = printedDevicePatient ?? await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId: tenantVaultId, subjectDid: subject });
      const emergencyKind = job.sector === DataspaceSectors.HealthCare && body.break_glass?.subjectKind === 'human' ? 'person'
        : job.sector === DataspaceSectors.AnimalCare && body.break_glass?.subjectKind === 'animal' ? 'animal' : undefined;
      if (!patient?.reference.startsWith(`${issuerDid}:individual:multibase:`)
        || (clinicalDevice || delegatedDeviceRead ? !clinicalDeviceRoleAllowed(professionalDidIdentity.role, patient.kind)
          : !this.breakGlassAuthorizer || purpose !== HealthcareConsentPurposes.EmergencyTreatment || patient.kind !== emergencyKind)) {
        throw new ManagerError('Remote clinical access requires an active patient and an allowed purpose at the issuing index.', IssueType.Forbidden);
      }
      if (delegatedDeviceRead && (purpose !== HealthcareConsentPurposes.Treatment
        || (!printedDeviceRead && delegatedDeviceRead.subject !== patient.reference))) {
        throw new ManagerError('Remote device reads require a treatment scope for the indexed patient.', IssueType.Forbidden);
      }
      try {
        remoteWorkforce = await remoteVerifier.verifyRegisteredWorkforce({ tenantDid: issuerDid, tenantVaultId, clinicDid,
          actorDid: actor.sub, clientId, clientAssertion, presentation });
      } catch {
        throw new ManagerError('The clinic could not verify the current workforce registration.', IssueType.Forbidden);
      }
      if (normalizeConsentActorRole(remoteWorkforce.role, 'professional') !== normalizeConsentActorRole(professionalDidIdentity.role, 'professional')) {
        throw new ManagerError('The verified workforce role does not match the requested professional role.', IssueType.Forbidden);
      }
      subject = patient.reference;
      if (clinicalDevice) {
        scope = `organization/${ResourceTypesFhirR4.DeviceUseStatement}.${clinicalDevice.permission}?${new URLSearchParams({ subject })}`;
      } else if (patientWideEmergency) {
        scope = buildScopeSmartCompositionAccess({ subjectDid: subject, sections: ['*'] });
      }
    }
    const accessProof: AccessProofResult = remoteWorkforce ? { mode: 'vp_token', acr: professionalAssurance,
      amr: ['openid4vp', 'vc'], ledgerVerified: true, vpHash: createHash('sha256').update(vpToken!).digest('hex') }
      : await this.resolveAccessProof({
      acrValues,
      tenantVaultId,
      actorOrganizationDid: actor.organization,
      issuerDid,
      purpose,
      requestedCapabilities,
      vpToken,
      presentationSubmission: body.presentation_submission,
      bearerPayload: (job.content as any)?.meta?.bearer?.jwt?.payload,
      registeredDeviceProfile,
      actorDid: actor.sub,
      subjectDid: subject,
      authenticatedSubject: String((job.content as any)?.meta?.bearer?.jwt?.payload?.sub || '').trim(),
      authenticatedActorIdentifiers: getAuthenticatedJobActorIdentifiers(job),
      clinicalDeviceScope: clinicalDevice ? scope : undefined,
    });
    if (personalImagingSubject && (
      accessProof.mode !== 'registered_individual_controller'
      || (registeredDeviceProfile?.registeredAtVaultId ?? tenantVaultId) !== tenantVaultId
      || !supportsPersonalImagingStudySector(job.sector)
      || body.break_glass
      || (await this.tenantsCacheManager.getTenantJurisdiction(tenantVaultId))?.toLowerCase() !== job.jurisdiction.toLowerCase()
    )) {
      throw new ManagerError('Personal ImagingStudy requires a current controller at the exact subject provider.', IssueType.Forbidden);
    }
    if (printedDevicePatient) {
      if (accessProof.mode !== 'vp_token' || accessProof.acr !== professionalAssurance || !accessProof.ledgerVerified) {
        throw new ManagerError('Printed device reads require current professional workforce proof.', IssueType.Forbidden);
      }
      subject = printedDevicePatient.reference;
      scope = scope.split(/\s+/u).map(item => {
        const [head, query] = item.split('?');
        const filters = new URLSearchParams(query);
        filters.set('subject', subject);
        return `${head}?${filters}`;
      }).join(' ');
    }
    const professionalCredential = accessProof.mode === 'vp_token' && vpToken && actor.role
      ? getMatchingProfessionalCredentialFromVpToken(vpToken, { actorDid: actor.sub, role: actor.role })
      : undefined;
    if (clinicalDevice && !subject.startsWith(`${issuerDid}:individual:multibase:`)) {
      const patient = await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId: tenantVaultId, subjectDid: subject });
      if (!patient?.reference.startsWith(`${issuerDid}:individual:multibase:`)
        || !professionalDidIdentity || !clinicalDeviceRoleAllowed(professionalDidIdentity.role, patient.kind)) {
        throw new ManagerError('Clinical device assignment requires an active patient at the issuing index.', IssueType.Forbidden);
      }
      subject = patient.reference;
      scope = `organization/${ResourceTypesFhirR4.DeviceUseStatement}.${clinicalDevice.permission}?${new URLSearchParams({ subject })}`;
    }
    const veterinaryCard = body.break_glass && parseAnimalCardDidWeb(subject);
    const sectionLimitedVeterinaryEmergency = veterinaryCard && job.sector === DataspaceSectors.AnimalCare
      && body.break_glass?.subjectKind === 'animal' && isSectionLimitedVeterinaryEmergencyScope(scope, subject);
    if (body.break_glass && !sectionLimitedVeterinaryEmergency && subject.startsWith('did:web:')
      && (veterinaryCard || parsePrintedHumanCardLocator(subject))) {
      if (!registeredDeviceProfile?.clientId || !professionalCredential || !accessProof.ledgerVerified) {
        throw new ManagerError('A registered professional credential is required for printed card break-glass.', IssueType.Forbidden);
      }
      if (purpose !== HealthcareConsentPurposes.EmergencyTreatment
        || scope !== buildScopeSmartCompositionAccess({ subjectDid: subject, sections: ['*'] })) {
        throw new ManagerError('Break-glass from a printed card requires the read-only emergency record scope.', IssueType.Forbidden);
      }
      const patient = await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId: tenantVaultId, subjectDid: subject });
      const expectedKind = body.break_glass.subjectKind === 'human' ? 'person' : body.break_glass.subjectKind;
      if (!patient || patient.kind !== expectedKind || !patient.reference.startsWith(`${issuerDid}:individual:multibase:`)) {
        throw new ManagerError('Break-glass from a printed card requires an active patient at the issuing index.', IssueType.Forbidden);
      }
      subject = patient.reference;
      scope = buildScopeSmartCompositionAccess({ subjectDid: subject, sections: ['*'] });
    }

    // Inter-tenant research contract gate:
    // - issuerDid = tenant that is about to issue the SMART token
    // - extract the tenant identifier from the professional DID; neither the
    //   hostname nor whole-DID alias equality proves membership
    // - only DigitalTwin/ResearchSubject capabilities represent the research
    //   contract boundary; individual Composition self-read remains governed
    //   by its subject-scoped consent rules
    // - when research actor and issuer differ, the VP must carry one contract
    //   VC proving:
    //   1. provider organization = issuer tenant (`acme`)
    //   2. consumer organization = foreign requester tenant (`lab`)
    //   3. capability allows the requested scope
    //      example: `organization/ResearchSubject.rs`
    //   4. purpose allows the requested business reason
    //      example: `HRESCH` (HL7 v3 ActReason)
    if (isInterTenantResearchAccess && actor.organization && !isSameTenantProfessional) {
      if (accessProof.mode === 'vp_token') {
        const matchingContract = getMatchingInterTenantAccessContractFromVpToken(vpToken!, {
          providerOrganizationDid: issuerDid,
          consumerOrganizationDid: actor.organization,
          requiredCapabilities: requestedCapabilities,
          purpose,
        });
        if (!matchingContract) {
          throw new ManagerError(
            `No active inter-tenant access contract found for consumer '${actor.organization}'.`,
            IssueType.Forbidden,
          );
        }
      }
    }
    const actorSubjectAliases = new Set<string>([actor.sub]);
    let controllerCredential: ReturnType<typeof getMatchingIndividualControllerCredentialFromVpToken>;
    let memberCredential: ReturnType<typeof getMatchingIndividualMemberCredentialFromVpToken>;
    let memberLicense: DeviceLicense | undefined;
    const isIndividualAccessProof = String(accessProof.acr || '').toLowerCase().includes('individual');
    if (!isInterTenantResearchAccess && isIndividualAccessProof && actor.sub !== subject) {
      const trustedIssuerDids = this.readTrustedSubjectIdentityBindingIssuers();
      controllerCredential = accessProof.mode === 'vp_token'
        ? getMatchingIndividualControllerCredentialFromVpToken(vpToken!, {
            actorDid: actor.sub,
            subjectDid: subject,
            relationship: actor.role,
            issuerDid,
          })
        : undefined;
      memberCredential = accessProof.mode === 'vp_token'
        ? getMatchingIndividualMemberCredentialFromVpToken(vpToken!, {
            actorDid: actor.sub,
            subjectDid: subject,
            relationship: actor.role,
          })
        : undefined;
      const binding = accessProof.mode === 'vp_token'
        ? getMatchingSubjectIdentityBindingFromVpToken(vpToken!, {
            trustedIssuerDids,
            requiredSubjectDids: [actor.sub, subject],
            sector: job.sector,
          })
        : undefined;
      if (!binding && !controllerCredential && !memberCredential
        && accessProof.mode !== 'registered_individual_controller') {
        throw new ManagerError(
          `No trusted subject identity binding found between actor '${actor.sub}' and subject '${subject}'.`,
          IssueType.Forbidden,
        );
      }
      if (memberCredential) {
        // The canonical member DID serializes its role value, not the whole
        // coded role or private user identifier. Use the verified presentation
        // and authenticated DCR registration to recover that context.
        actor.role = actor.role || memberCredential.relationship;
        actor.identifier = actor.identifier || String(registeredDeviceProfile?.authenticatedSubject || '').trim() || undefined;
        actor.memberKind = 'individual';
        memberLicense = await this.getActiveMemberLicense({
          tenantVaultId,
          subject,
          actorIdentifier: actor.identifier,
          actorRole: actor.role,
          licenseId: registeredDeviceProfile?.licenseId,
          deviceClientId: registeredDeviceProfile?.clientId,
        });
        if (!memberLicense) {
          throw new ManagerError('No active individual-member license binds this actor to the requested subject.', IssueType.Forbidden);
        }
      }
      if (binding) {
        actorSubjectAliases.add(binding.subjectDid);
        binding.aliasDids.forEach((did) => actorSubjectAliases.add(did));
      }
      memberCredential?.sameAs.forEach((alias) => actorSubjectAliases.add(alias));
    }
    const consentSubjects = delegatedDeviceRead && purpose === HealthcareConsentPurposes.Treatment && accessProof.acr === professionalAssurance
      ? await this.resolveDeviceConsentSubjects(tenantVaultId, subject) : [subject];
    const rules = study || clinicalDevice
      ? []
      : subject === '*' && isInterTenantResearchAccess && isSameTenantProfessional
        ? await this.getSubjectSpecificResearchRules(tenantVaultId)
        : (await Promise.all(consentSubjects.map(consentSubject =>
          this.vaultRepository.getContainersInSection<any>(tenantVaultId, getIndividualSectionId(consentSubject, 'rules'))))).flat();
    if (isInterTenantResearchAccess && isSameTenantProfessional) {
      const credentialBindsEmployee = Boolean(
        professionalCredential
        && professionalDidIdentity
        && professionalCredential.sameAs.includes(professionalDidIdentity.stableActorIdentifier),
      );
      const hasActiveEmploymentAndLicense = credentialBindsEmployee
        && await this.hasActiveEmployeeIdentityAndLicense({
          tenantVaultId,
          identity: professionalDidIdentity!,
        });
      if (!hasActiveEmploymentAndLicense) {
        throw new ManagerError(
          'No active employee identity and applicable licence found for same-tenant research access.',
          IssueType.Forbidden,
        );
      }
    }
    const activeRules = (rules || []).filter((rule) => this.isRuleTimeActive(rule));
    let grantedScope = scope;
    const requestedScopeTokens = scope.split(/\s+/).map((value) => value.trim()).filter(Boolean);
    const deviceProfessionalContact = accessProof.mode === 'vp_token'
      ? patientDeviceProfessionalContact(actor.sub, accessProof.acr, requestedPermissions)
      : undefined;
    const compositionReadOnlyRequest = !deviceProfessionalContact && requestedScopeTokens.length > 0
      && requestedScopeTokens.every((value) =>
        /^organization\/Composition\.(?:r|rs)\?/i.test(value));
    const sharedProjection = compositionReadOnlyRequest
      ? deriveGrantedSmartScopes(activeRules as ConsentRule[], {
          requestedScopes: requestedScopeTokens,
          actor: {
            actorKind: actor.sub.includes(':family:') ? 'related-person' : 'professional',
            did: actor.sub,
            aliases: Array.from(actorSubjectAliases),
            email: memberLicense?.issuedToEmail
              || (actor.identifier?.includes('@') ? actor.identifier : undefined),
            phone: memberLicense?.issuedToPhone,
            organizationDid: actor.organization,
            jurisdiction: job.jurisdiction,
          },
          actorRole: actor.role,
          purpose,
        })
      : undefined;
    const sharedApplicableRules = sharedProjection
      ? sharedProjection.evaluations.flatMap((consentEvaluation) => consentEvaluation.allowed
          ? consentEvaluation.winningRules
            .filter((match) => match.decision === 'permit')
            .map((match) => match.rule)
          : [])
      : [];
    const studyAuthorization = study
      ? isCurrentTenantController
        ? await this.authorizeControllerResearchStudyImport({
          tenantVaultId,
          tenantId: job.tenantId,
          actorDid: actor.sub,
          scope,
          studyReference: study,
          vpToken,
          accessProofMode: accessProof.mode,
        })
        : await this.authorizeResearchStudyAccess({
          tenantVaultId,
          actorDid: actor.sub,
          scope,
          studyReference: study,
          registeredDeviceProfile,
        })
      : undefined;
    const evaluation = studyAuthorization
      ? {
          allowed: true,
          missingSections: [] as string[],
          missingResourceTypes: [] as string[],
          applicableRules: [studyAuthorization],
        }
      : clinicalDevice || controllerCredential || accessProof.mode === 'registered_individual_controller'
      ? {
          // Proof verification already applies the standalone equipment policy
          // or establishes current first-party authority for the exact subject.
          allowed: true,
          missingSections: [] as string[],
          missingResourceTypes: [] as string[],
          applicableRules: [] as ConsentRule[],
        }
      : sharedProjection
      ? {
          allowed: sharedProjection.grantedScopes.length > 0,
          missingSections: sharedProjection.deniedSections,
          missingResourceTypes: [] as string[],
          applicableRules: sharedApplicableRules,
        }
      : this.evaluateRequestedConsent({
          rules: activeRules,
          subject,
          permittedSubjects: consentSubjects,
          actor,
          purpose,
          requestedPermissions,
          jurisdiction: job.jurisdiction,
          actorSubjectAliases,
          deviceProfessionalContact,
        });

    let breakGlassAuthorization: BreakGlassAuthorization | undefined;
    if (body.break_glass) {
      if (!this.breakGlassAuthorizer) {
        throw new ManagerError('Break-glass is not enabled.', IssueType.Forbidden);
      }
      if (accessProof.mode !== 'vp_token' || !professionalCredential || !actor.role) {
        throw new ManagerError('A verified professional credential is required for break-glass.', IssueType.Forbidden);
      }
      try {
        breakGlassAuthorization = await this.breakGlassAuthorizer.authorize({
          tenantId: job.tenantId,
          jurisdiction: job.jurisdiction,
          routeSector: job.sector,
          actorDid: actor.sub,
          actorOrganizationDid: actor.organization || '',
          requestingClientId: clientId || String(job.content?.iss || ''),
          tokenAudience: issuerDid,
          professionalRole: actor.role,
          subjectDid: subject,
          requestedScope: scope,
          request: body.break_glass,
          professionalCredentialVerified: true,
          ledgerVerified: accessProof.ledgerVerified,
          requestedLifetimeSeconds: Math.max(1, Math.min(900, body.expires_in || 300)),
        });
      } catch (error) {
        throw new ManagerError(
          `Break-glass authorization denied: ${error instanceof Error ? error.message : 'unknown_error'}`,
          IssueType.Forbidden,
        );
      }
    }

    if (!evaluation.allowed && !breakGlassAuthorization) {
      const missingSections = evaluation.missingSections.map((value) => normalizeCodeSystemAndValue(value)).filter(Boolean);
      const detail = [
        missingSections.length ? `missing sections=${missingSections.join(',')}` : '',
        evaluation.missingResourceTypes.length ? `missing resourceTypes=${evaluation.missingResourceTypes.join(',')}` : '',
      ].filter(Boolean).join('; ');
      throw new ManagerError(
        detail
          ? `No matching consent rule found for requested scope. ${detail}`
          : 'No matching consent rule found for requested scope.',
        IssueType.Forbidden,
      );
    }
    if (sharedProjection && !controllerCredential && !breakGlassAuthorization) {
      grantedScope = sharedProjection.grantedScopes.join(' ');
    }
    let accessSubject = study || subject;
    if (isInterTenantResearchAccess && subject.includes(':individual:')) {
      accessSubject = await getOrCreateDigitalTwinSubjectId({
        vaultRepository: this.vaultRepository,
        tenantVaultId,
        sourceSubject: subject,
        researchUseReference: study || undefined,
      });
      grantedScope = grantedScope.split(/\s+/).map((scopeToken) => {
        const [head, query = ''] = scopeToken.split('?');
        const params = new URLSearchParams(query);
        if (params.get('subject') === subject) params.set('subject', accessSubject);
        return params.size > 0 ? `${head}?${params.toString()}` : head;
      }).join(' ');
    }

    const requestedLifetimeSeconds = breakGlassAuthorization?.lifetimeSeconds
      ?? Math.max(1, Math.min(clinicalDevice || personalImagingSubject ? 300 : 3600, body.expires_in || 300));
    const tokenType = body.token_type || 'Bearer';

    const issuerVaultId = job.tenantId === 'host' ? 'host' : getTenantVaultId(job.sector, job.tenantId);

    const legacyEnabled = process.env.SMART_TOKEN_LEGACY !== 'false';
    const legacyAlgCandidate = (process.env.LEGACY_SIGN_ALG === 'ES256' || process.env.LEGACY_SIGN_ALG === 'ES384')
      ? process.env.LEGACY_SIGN_ALG
      : 'ES384';
    let signingKey = await this.kmsService.getPublicVerificationKey(issuerVaultId, undefined, 'comm_sig');
    if (legacyEnabled) {
      const legacyKey = await this.kmsService.getPublicVerificationKey(issuerVaultId, legacyAlgCandidate, 'comm_sig');
      if (legacyKey?.kid) {
        signingKey = legacyKey;
      }
    }
    if (!signingKey?.kid) {
      throw new ManagerError('Could not resolve issuer signing key.', IssueType.Exception);
    }

    const now = Math.floor(Date.now() / 1000);
    const consentPeriodEnd = this.resolveEarliestPeriodEnd(evaluation.applicableRules);
    const ordinaryTokenExpiration = consentPeriodEnd === undefined
      ? now + requestedLifetimeSeconds
      : Math.min(now + requestedLifetimeSeconds, Math.floor(consentPeriodEnd / 1000));
    const tokenExpiration = Math.min(
      ordinaryTokenExpiration,
      remoteWorkforce?.expiresAt ?? ordinaryTokenExpiration,
      breakGlassAuthorization ? Math.floor(Date.parse(breakGlassAuthorization.expiresAt) / 1000) : ordinaryTokenExpiration,
    );
    if (tokenExpiration <= now) {
      throw new ManagerError('The matching consent rule expired before the access token could be issued.', IssueType.Forbidden);
    }
    const lifetimeSeconds = tokenExpiration - now;
    const consentIdentifiers = evaluation.applicableRules
      .map((rule) => String(getClaimValue(rule, ClaimConsent.identifier) || '').trim())
      .filter((identifier, index, identifiers) => Boolean(identifier) && identifiers.indexOf(identifier) === index);
    if ((printedDeviceRead || (remoteWorkforce && delegatedDeviceRead)) && (!consentIdentifiers.length
      || evaluation.applicableRules.some(rule => !String(getClaimValue(rule, ClaimConsent.identifier) || '').trim()))) {
      throw new ManagerError('Remote device reading grants require identifiable current consent.', IssueType.Forbidden);
    }
    // The tenant issues the access token. The subject is the actor granted access.
    const jwtPayload = {
      iss: issuerDid,
      sub,
      aud: issuerDid,
      scope: grantedScope,
      jti: randomUUID(),
      // RFC 8693 consumers such as DataConv must be able to validate the
      // study authorization offline from the signed token. These claims are
      // preserved without broadening the authorization selected above.
      purpose: purpose || (study ? HealthcareConsentPurposes.Research : undefined),
      study: study || undefined,
      iat: now,
      nbf: now,
      exp: tokenExpiration,
      acr: accessProof.acr,
      amr: accessProof.amr,
      vp_token: accessProof.mode === 'vp_token' ? vpToken : undefined,
      client_id: remoteWorkforce ? clientId : registeredDeviceProfile?.clientId,
      workforce_clinic: remoteWorkforce ? clinicDid : undefined,
      vp_hash: accessProof.vpHash,
      consent_ids: consentIdentifiers.length > 0 ? consentIdentifiers : undefined,
      ledger_verified: accessProof.ledgerVerified,
      emergency: breakGlassAuthorization ? true : undefined,
      emergency_consent_id: breakGlassAuthorization?.emergencyConsentId,
      emergency_consent_expires_at: breakGlassAuthorization?.consentExpiresAt,
      break_glass_authorization_id: breakGlassAuthorization?.authorizationId,
      break_glass_incident_id: breakGlassAuthorization ? body.break_glass?.incidentId : undefined,
    };

    // The KMS must sign the exact compact-JWS header and JWT claims returned to
    // the caller. Signing an internal byte wrapper and reusing only its
    // signature would produce a token whose visible payload cannot verify.
    const accessToken = await this.kmsService.createCompactJws(
      jwtPayload,
      signingKey.kid,
      issuerVaultId,
      'comm_sig',
      { typ: 'JWT' },
    );

    return {
      jti: job.content?.jti || thid,
      thid,
      iss: issuerDid,
      aud: job.content?.iss as string,
      exp: tokenExpiration,
      type: 'application/json',
      body: {
        access_token: accessToken,
        token_type: tokenType,
        expires_in: lifetimeSeconds,
        scope: grantedScope,
        subject: accessSubject,
        ledger_verified: accessProof.ledgerVerified,
        emergency: breakGlassAuthorization ? true : undefined,
        emergency_consent_id: breakGlassAuthorization?.emergencyConsentId,
        emergency_consent_expires_at: breakGlassAuthorization?.consentExpiresAt,
        break_glass_authorization_id: breakGlassAuthorization?.authorizationId,
      },
    };
  }

  /** Re-evaluates current local consent; a previously issued token is never the current decision. */
  public async verifyCurrentConsentContext(request: ClearingHouseVerificationRequest, identity?: VerifiedPresentationIdentity): Promise<void> {
    if (!request.tokenIssuer || !request.tokenSubject || !request.tokenScope) {
      throw new ManagerError('Current authorization requires issuer, professional, scope and consent identifiers.', IssueType.Required);
    }
    const vaultId = await this.tenantsCacheManager.findTenantVaultIdByDid?.(request.tokenIssuer) || getTenantVaultIdFromIss(request.tokenIssuer);
    if (!await this.tenantsCacheManager.tenantExists(vaultId) || !await this.tenantsCacheManager.isTenantOperational(vaultId)) throw new ManagerError('Authoritative consent tenant is unavailable.', IssueType.Forbidden);
    const did = await this.tenantsCacheManager.getDidDocument(vaultId);
    if (did?.id !== request.tokenIssuer) throw new ManagerError('Consent issuer mismatch.', IssueType.Forbidden);
    const clinicDid = request.workforceClinic;
    if (clinicDid !== undefined && identity) throw new ManagerError('Remote workforce claims must be checked at the workforce clinic.', IssueType.Forbidden);
    const exactDeviceRead = parseDelegatedDeviceReadScope(request.tokenScope);
    const remoteDeviceRead = clinicDid !== undefined && !request.emergencyGrant && exactDeviceRead;
    const individualDeviceRead = identity?.acr === individualMemberAssurance && exactDeviceRead !== undefined;
    if (clinicDid !== undefined && !request.emergencyGrant && !remoteDeviceRead) {
      throw new ManagerError('Remote workforce verification requires an emergency or patient device read grant.', IssueType.Forbidden);
    }
    if (request.emergencyGrant) {
      const { subject } = this.extractPinnedSubjectAndSections(request.tokenScope);
      const [, , , tenantId, , , sector] = request.tokenIssuer.split(':');
      const patientKind = sector === DataspaceSectors.HealthCare ? 'person' : sector === DataspaceSectors.AnimalCare ? 'animal' : undefined;
      const clientId = request.authenticatedClientId;
      if (!tenantId || !patientKind || getTenantVaultId(sector, tenantId) !== vaultId || !clientId
        || (clinicDid === undefined && (identity?.acr !== professionalAssurance || !identity.employeeId || identity.actorDid !== request.tokenSubject))
        || request.tokenPurpose !== HealthcareConsentPurposes.EmergencyTreatment
        || !subject.startsWith(`${request.tokenIssuer}:individual:multibase:`)
        || request.tokenScope !== buildScopeSmartCompositionAccess({ subjectDid: subject, sections: ['*'] })) {
        throw new ManagerError('Emergency verification requires a registered responder and a read-only indexed patient scope.', IssueType.Forbidden);
      }
      const patient = await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId, subjectDid: subject });
      if (patient?.reference !== subject || patient.kind !== patientKind || !await hasCurrentBreakGlassConsent(this.vaultRepository, {
        ...request.emergencyGrant, vaultId, tenantId, sector, actorDid: request.tokenSubject, subjectDid: subject, scope: request.tokenScope,
      })) {
        throw new ManagerError('No current emergency consent covers the responder, patient and incident.', IssueType.Forbidden);
      }
      if (clinicDid !== undefined) {
        await this.requireCurrentRemoteWorkforce(request, did.id, vaultId, clinicDid);
      }
      return;
    }
    if (requestsClinicalDeviceAssignment(request.tokenScope)) {
      const scope = parseClinicalDeviceAssignmentScope(request.tokenScope);
      const clinician = parseProfessionalDidIdentity(request.tokenSubject);
      const role = normalizeConsentActorRole(identity?.role || '', 'professional');
      if (!scope || !clinician
        || !request.authenticatedClientId || request.tokenPurpose !== HealthcareConsentPurposes.Treatment
        || request.consentIdentifiers?.length || identity?.acr !== professionalAssurance || !identity.employeeId
        || identity.actorDid !== request.tokenSubject || role !== normalizeConsentActorRole(clinician.role, 'professional')
        || !clinicalDeviceRoleAllowed(role)) {
        throw new ManagerError('Current registered clinical device assignment authority is required.', IssueType.Forbidden);
      }
      const home = await this.tenantsCacheManager.findTenantVaultIdByDid?.(clinician.organizationDid);
      if (!home || !await this.tenantsCacheManager.isTenantOperational(home)
        || (await this.tenantsCacheManager.getDidDocument(home))?.id !== clinician.organizationDid) {
        throw new ManagerError('The clinical device organization is not active.', IssueType.Forbidden);
      }
      const patient = await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId, subjectDid: scope.subject });
      if (!patient?.reference.startsWith(`${request.tokenIssuer}:individual:multibase:`) || !clinicalDeviceRoleAllowed(role, patient.kind)) {
        throw new ManagerError('Clinical device assignment requires an active patient in the professional’s care sector.', IssueType.Forbidden);
      }
      return;
    }
    const { subject } = this.extractPinnedSubjectAndSections(request.tokenScope);
    if (remoteDeviceRead) {
      const professional = parseProfessionalDidIdentity(request.tokenSubject);
      const patient = await this.securityOptions.resolveClinicalDevicePatient?.({ vaultId, subjectDid: subject });
      if (!professional || !patient || patient.reference !== subject || !subject.startsWith(`${did.id}:individual:multibase:`)
        || request.tokenPurpose !== HealthcareConsentPurposes.Treatment || !clinicalDeviceRoleAllowed(professional.role, patient.kind)) {
        throw new ManagerError('Remote device reads require an active indexed patient and an eligible treating professional.', IssueType.Forbidden);
      }
    }
    if (identity && identity.actorDid !== request.tokenSubject) throw new ManagerError('Verified actor does not match the requested authorization subject.', IssueType.Forbidden);
    if (identity?.acr === individualMemberAssurance) {
      if (identity.subjectDid !== subject) throw new ManagerError('Verified personal authority targets another individual.', IssueType.Forbidden);
      if (normalizeConsentActorRole(String(identity.role || ''), 'family') === normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) return;
    }
    if (!request.consentIdentifiers?.length) throw new ManagerError('Current authorization requires consent identifiers.', IssueType.Required);
    const actor = parseActorFromSub(request.tokenSubject);
    const consentSubjects = remoteDeviceRead || (identity?.acr === professionalAssurance
      && request.tokenPurpose === HealthcareConsentPurposes.Treatment && exactDeviceRead)
      ? await this.resolveDeviceConsentSubjects(vaultId, subject) : [subject];
    const rules = (await Promise.all(consentSubjects.map(consentSubject =>
      this.vaultRepository.getContainersInSection<any>(vaultId, getIndividualSectionId(consentSubject, 'rules'))))).flat();
    const activeRules = rules.filter(rule => getClaimValue(rule, ClaimConsent.status) === ConsentStatuses.Active && this.isRuleTimeActive(rule));
    const requestedPermissions = this.parseRequestedScopePermissions(request.tokenScope);
    const deviceProfessionalContact = patientDeviceProfessionalContact(request.tokenSubject,
      remoteDeviceRead ? professionalAssurance : identity?.acr, requestedPermissions);
    const professionalActionScope = Boolean(deviceProfessionalContact) || (identity?.acr === professionalAssurance
      && requestedPermissions.some(permission =>
        (permission.resourceType === ResourceTypesFhirR4.Observation && permission.filters.device?.length)
        || permission.operations.some(operation => ['c', 'u', 'd'].includes(operation))));
    const jurisdiction = request.tokenIssuer.split(':').find(value => value.startsWith('cds-'))?.slice(4) || '';
    if (identity && !remoteDeviceRead && !professionalActionScope && !individualDeviceRead) {
      const projection = deriveGrantedSmartScopes(activeRules as ConsentRule[], { requestedScopes: request.tokenScope,
        actor: { actorKind: identity.acr === individualMemberAssurance ? 'related-person' : 'professional',
          did: identity.actorDid, aliases: Array.from(identity.sameAs || []), email: identity.email, phone: identity.phone,
          organizationDid: getOrganizationDidFromIndividualDid(identity.actorDid),
          jurisdiction },
        actorRole: identity.role || actor.role, purpose: request.tokenPurpose });
      const ids = new Set(projection.evaluations.flatMap(evaluation => evaluation.winningRules
        .filter(match => match.decision === 'permit').map(match => String(getClaimValue(match.rule, ClaimConsent.identifier) || ''))).filter(Boolean));
      if (projection.decision !== 'granted' || !request.consentIdentifiers.every(id => ids.has(id))) throw new ManagerError('Current consent does not authorize the complete token scope.', IssueType.Forbidden);
      return;
    }
    // Recheck device observations and writes using the same action-aware evaluator used when issuing the token.
    const evaluation = this.evaluateRequestedConsent({
      rules: activeRules,
      subject,
      permittedSubjects: consentSubjects,
      actor: { ...actor, organization: getOrganizationDidFromIndividualDid(actor.sub),
        role: identity?.role || actor.role, identifier: identity?.email || actor.identifier },
      purpose: request.tokenPurpose,
      requestedPermissions,
      jurisdiction,
      actorSubjectAliases: new Set([actor.sub, ...(identity?.sameAs ?? [])]),
      deviceProfessionalContact,
    });
    const ids = new Set(evaluation.applicableRules.map(rule => String(getClaimValue(rule, ClaimConsent.identifier) || '')).filter(Boolean));
    if (!evaluation.allowed || !request.consentIdentifiers.every(id => ids.has(id))
      || ((remoteDeviceRead || individualDeviceRead) && (ids.size !== new Set(request.consentIdentifiers).size
        || evaluation.applicableRules.some(rule => !String(getClaimValue(rule, ClaimConsent.identifier) || '').trim())))) {
      throw new ManagerError('Current consent does not authorize this request.', IssueType.Forbidden);
    }
    if (remoteDeviceRead && clinicDid) await this.requireCurrentRemoteWorkforce(request, did.id, vaultId, clinicDid);
  }

  private async resolveDeviceConsentSubjects(vaultId: string, subject: string): Promise<string[]> {
    const resolvePatient = this.securityOptions.resolveClinicalDevicePatient;
    const patient = await resolvePatient?.({ vaultId, subjectDid: subject });
    if (!resolvePatient || patient?.reference !== subject || !patient.cardAliases?.length) return [subject];
    // The canonical record nominates its card aliases. Resolve each alias independently to reject
    // ambiguous, revoked or reassigned card bindings before using any stored permission under it.
    const verified = await Promise.all([...new Set(patient.cardAliases)].filter(alias => alias !== subject).map(async alias => {
      const binding = await resolvePatient({ vaultId, subjectDid: alias });
      return binding?.reference === subject && binding.kind === patient.kind ? alias : undefined;
    }));
    return [subject, ...verified.filter(alias => alias !== undefined)];
  }

  private async requireCurrentRemoteWorkforce(request: ClearingHouseVerificationRequest, issuer: string, vaultId: string, clinicDid: string) {
    const { tokenSubject: actorDid, authenticatedClientId: clientId, vpToken: presentation } = request;
    const professional = actorDid && parseProfessionalDidIdentity(actorDid);
    if (!professional || !actorDid || !clientId || clinicDid === issuer || clinicDid !== professional.organizationDid
      || request.tenantDid !== issuer || request.tenantVaultId !== vaultId
      || request.acrValues.length !== 1 || request.acrValues[0] !== professionalAssurance || !presentation) {
      throw new ManagerError('Remote workforce verification requires the issuing index and the verified workforce clinic.', IssueType.Forbidden);
    }
    const verifier = this.securityOptions.resolveRemoteWorkforceVerifier?.(issuer, clinicDid);
    const current = await verifier?.recheckRegisteredWorkforce({ tenantDid: issuer, tenantVaultId: vaultId, clinicDid, actorDid, clientId, presentation });
    if (!current || normalizeConsentActorRole(current.role, 'professional') !== normalizeConsentActorRole(professional.role, 'professional')) {
      throw new ManagerError('Current remote workforce registration and role are required.', IssueType.Forbidden);
    }
  }

  private async resolveAccessProof(params: {
    acrValues: string[];
    actorOrganizationDid?: string;
    issuerDid: string;
    purpose?: string;
    requestedCapabilities: string[];
    vpToken?: string;
    presentationSubmission?: any;
    bearerPayload?: Record<string, any>;
    registeredDeviceProfile?: Record<string, any>;
    tenantVaultId: string;
    actorDid: string;
    subjectDid: string;
    authenticatedSubject?: string;
    authenticatedActorIdentifiers: string[];
    clinicalDeviceScope?: string;
  }): Promise<AccessProofResult> {
    if (params.vpToken) {
      const verifier = params.clinicalDeviceScope ? this.securityOptions.clinicalDeviceVerifier : this.clearingHouseService;
      if (!verifier) throw new ManagerError('The clinical device assignment verifier is unavailable.', IssueType.Forbidden);
      const clearingResult = await verifier.verifyVpToken({
        tenantDid: params.issuerDid,
        tenantVaultId: params.tenantVaultId,
        tokenSubject: params.actorDid,
        authenticatedClientId: params.registeredDeviceProfile?.clientId,
        holderVaultId: params.registeredDeviceProfile?.registeredAtVaultId,
        vpToken: params.vpToken,
        presentationSubmission: params.presentationSubmission,
        acrValues: params.acrValues,
        ...(params.clinicalDeviceScope && {
          tokenIssuer: params.issuerDid, tokenScope: params.clinicalDeviceScope, tokenPurpose: params.purpose,
        }),
      });

      if (clearingResult.ledgerVerified !== true || clearingResult.vpHash !== createHash('sha256').update(params.vpToken).digest('hex') || !params.acrValues.includes(clearingResult.acr)
        || (params.clinicalDeviceScope && clearingResult.acr !== professionalAssurance)) {
        throw new ManagerError('Clearing House returned an unexpected acr value.', IssueType.Forbidden);
      }

      return {
        mode: 'vp_token',
        acr: clearingResult.acr,
        amr: Array.isArray(clearingResult.amr) ? clearingResult.amr : [],
        vpHash: clearingResult.vpHash,
        ledgerVerified: clearingResult.ledgerVerified,
      };
    }

    const individualAcr = params.acrValues.find((value) => value.toLowerCase().includes('individual'));
    const profile = params.registeredDeviceProfile;
    if (individualAcr && profile) {
      const registeredControllerMatches = String(profile.status || 'active') === 'active'
        && String(profile.actorDid || '') === params.actorDid
        && String(profile.profileDid || '') === params.actorDid
        && Boolean(String(profile.authenticatedSubject || ''))
        && (!params.authenticatedSubject
          || String(profile.authenticatedSubject || '') === params.authenticatedSubject)
        && Boolean(String(profile.licenseId || ''));
      if (registeredControllerMatches && await this.isRegisteredControllerSubjectAuthorized({
        tenantVaultId: params.tenantVaultId,
        profile,
        requestedSubjectDid: params.subjectDid,
        authenticatedActorIdentifiers: params.authenticatedActorIdentifiers,
      })) {
        const memberVault = profile.registeredAtVaultId || params.tenantVaultId;
        if (!params.tenantVaultId || !memberVault || !await this.tenantsCacheManager.isTenantOperational(params.tenantVaultId)
          || !await this.tenantsCacheManager.isTenantOperational(memberVault)) throw new ManagerError('Individual authority tenant is inactive.', IssueType.Forbidden);
        const authority = await loadRegisteredIndividualMemberAuthority({ holder: profile.clientId, vaultId: memberVault,
          kmsService: this.kmsService, vaultRepository: this.vaultRepository });
        if (authority.profile.actorDid !== params.actorDid || authority.role !== normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) {
          throw new ManagerError('Current registered individual controller authority is required.', IssueType.Forbidden);
        }
        return {
          mode: 'registered_individual_controller',
          acr: individualAcr,
          amr: [...registeredIndividualControllerMethods],
          ledgerVerified: false,
        };
      }
      throw new ManagerError(
        'DCR-bound individual controller is not authorized for the requested subject.',
        IssueType.Forbidden,
      );
    }

    return this.resolveExternalResearchBearerProof(params);
  }

  /**
   * Resolves a controller profile's exact private subject, another exact
   * subject controlled by the same registered actor, or the public card alias
   * persisted on the originally licensed individual Organization.
   *
   * A second subject is never inferred from a directory result or `sameAs`.
   * It requires its own active individual-controller seat with bare RESPRSN,
   * the exact requested subject DID and the same stable `activatedBy` binding
   * as the active seat which authorized DCR. This keeps one personal device
   * profile usable across that actor's animals without manufacturing a VP or
   * allowing a contact collision to become controller authority. Historical
   * controller seats created before `activatedBy` existed are accepted only
   * when both the original DCR seat and the requested subject seat carry the
   * same exact email or telephone already verified into the device profile.
   * This is a bounded migration path, not the canonical authorization model.
   */
  private async isRegisteredControllerSubjectAuthorized(input: {
    tenantVaultId: string;
    profile: Record<string, any>;
    requestedSubjectDid: string;
    authenticatedActorIdentifiers: string[];
  }): Promise<boolean> {
    const authorizedSubjectDid = String(input.profile.authorizedSubjectDid || '').trim();
    const requestedSubjectDid = String(input.requestedSubjectDid || '').trim();
    if (!authorizedSubjectDid || !requestedSubjectDid) return false;
    if (authorizedSubjectDid === requestedSubjectDid) return true;

    const licenseId = String(input.profile.licenseId || '').trim();
    if (!licenseId) return false;
    const licenseDocument = await this.vaultRepository.get<any>(
      input.tenantVaultId,
      licenseId,
      getEnvSectionId('device-licenses'),
    );
    if (!licenseDocument) return false;
    const license = await this.kmsService.unprotectConfidentialData<DeviceLicense & Record<string, unknown>>(
      licenseDocument,
      input.tenantVaultId,
    ).catch(() => undefined);
    const subjectId = String(license?.subjectId || '').trim();
    if (!license
      || String(license.status || '').trim() !== LICENSE_STATUS_ACTIVE
      || String(license.authorizedSubjectDid || '').trim() !== authorizedSubjectDid
      || !subjectId) return false;

    const stableActorIdentifier = String(license.activatedBy || '').trim();
    const verifiedEmail = normalizeIndexedEmail(input.profile.authenticatedEmail);
    const verifiedPhone = normalizeIndexedPhone(input.profile.authenticatedTelephone);
    const authenticatedActorIdentifiers = new Set([
      stableActorIdentifier,
      ...(verifiedEmail ? [buildStableActorIdentifier({ contactKind: 'email', contact: verifiedEmail })] : []),
      ...(verifiedPhone ? [buildStableActorIdentifier({ contactKind: 'phone', contact: verifiedPhone })] : []),
      ...input.authenticatedActorIdentifiers.map((value) => String(value || '').trim()),
    ].filter(Boolean));
    const controllerRole = normalizeCodeSystemAndValue(String(license.issuedToRole || ''));
    const controllerRoleCode = HealthcareActorRoleCodes.Controller.toLowerCase();
    const isControllerRole = (role: unknown): boolean => {
      const normalizedRole = normalizeCodeSystemAndValue(String(role || ''));
      return normalizedRole === controllerRoleCode || normalizedRole.endsWith(`:${controllerRoleCode}`);
    };
    const tenantCollectionName = await this.tenantsCacheManager.getCollectionName(input.tenantVaultId)
      || input.tenantVaultId;
    const seatOwnsRequestedSubject = async (
      candidate: DeviceLicense & Record<string, unknown>,
    ): Promise<boolean> => {
      if (String(candidate.authorizedSubjectDid || '').trim() === requestedSubjectDid) return true;
      if (normalizePublicAliasList(candidate.authorizedSubjectAliases as string | string[] | undefined)
        .includes(requestedSubjectDid)) return true;
      const candidateSubjectId = String(candidate.subjectId || '').trim();
      if (!candidateSubjectId) return false;
      const candidateSubjectDocument = await this.vaultRepository.get<any>(
        tenantCollectionName,
        candidateSubjectId,
        getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL),
      );
      if (!candidateSubjectDocument) return false;
      const candidateSubjectContent = candidateSubjectDocument.content
        ? candidateSubjectDocument.content as Record<string, any>
        : await this.kmsService.unprotectConfidentialData<Record<string, any>>(
            candidateSubjectDocument,
            input.tenantVaultId,
          ).catch(() => undefined);
      const candidateClaims = candidateSubjectContent?.claims;
      const aliases = candidateClaims
        && typeof candidateClaims === 'object'
        && !Array.isArray(candidateClaims)
        ? normalizePublicAliasList(candidateClaims[SchemaOrgOrganizationClaim.SameAs])
        : [];
      return aliases.includes(requestedSubjectDid);
    };
    let licenseDocuments: any[] | undefined;
    const getLicenseDocuments = async (): Promise<any[]> => {
      licenseDocuments ??= await this.vaultRepository.getContainersInSection<any>(
        input.tenantVaultId,
        getEnvSectionId('device-licenses'),
      ) || [];
      return licenseDocuments;
    };
    if (String(license.userClass || '').trim() === LICENSE_USER_CLASS_INDIVIDUAL
      && stableActorIdentifier
      && isControllerRole(controllerRole)) {
      for (const candidateDocument of await getLicenseDocuments()) {
        const candidate = candidateDocument.content
          ? candidateDocument.content as DeviceLicense & Record<string, unknown>
          : await this.kmsService.unprotectConfidentialData<DeviceLicense & Record<string, unknown>>(
              candidateDocument,
              input.tenantVaultId,
            ).catch(() => undefined);
        if (candidate
          && String(candidate.status || '').trim() === LICENSE_STATUS_ACTIVE
          && String(candidate.userClass || '').trim() === LICENSE_USER_CLASS_INDIVIDUAL
          && authenticatedActorIdentifiers.has(String(candidate.activatedBy || '').trim())
          && isControllerRole(candidate.issuedToRole)
          && await seatOwnsRequestedSubject(candidate)) {
          return true;
        }
      }
    }

    const originalSeatMatchesVerifiedContact = Boolean(
      (verifiedEmail && normalizeIndexedEmail(license.issuedToEmail) === verifiedEmail)
      || (verifiedPhone && normalizeIndexedPhone(license.issuedToPhone) === verifiedPhone),
    );
    if (String(license.userClass || '').trim() === LICENSE_USER_CLASS_INDIVIDUAL
      && !stableActorIdentifier
      && isControllerRole(controllerRole)
      && originalSeatMatchesVerifiedContact) {
      for (const candidateDocument of await getLicenseDocuments()) {
        const candidate = candidateDocument.content
          ? candidateDocument.content as DeviceLicense & Record<string, unknown>
          : await this.kmsService.unprotectConfidentialData<DeviceLicense & Record<string, unknown>>(
              candidateDocument,
              input.tenantVaultId,
            ).catch(() => undefined);
        if (!candidate
          || String(candidate.status || '').trim() !== LICENSE_STATUS_ACTIVE
          || String(candidate.userClass || '').trim() !== LICENSE_USER_CLASS_INDIVIDUAL
          || String(candidate.activatedBy || '').trim()
          || !isControllerRole(candidate.issuedToRole)) {
          continue;
        }
        const candidateMatchesVerifiedContact = Boolean(
          (verifiedEmail && normalizeIndexedEmail(candidate.issuedToEmail) === verifiedEmail)
          || (verifiedPhone && normalizeIndexedPhone(candidate.issuedToPhone) === verifiedPhone),
        );
        if (candidateMatchesVerifiedContact && await seatOwnsRequestedSubject(candidate)) return true;
      }
    }

    return seatOwnsRequestedSubject(license);
  }

  async verifyCurrentPersonalImagingController({ vaultId, actorDid, clientId, subjectDid }: {
    vaultId: string; actorDid: string; clientId: string; subjectDid: string;
  }): Promise<boolean> {
    const { profile, role, stableActorIdentifier } = await loadRegisteredIndividualMemberAuthority({
      holder: clientId, vaultId, kmsService: this.kmsService, vaultRepository: this.vaultRepository,
    });
    if (profile.actorDid !== actorDid || role !== normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) return false;
    return this.isRegisteredControllerSubjectAuthorized({
      tenantVaultId: vaultId, profile, requestedSubjectDid: subjectDid, authenticatedActorIdentifiers: [stableActorIdentifier],
    });
  }

  /**
   * Requires both the current tenant Employee record and its applicable active
   * professional seat. This proves current employment; the matching active
   * Consent is evaluated independently and can never be replaced by it.
   */
  private async hasActiveEmployeeIdentityAndLicense(input: {
    tenantVaultId: string;
    identity: Readonly<{ stableActorIdentifier: string; role: string }>;
  }): Promise<boolean> {
    const employeeCollectionName = await this.tenantsCacheManager.getCollectionName?.(input.tenantVaultId)
      || input.tenantVaultId;
    return hasActiveProfessionalIdentityAndLicense({
      tenantVaultId: input.tenantVaultId,
      employeeCollectionName,
      identity: input.identity,
      vaultRepository: this.vaultRepository,
      kmsService: this.kmsService,
    });
  }

  /**
   * Resolves the accepted member license that binds the authenticated Firebase
   * actor, subject and relationship. Its verified email/telephone may then be
   * used for Consent matching; the privacy-preserving VP aliases stay hashed.
   */
  private async getActiveMemberLicense(input: {
    tenantVaultId: string;
    subject: string;
    actorIdentifier?: string;
    actorRole?: string;
    licenseId?: string;
    deviceClientId?: string;
  }): Promise<DeviceLicense | undefined> {
    const actorIdentifier = String(input.actorIdentifier || '').trim();
    const actorRole = String(input.actorRole || '').trim().toLowerCase();
    if (!actorIdentifier || !actorRole) return undefined;
    const documents = await this.vaultRepository.getContainersInSection<any>(
      input.tenantVaultId,
      getEnvSectionId('device-licenses'),
    );
    for (const document of documents || []) {
      if (input.licenseId && document.id !== input.licenseId) continue;
      let license: DeviceLicense;
      try { ({ license } = await openDeviceLicenseDocument(document, input.tenantVaultId, this.kmsService)); }
      catch { continue; }
      const currentAuthority = isLocalDemoSecurityMode() || (license.userClass === LICENSE_USER_CLASS_INDIVIDUAL
        && Number.isFinite(license.exp) && license.exp > Date.now() / 1000 && document.status === 'active');
      const deviceActive = !input.deviceClientId || (Array.isArray(license.deviceBindings)
        ? license.deviceBindings.some(binding => binding.clientId === input.deviceClientId && binding.status === DeviceBindingStatuses.Active)
        : license.deviceId === input.deviceClientId);
      if (currentAuthority && deviceActive && license?.status === 'active'
        && String(license.subjectId || '').replace(/^firebase:/, '') === actorIdentifier.replace(/^firebase:/, '')
        && String(license.authorizedSubjectDid || '').trim() === input.subject
        && String(license.issuedToRole || '').trim().toLowerCase() === actorRole) return license;
    }
    return undefined;
  }


  private async validateClientAssertion(params: {
    body: TokenRequestBody;
    clientId?: string;
    issuerDid: string;
    tenantVaultId: string;
    requestUrl?: string;
  }): Promise<Record<string, any> | undefined> {
    const clientAssertion = params.body.client_assertion?.trim();
    const clientAssertionType = params.body.client_assertion_type?.trim();
    if (!clientAssertion && !clientAssertionType) {
      return undefined;
    }

    if (!clientAssertion) {
      throw new ManagerError("Missing 'client_assertion' in token request body.", IssueType.Required);
    }
    if (!clientAssertionType) {
      throw new ManagerError("Missing 'client_assertion_type' in token request body.", IssueType.Required);
    }
    if (!this.isSupportedClientAssertionType(clientAssertionType)) {
      throw new ManagerError(`Unsupported client_assertion_type '${clientAssertionType}'.`, IssueType.NotSupported);
    }

    if (!isLocalDemoSecurityMode()) {
      return this.validateRegisteredClientAssertion({ ...params, actorDid: params.body.sub }, clientAssertion);
    }
    const payload = await this.verifyClientAssertionSignature(clientAssertion, params.clientId, params.tenantVaultId);
    const assertionClientId = String(payload?.iss || '').trim();
    if (!assertionClientId) {
      throw new ManagerError('client_assertion must include iss.', IssueType.Required);
    }
    if (params.clientId && assertionClientId !== params.clientId) {
      throw new ManagerError('client_assertion iss must match body.client_id.', IssueType.Forbidden);
    }

    const assertionSub = String(payload?.sub || '').trim();
    if (assertionSub && assertionSub !== assertionClientId) {
      throw new ManagerError('client_assertion sub must match client identity.', IssueType.Forbidden);
    }

    const audience = this.readAudienceString(payload?.aud);
    if (!audience) {
      throw new ManagerError('client_assertion must include aud.', IssueType.Required);
    }
    if (audience !== params.issuerDid && !audience.includes('/identity/openid/smart/token')) {
      throw new ManagerError('client_assertion aud does not target this SMART token endpoint.', IssueType.Forbidden);
    }
    if (!params.clientId) return undefined;
    const deviceProfileDoc = await this.vaultRepository.get<any>(
      params.tenantVaultId,
      params.clientId,
      getEnvSectionId('device-profiles'),
    );
    if (!deviceProfileDoc || String(deviceProfileDoc.status || 'active') !== 'active') return undefined;
    const profile = this.kmsService.unprotectConfidentialData
      ? await this.kmsService.unprotectConfidentialData<any>(deviceProfileDoc, params.tenantVaultId).catch(() => undefined)
      : deviceProfileDoc?.content;
    if (!profile || typeof profile !== 'object') return undefined;
    await this.assertClientAssertionUsesRegisteredKey(clientAssertion, profile);
    return profile;
  }

  private async validateRegisteredClientAssertion(params: { clientId?: string; issuerDid: string; tenantVaultId: string; requestUrl?: string; actorDid?: string }, compact: string): Promise<Record<string, any>> {
    const clientId = params.clientId;
    if (!clientId) throw new ManagerError('client_assertion requires a registered client_id.', IssueType.Required);
    let registrationVaultId = params.tenantVaultId;
    let document = await this.vaultRepository.get<any>(registrationVaultId, clientId, getEnvSectionId('device-profiles'));
    if (!document && params.actorDid && this.securityOptions.resolveClientRegistrationVault) {
      registrationVaultId = await this.securityOptions.resolveClientRegistrationVault(params.actorDid, params.tenantVaultId);
      document = await this.vaultRepository.get<any>(registrationVaultId, clientId, getEnvSectionId('device-profiles'));
    }
    if (document?.status !== DeviceBindingStatuses.Active) throw new ManagerError('SMART client registration is missing or inactive.', IssueType.Forbidden);
    const profile = await this.kmsService.unprotectConfidentialData<any>(document, registrationVaultId);
    if (profile?.clientId !== clientId || !Array.isArray(profile.jwks?.keys)) throw new ManagerError('SMART client registration does not match its assertion.', IssueType.Forbidden);
    const header = decodeProtectedHeader(compact);
    const candidates = profile.jwks.keys.filter((key: JWK) => !header.kid || key.kid === header.kid);
    const now = Math.floor(Date.now() / 1000);
    let payload: Record<string, any> | undefined;
    for (const key of candidates) {
      if (header.jwk && tryGetJwkThumbprint(header.jwk as any) !== tryGetJwkThumbprint(key)) continue;
      try {
        payload = await verifyPinnedJwt(compact, { keys: [key] }, clientId, now, { cryptography: this.securityOptions.cryptography, allowMissingKid: true });
        break;
      } catch { /* Only the currently registered keys can authenticate this client. */ }
    }
    const expectedRequestUrl = params.requestUrl ? new URL(params.requestUrl) : undefined;
    const permittedRequestUrls = expectedRequestUrl
      ? getPublicApiBaseUrls(expectedRequestUrl.origin, this.securityOptions.legacyPublicUrls).map(baseUrl =>
        new URL(expectedRequestUrl.pathname + expectedRequestUrl.search, baseUrl).href)
      : [];
    if (!payload || payload.sub !== clientId || (payload.aud !== params.issuerDid && !permittedRequestUrls.includes(payload.aud))
      || payload.exp <= payload.iat || payload.exp - payload.iat > 300) throw new ManagerError('SMART client assertion signature, validity or target is invalid.', IssueType.Security);
    if (!await this.assertionReplay.reserveIfNotExists(`${registrationVaultId}:smart-client:${clientId}:${payload.jti}`, payload.exp - now)) throw new ManagerError('SMART client assertion replay detected.', IssueType.Conflict);
    return { ...profile, registeredAtVaultId: registrationVaultId };
  }

  /**
   * Re-verifies an assertion with the DCR-stored public key. A header JWK is
   * only a matching hint and can never replace registered key authority.
   */
  private async assertClientAssertionUsesRegisteredKey(compact: string, profile: Record<string, any>): Promise<void> {
    const header = decodeProtectedHeader(compact);
    const alg = String(header.alg || '').trim();
    const keys = Array.isArray(profile?.jwks?.keys) ? profile.jwks.keys as JWK[] : [];
    const kid = String(header.kid || '').trim();
    let candidates = kid
      ? keys.filter((key) => String(key.kid || '').trim() === kid)
      : keys;
    if (header.jwk && typeof header.jwk === 'object') {
      const embeddedThumbprint = await calculateJwkThumbprint(header.jwk as JWK);
      const matches: JWK[] = [];
      for (const key of candidates) {
        if (await calculateJwkThumbprint(key) === embeddedThumbprint) matches.push(key);
      }
      candidates = matches;
    }
    for (const key of candidates) {
      try {
        await compactVerify(compact, await importJWK(key, alg));
        return;
      } catch {
        // Try the next registered public key.
      }
    }
    throw new ManagerError('client_assertion is not signed by the registered DCR device key.', IssueType.Security);
  }

  private isSupportedClientAssertionType(value: string): boolean {
    const normalized = value.trim().toLowerCase();
    return normalized === 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
      || normalized === 'private_key_jwt'
      || normalized === 'client_assertion';
  }

  private async verifyClientAssertionSignature(
    compact: string,
    clientId: string | undefined,
    tenantVaultId: string,
  ): Promise<Record<string, any>> {
    const header = decodeProtectedHeader(compact);
    const alg = String(header.alg || '').trim();
    if (!alg || alg.toLowerCase() === 'none') {
      throw new ManagerError('client_assertion must be signed with a supported algorithm.', IssueType.Security);
    }

    const jwks = await this.resolveClientAssertionJwks(compact, header, clientId, tenantVaultId, alg);
    let lastError = '';
    for (const jwk of jwks) {
      try {
        const keyLike = await importJWK(jwk as JWK, alg);
        const { payload } = await compactVerify(compact, keyLike);
        return JSON.parse(Content.bytesToStringUTF8(payload));
      } catch (error: any) {
        lastError = error instanceof Error ? error.message : String(error);
      }
    }

    throw new ManagerError(
      `Invalid client_assertion signature${lastError ? `: ${lastError}` : ''}`,
      IssueType.Security,
    );
  }

  private async resolveClientAssertionJwks(
    compact: string,
    header: Record<string, any>,
    clientId: string | undefined,
    tenantVaultId: string,
    alg: string,
  ): Promise<Record<string, any>[]> {
    const resolved: Record<string, any>[] = [];
    const embedded = header.jwk;
    if (embedded && typeof embedded === 'object') {
      resolved.push(embedded as Record<string, any>);
    }

    if (clientId) {
      const deviceProfileDoc = await this.vaultRepository.get<any>(
        tenantVaultId,
        clientId,
        getEnvSectionId('device-profiles'),
      );
      if (deviceProfileDoc) {
        const profile = this.kmsService.unprotectConfidentialData
          ? await this.kmsService.unprotectConfidentialData<any>(deviceProfileDoc, tenantVaultId).catch(() => undefined)
          : deviceProfileDoc?.content;
        const keys = Array.isArray(profile?.jwks?.keys) ? profile.jwks.keys : [];
        const kid = String(header.kid || '').trim();
        for (const key of keys) {
          if (!key || typeof key !== 'object') continue;
          if (kid && String((key as any).kid || '').trim() && String((key as any).kid).trim() !== kid) continue;
          if (String((key as any).alg || '').trim() && String((key as any).alg).trim() !== alg) continue;
          resolved.push(key as Record<string, any>);
        }
      }
    }

    if (resolved.length === 0) {
      throw new ManagerError(
        `Could not resolve verification key material for client_assertion${clientId ? ` client_id='${clientId}'` : ''}.`,
        IssueType.NotFound,
      );
    }
    return resolved;
  }

  private resolveExternalResearchBearerProof(params: {
    acrValues: string[];
    actorOrganizationDid?: string;
    issuerDid: string;
    purpose?: string;
    requestedCapabilities: string[];
    bearerPayload?: Record<string, any>;
  }): AccessProofResult {
    const purpose = String(params.purpose || '').trim().toUpperCase();
    if (purpose !== HealthcareConsentPurposes.Research) {
      throw new ManagerError("Missing 'vp_token' in token request body.", IssueType.Required);
    }

    if (!params.actorOrganizationDid || params.actorOrganizationDid === params.issuerDid) {
      throw new ManagerError("Missing 'vp_token' in token request body.", IssueType.Required);
    }

    const payload = params.bearerPayload;
    if (!payload || typeof payload !== 'object') {
      throw new ManagerError(
        'Missing validated external research Bearer token metadata for SMART token request.',
        IssueType.Required,
      );
    }

    const trustedIssuers = this.readTrustedExternalResearchIssuers();
    const externalIssuer = this.readFirstString(payload, ['iss', 'issuer']);
    if (!externalIssuer || !trustedIssuers.has(externalIssuer)) {
      throw new ManagerError('External research Bearer token issuer is not trusted.', IssueType.Forbidden);
    }

    const consumerOrganizationDid = this.readFirstString(payload, [
      'consumer_organization',
      'consumerOrganizationDid',
      'organization',
      'organizationDid',
      'org',
    ]);
    if (!consumerOrganizationDid || consumerOrganizationDid !== params.actorOrganizationDid) {
      throw new ManagerError('External research Bearer token consumer organization does not match requester.', IssueType.Forbidden);
    }

    const providerOrganizationDid = this.readFirstString(payload, [
      'provider_organization',
      'providerOrganizationDid',
    ]) || this.readAudienceString(payload.aud);
    if (!providerOrganizationDid || providerOrganizationDid !== params.issuerDid) {
      throw new ManagerError('External research Bearer token provider does not match issuer tenant.', IssueType.Forbidden);
    }

    const purposes = this.readStringValues(payload, ['purpose', 'purposes']);
    if (!purposes.some((value) => value.toUpperCase() === purpose)) {
      throw new ManagerError('External research Bearer token purpose does not match request.', IssueType.Forbidden);
    }

    const grantedCapabilities = this.readGrantedCapabilities(payload);
    if (!params.requestedCapabilities.every((capability) => grantedCapabilities.includes(capability))) {
      throw new ManagerError('External research Bearer token capabilities do not cover requested scope.', IssueType.Forbidden);
    }

    const externalAcr = this.readFirstString(payload, ['acr']);
    const acr = externalAcr && params.acrValues.includes(externalAcr)
      ? externalAcr
      : params.acrValues[0];

    return {
      mode: 'external_research_bearer',
      acr,
      amr: this.readStringValues(payload, ['amr']).length
        ? this.readStringValues(payload, ['amr'])
        : ['external_bearer', 'data_access_token'],
      ledgerVerified: payload.ledger_verified === true,
    };
  }

  private readTrustedExternalResearchIssuers(): Set<string> {
    const configured = String(process.env.EXTERNAL_RESEARCH_TOKEN_TRUSTED_ISSUERS || '')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    return new Set(configured);
  }

  /**
   * Reads the fail-closed allowlist of authorities that may bind two public
   * DIDs belonging to the same individual.
   *
   * This is an issuer policy after VP/VC proof verification. It never turns a
   * DID Document `alsoKnownAs` value or a physical support/card DID into an
   * authorization identity. In UNID, callers first resolve the card DID
   * Document and use its canonical `subject` DID.
   */
  private readTrustedSubjectIdentityBindingIssuers(): string[] {
    return Array.from(new Set(
      String(process.env.SUBJECT_IDENTITY_BINDING_TRUSTED_ISSUERS || '')
        .split(',')
        .map((value) => value.trim())
        .filter((value) => value.startsWith('did:web:')),
    ));
  }

  private readFirstString(source: Record<string, any>, keys: string[]): string | undefined {
    for (const key of keys) {
      const value = source[key];
      if (typeof value === 'string' && value.trim()) return value.trim();
    }
    return undefined;
  }

  private readAudienceString(value: unknown): string | undefined {
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (Array.isArray(value)) {
      const first = value.find((item) => typeof item === 'string' && item.trim());
      if (typeof first === 'string') return first.trim();
    }
    return undefined;
  }

  private readStringValues(source: Record<string, any>, keys: string[]): string[] {
    const values: string[] = [];
    for (const key of keys) {
      const value = source[key];
      if (typeof value === 'string') {
        values.push(
          ...value.split(/\s+/).map((entry) => entry.trim()).filter(Boolean),
        );
        continue;
      }
      if (Array.isArray(value)) {
        values.push(
          ...value
            .filter((entry) => typeof entry === 'string')
            .map((entry) => String(entry).trim())
            .filter(Boolean),
        );
      }
    }
    return Array.from(new Set(values));
  }

  private readGrantedCapabilities(source: Record<string, any>): string[] {
    const rawValues = this.readStringValues(source, ['scope', 'scopes', 'capability', 'capabilities']);
    const expanded = new Set<string>();
    for (const value of rawValues) {
      expanded.add(value);
      const queryIndex = value.indexOf('?');
      if (queryIndex > 0) {
        expanded.add(value.slice(0, queryIndex));
      }
    }
    return Array.from(expanded);
  }

  private extractPinnedSubjectAndSections(scope: string): { subject: string; sections: string[]; study?: string } {
    const scopes = scope.split(/\s+/).map((s) => s.trim()).filter(Boolean);
    const forbiddenPatientScopes = scopes.filter((s) => {
      const normalized = s.toLowerCase();
      return normalized.startsWith('patient/composition.')
        || normalized.startsWith('patient/researchsubject.');
    });
    if (forbiddenPatientScopes.length > 0) {
      throw new ManagerError(
        'SMART token requests must use organization-scoped root capabilities. patient/* scopes are not accepted.',
        IssueType.NotSupported,
      );
    }

    const rootScopes = scopes.filter((s) => {
      const normalized = s.toLowerCase();
      return normalized.startsWith('organization/composition.')
        || normalized.startsWith('organization/researchsubject.');
    });
    if (rootScopes.length === 0) {
      throw new ManagerError('Missing required root scope: organization/Composition.<cruds>?subject=... or organization/ResearchSubject.<cruds>?subject=...', IssueType.Required);
    }

    const parsed = rootScopes.map((root) => {
      const [head, queryString] = root.split('?', 2);
      if (!queryString) {
        throw new ManagerError(`Invalid root scope (missing query): ${head}`, IssueType.Value);
      }
      const params = new URLSearchParams(queryString);
      const subject = params.get('subject')?.trim();
      const study = params.get('study')?.trim();
      const resourceType = head.replace(/^organization\//i, '').split('.', 1)[0];
      if (study) {
        if (resourceType !== 'ResearchSubject' || subject || rootScopes.length !== 1 || scopes.length !== 1) {
          throw new ManagerError('ResearchStudy SMART accepts only one ResearchSubject scope pinned by study.', IssueType.Forbidden);
        }
        const allowed = new Set([
          buildResearchStudyAccessScope(study),
          buildResearchStudyControllerImportScope(study),
        ]);
        if (!allowed.has(root)) {
          const reason = /ResearchSubject\.[a-z]*d[a-z]*\?/i.test(root)
            ? 'ResearchStudy SMART scope must not include delete.'
            : 'ResearchStudy SMART scope must grant the exact professional operations or controller create operation.';
          throw new ManagerError(reason, IssueType.Forbidden);
        }
        return { subject: study, sections: [] as string[], study };
      }
      if (!subject) {
        throw new ManagerError(`Invalid root scope (missing subject or study): ${head}`, IssueType.Required);
      }
      const sectionParam = params.get('section')?.trim() || '';
      const sections = sectionParam.includes('*')
        ? []
        : sectionParam
            .split(',')
            .map((s) => normalizeCodeSystemAndValue(s.trim()))
            .filter(Boolean);
      return { subject, sections, study: undefined };
    });

    const subject = parsed[0].subject;
    if (!parsed.every((p) => p.subject === subject)) {
      throw new ManagerError('Token request must be single-subject: all root scopes must have the same subject.', IssueType.Forbidden);
    }

    const mergedSections = Array.from(new Set(parsed.flatMap((p) => p.sections)));
    return { subject, sections: mergedSections, study: parsed[0].study };
  }

  private parseRequestedScopePermissions(scope: string): ParsedPermission[] {
    const requested: ParsedPermission[] = [];
    for (const token of scope.split(/\s+/).map((value) => value.trim()).filter(Boolean)) {
      if (!token.toLowerCase().startsWith('organization/') && !token.toLowerCase().startsWith('patient/')) continue;
      const parsed = this.parsePermissionExpression(token, { allowLegacySectionList: false });
      const subject = parsed.filters.subject;
      if (subject) delete parsed.filters.subject;
      requested.push(parsed);
    }
    return requested;
  }

  /**
   * Resolves one study permission through the same clinical-creator binding
   * that DCR enriched with the registered client and operational actor DID.
   * The active claims-only Consent is encrypted in the tenant collection;
   * neither Group membership nor ResearchStudy party description grants it.
   */
  private async authorizeResearchStudyAccess(input: {
    tenantVaultId: string;
    actorDid: string;
    scope: string;
    studyReference: string;
    registeredDeviceProfile?: Record<string, any>;
  }): Promise<ResearchStudyConsentRecord> {
    const clientId = String(input.registeredDeviceProfile?.clientId || '').trim();
    if (!clientId) {
      throw new ManagerError('ResearchStudy SMART requires a DCR-registered client assertion.', IssueType.Forbidden);
    }
    const bindings = await this.vaultRepository.listContainersInSection<any>(
      input.tenantVaultId,
      getClinicalCreatorBindingsSectionId(),
    );
    const binding = (bindings || []).find((candidate: any): candidate is ClinicalCreatorBinding => (
      candidate?.kind === 'professional'
      && Array.isArray(candidate.dcrClientIds)
      && candidate.dcrClientIds.includes(clientId)
      && Array.isArray(candidate.actorDids)
      && candidate.actorDids.includes(input.actorDid)
      && Boolean(canonicalPractitionerRoleFromAuthor(String(candidate.authorIdentifier || '')))
    ));
    if (!binding) {
      throw new ManagerError('ResearchStudy SMART client is not DCR-bound to the requesting PractitionerRole.', IssueType.Forbidden);
    }
    const practitionerRoleReference = canonicalPractitionerRoleFromAuthor(binding.authorIdentifier);
    const collectionName = String(
      await this.tenantsCacheManager.getCollectionName?.(input.tenantVaultId) || '',
    ).trim();
    if (!collectionName) {
      throw new ManagerError('ResearchStudy SMART tenant storage is unavailable.', IssueType.NotFound);
    }
    const professionalIdentity = parseProfessionalDidIdentity(input.actorDid);
    if (!professionalIdentity
      || normalizeCodeSystemAndValue(professionalIdentity.role) !== normalizeCodeSystemAndValue(binding.role)
      || !(await hasActiveProfessionalIdentityAndLicense({
        tenantVaultId: input.tenantVaultId,
        employeeCollectionName: collectionName,
        identity: professionalIdentity,
        vaultRepository: this.vaultRepository,
        kmsService: this.kmsService,
      }))) {
      throw new ManagerError('ResearchStudy SMART requires the current Employee role and active applicable licence.', IssueType.Forbidden);
    }
    const documents = await this.vaultRepository.listContainersInSection<any>(
      collectionName,
      RESEARCH_STUDY_CONSENT_SECTION,
    );
    for (const document of documents || []) {
      try {
        const content = await this.kmsService.unprotectConfidentialData<unknown>(
          document,
          input.tenantVaultId,
        );
        const claims = readClaimsOnlyContent(content);
        if (!claims) continue;
        if (storedClaim(claims, ClaimConsent.status) !== ConsentStatuses.Active) continue;
        if (storedClaim(claims, ClaimConsent.decision) !== ConsentDecisions.Permit) continue;
        if (storedClaim(claims, ClaimConsent.sourceReference) !== input.studyReference) continue;
        if (storedClaim(claims, ClaimConsent.actorIdentifier) !== practitionerRoleReference) continue;
        if (normalizeCodeSystemAndValue(storedClaim(claims, ClaimConsent.actorRole))
          !== normalizeCodeSystemAndValue(binding.role)) continue;
        if (storedClaim(claims, ClaimConsent.purpose) !== HealthcareConsentPurposes.Research) continue;
        const action = storedClaim(claims, ClaimConsent.action);
        if (action !== input.scope || action !== buildResearchStudyAccessScope(input.studyReference)) continue;
        return { claims };
      } catch {
        continue;
      }
    }
    throw new ManagerError('No active ResearchStudy Consent matches this DCR-bound PractitionerRole.', IssueType.Forbidden);
  }

  /**
   * Authorizes one controller-owned import without pretending that the
   * controller is a PractitionerRole. The verified ICA VP proves the
   * ServiceControllerCredential, the tenant DID lists the same actor as a
   * current controller, and the requested scope grants only creation of
   * ResearchSubjects correlated to one existing ResearchStudy. Canonical ICA
   * credentials bind the tenant through schema.org `provider.identifier.value`
   * and bind the person through the stable `urn:multibase` carried by the
   * controller DID; historical `provider.taxID` and full-DID `sameAs` remain
   * accepted without weakening either equality check.
   */
  private async authorizeControllerResearchStudyImport(input: {
    tenantVaultId: string;
    tenantId: string;
    actorDid: string;
    scope: string;
    studyReference: string;
    vpToken?: string;
    accessProofMode: AccessProofResult['mode'];
  }): Promise<ResearchStudyConsentRecord> {
    if (input.accessProofMode !== 'vp_token' || !input.vpToken) {
      throw new ManagerError('ResearchStudy controller import requires a verified controller VP.', IssueType.Forbidden);
    }
    if (input.scope !== buildResearchStudyControllerImportScope(input.studyReference)) {
      throw new ManagerError('ResearchStudy controller import requires exact ResearchSubject create scope.', IssueType.Forbidden);
    }
    const credential = getServiceControllerCredentialFromVpToken(input.vpToken);
    const subject = credential?.credentialSubject as Record<string, any> | undefined;
    const owner = subject?.owner as Record<string, any> | undefined;
    const provider = subject?.provider as Record<string, any> | undefined;
    const providerIdentifier = provider?.identifier as Record<string, any> | undefined;
    const tenantCandidates = [subject?.id, provider?.taxID, providerIdentifier?.value]
      .map((value) => String(value || '').trim().toUpperCase())
      .filter(Boolean);
    const controllerIdentity = parseProfessionalDidIdentity(input.actorDid);
    const controllerReferences = new Set([
      input.actorDid,
      controllerIdentity?.stableActorIdentifier,
    ].map((value) => String(value || '').trim()).filter(Boolean));
    if (!credential
      || String(owner?.additionalType || '').trim() !== 'RESPRSN'
      || !controllerReferences.has(String(owner?.sameAs || '').trim())
      || !tenantCandidates.includes(String(input.tenantId).trim().toUpperCase())) {
      throw new ManagerError('ResearchStudy controller VP does not bind the current tenant controller.', IssueType.Forbidden);
    }
    const collectionName = String(
      await this.tenantsCacheManager.getCollectionName?.(input.tenantVaultId) || '',
    ).trim();
    const studyId = input.studyReference.slice('ResearchStudy/'.length);
    const document = collectionName
      ? await this.vaultRepository.get<any>(collectionName, studyId, RESEARCH_STUDY_SECTION)
      : undefined;
    const claims = document
      ? readClaimsOnlyContent(await this.kmsService.unprotectConfidentialData<unknown>(document, input.tenantVaultId))
      : undefined;
    if (!claims) {
      throw new ManagerError(`ResearchStudy not found or not claims-first: ${studyId}.`, IssueType.NotFound);
    }
    return { claims };
  }

  private normalizeAcrValues(acrValues?: string | string[]): string[] {
    if (!acrValues) return [];
    if (Array.isArray(acrValues)) {
      return acrValues.map((value) => value.trim()).filter(Boolean);
    }
    return acrValues
      .split(/\s+/)
      .map((value) => value.trim())
      .filter(Boolean);
  }

  private extractRequestedResourceTypes(scope: string): string[] {
    const resourceTypes = new Set<string>();
    for (const token of scope.split(/\s+/).map((value) => value.trim()).filter(Boolean)) {
      const [head] = token.split('?', 1);
      const target = head.split('/')[1] || '';
      const resourceType = target.split('.')[0]?.trim();
      if (resourceType) resourceTypes.add(resourceType);
    }
    return Array.from(resourceTypes);
  }

  private extractRequestedCapabilities(scope: string): string[] {
    return Array.from(new Set(
      scope
        .split(/\s+/)
        .map((value) => value.trim())
        .filter(Boolean)
        .map((value) => value.split('?', 1)[0]?.trim())
        .filter((value): value is string => Boolean(value))
        .filter((value) => value.toLowerCase().startsWith('organization/')),
    ));
  }

  private evaluateRequestedConsent(input: {
    rules: any[];
    subject: string;
    permittedSubjects?: readonly string[];
    actor: ReturnType<typeof parseActorFromSub>;
    purpose?: string;
    requestedPermissions: ParsedPermission[];
    jurisdiction: string;
    actorSubjectAliases?: ReadonlySet<string>;
    deviceProfessionalContact?: string;
  }): {
    allowed: boolean;
    missingSections: string[];
    missingResourceTypes: string[];
    applicableRules: any[];
  } {
    const missingSections: string[] = [];
    const missingResourceTypes: string[] = [];
    const applicableRules: any[] = [];
    const normalizedActorRole = input.actor.role?.trim()
      ? normalizeConsentActorRole(input.actor.role.trim(), input.actor.sub.includes(':family:') ? 'family' : 'professional')
      : undefined;
    const normalizedJurisdiction = String(input.jurisdiction || '').trim().toUpperCase();
    const actorEmail = input.actor.identifier && input.actor.identifier.includes('@')
      ? input.actor.identifier.toLowerCase()
      : undefined;

    const requestedPermissions = input.requestedPermissions.length > 0
      ? input.requestedPermissions
      : [this.parsePermissionExpression('organization/Composition.rs?section=*', { allowLegacySectionList: false })];

    for (const requestedPermission of requestedPermissions) {
      const candidates = (input.rules || [])
        .filter((rule) => {
          const ruleSubject = String(getClaimValue<string>(rule, ClaimConsent.subject) || '').trim();
          return input.subject === '*' ? Boolean(ruleSubject && ruleSubject !== '*')
            : (input.permittedSubjects ?? [input.subject]).includes(ruleSubject);
        })
        .filter((rule) => this.isRuleTimeActive(rule))
        .filter((rule) => this.matchesRulePurpose(rule, input.purpose))
        .filter((rule) => this.matchesRuleRole(rule, normalizedActorRole, actorEmail))
        .filter((rule) => {
          const ruleSubject = getClaimValue<string>(rule, ClaimConsent.subject);
          const aliasedSubject = input.subject !== '*' && ruleSubject !== input.subject ? ruleSubject : undefined;
          return this.matchesRulePermission(rule, requestedPermission, aliasedSubject);
        })
        .map((rule) => {
          const match = this.resolveRuleMatchKind(
            rule,
            input.actor,
            actorEmail,
            normalizedJurisdiction,
            input.actorSubjectAliases,
            input.deviceProfessionalContact,
          );
          if (!match) return undefined;
          return {
            rule,
            precedence: this.resolvePrecedence(rule, match),
          };
        })
        .filter((value): value is { rule: any; precedence: number } => Boolean(value))
        .sort((a, b) => a.precedence - b.precedence);

      const winner = candidates[0];
      if (!winner || String(getClaimValue<string>(winner.rule, 'Consent.decision') || '').trim() !== 'permit') {
        const requestedSections = requestedPermission.filters.section || [];
        if (requestedPermission.resourceType === 'Composition' && requestedSections.length > 0 && !requestedSections.includes('*')) {
          missingSections.push(...requestedSections);
        } else {
          missingResourceTypes.push(requestedPermission.resourceType);
        }
      } else {
        applicableRules.push(winner.rule);
      }
    }

    return {
      allowed: missingSections.length === 0 && missingResourceTypes.length === 0,
      missingSections: Array.from(new Set(missingSections)),
      missingResourceTypes: Array.from(new Set(missingResourceTypes)),
      applicableRules,
    };
  }

  private async getSubjectSpecificResearchRules(tenantVaultId: string): Promise<any[]> {
    const sectionPrefix = `${getEnvSectionId(`${SUBJECT_SECTION_INDIVIDUAL}_rules`)}_`;
    const sectionIds = (await this.vaultRepository.getAllSections(tenantVaultId))
      .filter((sectionId) => String(sectionId || '').startsWith(sectionPrefix));
    const rulesBySection = await Promise.all(sectionIds.map((sectionId) =>
      this.vaultRepository.getContainersInSection<any>(tenantVaultId, sectionId)));
    return rulesBySection.flat();
  }

  private resolveEarliestPeriodEnd(rules: any[]): number | undefined {
    const periodEnds = rules
      .map((rule) => String(getClaimValue<string>(rule, 'Consent.period-end') || '').trim())
      .filter(Boolean)
      .map((value) => Date.parse(value))
      .filter((value) => !Number.isNaN(value));
    return periodEnds.length > 0 ? Math.min(...periodEnds) : undefined;
  }

  private isRuleTimeActive(rule: any): boolean {
    if (String(getClaimValue<string>(rule, ClaimConsent.status) || '').trim() !== ConsentStatuses.Active) {
      return false;
    }
    const now = Date.now();
    const start = String(getClaimValue<string>(rule, 'Consent.period-start') || '').trim();
    const end = String(getClaimValue<string>(rule, 'Consent.period-end') || '').trim();
    if (start && (Number.isNaN(Date.parse(start)) || Date.parse(start) > now)) return false;
    if (end && (Number.isNaN(Date.parse(end)) || Date.parse(end) <= now)) return false;
    return true;
  }

  private matchesRulePurpose(rule: any, purpose?: string): boolean {
    const rulePurpose = String(getClaimValue<string>(rule, 'Consent.purpose') || '').trim();
    if (!purpose || !rulePurpose) return true;
    return rulePurpose === purpose;
  }

  private matchesRuleRole(rule: any, normalizedActorRole?: string, actorEmail?: string): boolean {
    const ruleRole = String(getClaimValue<string>(rule, 'Consent.actor-role') || '').trim();
    if (!ruleRole) return !normalizedActorRole || !!actorEmail;
    const normalizedRuleRoles = expandConsentActorRoles(ruleRole, normalizedActorRole?.startsWith('v3-rolecode|') ? 'family' : 'professional');
    if (normalizedRuleRoles.includes('*')) return Boolean(normalizedActorRole || actorEmail);
    if (!normalizedActorRole) return false;
    return normalizedRuleRoles.includes(normalizedActorRole);
  }

  private matchesRulePermission(rule: any, requestedPermission: ParsedPermission, aliasedRuleSubject?: string): boolean {
    const rawAction = String(getClaimValue<string>(rule, 'Consent.action') || '').trim();
    const parsedRulePermissions = this.parseStoredRulePermissions(rawAction);
    if (parsedRulePermissions.length === 0) {
      return requestedPermission.resourceType === 'Composition'
        && (!requestedPermission.filters.section || requestedPermission.filters.section.includes('*'));
    }

    return parsedRulePermissions.some((rulePermission) =>
      (!aliasedRuleSubject || !rulePermission.filters.subject || rulePermission.filters.subject.every(value => value === aliasedRuleSubject))
      && this.rulePermissionCoversRequest(rulePermission, requestedPermission));
  }

  private parseStoredRulePermissions(rawAction: string): ParsedPermission[] {
    const value = rawAction.trim();
    if (!value) return [];

    const tokens = this.isCanonicalPermissionExpression(value)
      ? value.split(/\s+/).map((part) => part.trim()).filter(Boolean)
      : [value];

    return tokens.map((token) => this.parsePermissionExpression(token, { allowLegacySectionList: true }));
  }

  private isCanonicalPermissionExpression(value: string): boolean {
    return /^(?:organization\/|patient\/)?[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z]+)(?:\?|$)/.test(value);
  }

  private parsePermissionExpression(
    value: string,
    options: Readonly<{ allowLegacySectionList: boolean }>,
  ): ParsedPermission {
    const raw = String(value || '').trim();
    if (!raw) {
      return {
        raw,
        capability: 'Composition.rs',
        resourceType: ResourceTypesFhirR4.Composition,
        operations: ['r', 's'],
        filters: {},
      };
    }

    if (options.allowLegacySectionList && !this.isCanonicalPermissionExpression(raw)) {
      const sections = raw
        .split(',')
        .map((item) => normalizeCodeSystemAndValue(item.trim()))
        .filter(Boolean);
      return {
        raw,
        capability: 'Composition.rs',
        resourceType: ResourceTypesFhirR4.Composition,
        operations: ['r', 's'],
        filters: sections.length > 0 ? { section: sections } : {},
      };
    }

    const withoutPrefix = raw.replace(/^(organization|patient)\//i, '');
    const [head, queryString = ''] = withoutPrefix.split('?', 2);
    const capability = head.trim();
    const resourceType = capability.split('.', 1)[0]?.trim() || capability;
    const operationToken = capability.includes('.') ? capability.split('.').at(-1) || '' : '';
    const operations = /^[cruds]+$/i.test(operationToken)
      ? Array.from(new Set(operationToken.toLowerCase().split('')))
      : [];
    const params = new URLSearchParams(queryString);
    const filters: Record<string, string[]> = {};
    for (const [key, rawValue] of params.entries()) {
      const values = String(rawValue || '')
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
        .map((item) => key === 'section' ? normalizeCodeSystemAndValue(item) : item);
      if (values.length > 0) filters[key] = values;
    }

    return {
      raw,
      capability,
      resourceType,
      operations,
      filters,
    };
  }

  private rulePermissionCoversRequest(rulePermission: ParsedPermission, requestedPermission: ParsedPermission): boolean {
    if (rulePermission.resourceType !== requestedPermission.resourceType) return false;
    if (rulePermission.operations.length === 0 || requestedPermission.operations.length === 0) return false;
    if (!requestedPermission.operations.every((operation) => rulePermission.operations.includes(operation))) return false;

    const requestedFilterKeys = Object.keys(requestedPermission.filters);
    for (const key of requestedFilterKeys) {
      const requestedValues = requestedPermission.filters[key] || [];
      if (requestedValues.length === 0) continue;
      if (requestedValues.includes('*')) continue;

      const normalizedRequestedValues = requestedValues.map((value) => key === 'section' ? normalizeCodeSystemAndValue(value) : value);
      const ruleValues = (rulePermission.filters[key] || []).map((value) => key === 'section' ? normalizeCodeSystemAndValue(value) : value);
      if (ruleValues.length === 0) return false;
      if (ruleValues.includes('*')) continue;
      if (!normalizedRequestedValues.every((value) => ruleValues.includes(value))) return false;
    }

    return true;
  }

  private resolveRuleMatchKind(
    rule: any,
    actor: ReturnType<typeof parseActorFromSub>,
    actorEmail: string | undefined,
    jurisdiction: string,
    actorSubjectAliases?: ReadonlySet<string>,
    deviceProfessionalContact?: string,
  ): 'direct' | 'organization' | 'jurisdiction' | undefined {
    const ruleActor = String(getClaimValue<string>(rule, 'Consent.actor-identifier') || '').trim();
    if (!ruleActor) return undefined;

    if (actorEmail && ruleActor.toLowerCase() === actorEmail) return 'direct';
    if (ruleActor === actor.sub) return 'direct';
    if (actorSubjectAliases?.has(ruleActor)) return 'direct';
    if (deviceProfessionalContact) {
      const target = parseConsentActorToken(ruleActor);
      if (target?.kind === 'phone' || target?.kind === 'email') {
        try {
          if (buildStableActorIdentifier({ contactKind: target.kind, contact: ruleActor }) === deviceProfessionalContact) return 'direct';
        } catch {
          // An invalid stored contact does not match the registered professional.
        }
      }
    }

    if (ruleActor.startsWith('did:web:')) {
      // Descendant DIDs name distinct actors or services, not the organization itself.
      if (actor.organization && ruleActor === actor.organization) return 'organization';
    }

    const normalizedRuleJurisdiction = this.normalizeJurisdictionRuleActor(ruleActor);
    if (normalizedRuleJurisdiction && jurisdictionGrantCovers(normalizedRuleJurisdiction, jurisdiction)) {
      return 'jurisdiction';
    }

    return undefined;
  }

  private normalizeJurisdictionRuleActor(ruleActor: string): string | undefined {
    const direct = String(ruleActor || '').trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(direct) && isIso3166CountryCode(direct)) return direct;
    if (/^[A-Z]{2}-[A-Z0-9]{1,3}$/.test(direct)
      && isIso3166SubdivisionForCountry(direct, direct.slice(0, 2))) return direct;
    const isoStd = direct.match(/^URN:ISO:STD:ISO:3166\|([A-Z]{2})$/);
    if (isoStd && isIso3166CountryCode(isoStd[1])) return isoStd[1];
    const country = direct.match(/^URN:ISO:3166:([A-Z]{2})$/);
    if (country && isIso3166CountryCode(country[1])) return country[1];
    const subdivision = direct.match(/^URN:ISO:3166-2:([A-Z]{2}-[A-Z0-9]{1,3})$/);
    if (subdivision && isIso3166SubdivisionForCountry(subdivision[1], subdivision[1].slice(0, 2))) {
      return subdivision[1];
    }
    return undefined;
  }

  private resolvePrecedence(rule: any, matchKind: 'direct' | 'organization' | 'jurisdiction'): number {
    const decision = String(getClaimValue<string>(rule, 'Consent.decision') || '').trim();
    if (matchKind === 'direct') return decision === 'deny' ? 10 : 11;
    if (matchKind === 'organization') return decision === 'deny' ? 20 : 21;
    return decision === 'deny' ? 30 : 31;
  }
}

function storedClaim(claims: FlatClaims, name: string): string | undefined {
  const values = claims[name];
  return values?.length === 1 ? values[0] : undefined;
}
