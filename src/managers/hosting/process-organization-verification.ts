import {isLocalDemoSecurityModeForConfiguration} from '../../security/runtime-security-policy';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';
import { v4 as uuidv4 } from 'uuid';
import type { BundleEntry } from 'sos-data-utils-ts/bundle-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { DidCommDecodedMetadata, IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import type { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { SchemaOrgOfferClaim, SchemaOrgOrderClaim, SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { getBundleResponseTypeForAction } from '../../utils/bundle';
import { normalizeContextualizedClaims } from '../../utils/claims';
import { validateNewOrganizationClaims } from '../../utils/claims-validator';
import { determineResourceId } from '../../utils/resource';
import { getTenantVaultId, isValidTenantAlternateName, resolveOrganizationRouteJurisdiction } from '../../utils/tenant';
import { createOrganizationUrn } from '../../utils/urn';
import { issueActivationCodeFromPool } from '../../utils/license-issuance';
import { getPersonOccupationClaim } from '../../utils/occupation';
import { normalizeIndexedEmail } from '../../utils/indexed-contact';
import {
  HOST_TRANSACTION_REQUIRED_INPUT_CLAIMS,
  HOST_TRANSACTION_REQUIRED_OUTPUT_CLAIMS,
} from './hosting-claim-contracts';
import type { VerifiableCredentialV2 } from 'antifraud-data-utils-ts/credential-contracts';
import type { TestNetworkAdmissionVerificationResult } from './organization-test-network-credential';
import type { DonationPilotApproval, NewOfferAdmission } from './new-offer-admission';
import type { IcaAdmissionRequest } from './ica-admission-client';
import type { PostalActivationCodeBinding } from 'sos-data-utils-ts/postal-activation-binding';
import { buildStableActorIdentifier } from 'antifraud-data-utils-ts/organization-identity';
import { resolveLedgerOrganizationId } from '../../utils/ledger-organization-registration-helpers';
import {
  buildIssuedRoleLicenseLedgerIdentity,
  ensureIssuedRoleLicenseOnLedger,
} from '../../utils/ledger-role-license';

type LegalOrganizationVerificationTransactionResource = Readonly<{
  meta?: { claims?: ClaimsRecord };
  controller?: Record<string, unknown>;
  organization?: Record<string, unknown>;
  legalRepresentativePayload?: Record<string, unknown>;
  legalRepresentative?: Record<string, unknown>;
  verification?: Record<string, unknown>;
  organizationTestNetworkCredential?: VerifiableCredentialV2;
  testNetworkCredentials?: readonly VerifiableCredentialV2[];
}>;

type LegalOrganizationVerificationTransactionEntry = Readonly<{
  type?: string;
  /** @deprecated Accept only for callers that predate resource-scoped claims. */
  meta?: {
    claims?: ClaimsRecord;
  };
  resource?: LegalOrganizationVerificationTransactionResource;
}>;

type LegalOrganizationVerificationTransactionNextStep = Readonly<{
  action: 'Order/_batch';
  acceptedOffer: {
    identifier?: string;
    identifierClaim: typeof SchemaOrgOrderClaim.AcceptedOfferIdentifier;
  };
}>;

type LegalOrganizationVerificationTransactionResponseResource = Readonly<{
  meta: { claims: ClaimsRecord };
  icaResponse?: unknown;
  verificationResponse?: unknown;
  next?: LegalOrganizationVerificationTransactionNextStep;
}>;

type LegalOrganizationIssueResponseResource = Readonly<{
  meta: { claims: ClaimsRecord };
  icaResponse: unknown;
}>;

/** Queued provenance set only by the HTTP boundary after verifying the bearer and signing key. */
export type OrganizationAdmissionTransport = Readonly<{ actorDid: string; controllerKeyThumbprint: string }>;

export const ORGANIZATION_VERIFICATION_TRANSACTION_RESPONSE_TYPE = 'Organization-verification-transaction-response-v1.0';
export const ORGANIZATION_VERIFICATION_TRANSACTION_REQUEST_TYPE = 'Organization-verification-transaction-request-v1.0';
export const ORGANIZATION_VERIFICATION_TRANSACTION_NEXT_ACTION = 'Order/_batch';
export const ORGANIZATION_ISSUE_RESPONSE_TYPE = 'Organization-issue-response-v1.0';

type VerificationDeps = Readonly<{
  job: JobRequest;
  issuerDid: string;
  config: { sectorsAllowed: GatewaySector[]; namespace: string; securityMode?: string; networkMode?: string; nodeEnv?: string };
  normalizeClaims: (claims: ClaimsRecord) => ClaimsRecord;
  createPendingTenantRegistrationFromClaims: (input: {
    claims: ClaimsRecord;
    environment?: string;
    jobMeta?: DidCommDecodedMetadata;
    fallbackAlternateName?: string;
    primaryDid?: string;
    registrationControllerDid?: string;
    postalActivationCodeBinding?: PostalActivationCodeBinding;
    donationPilotApproval?: DonationPilotApproval;
  }) => Promise<ClaimsRecord>;
  createOrganizationIssueClaimsFromClaims: (input: {
    claims: ClaimsRecord;
    environment?: string;
    fallbackAlternateName?: string;
    bearerPayload?: Record<string, any>;
  }) => Promise<ClaimsRecord>;
  forwardOrganizationVerificationTransactionToIca: (input: {
    job: JobRequest;
    entry: LegalOrganizationVerificationTransactionEntry;
    claims: ClaimsRecord;
    resource: LegalOrganizationVerificationTransactionResource;
    requestedSector: string;
    resourceType: string;
  }) => Promise<any>;
  extractCredentialResourcesFromIcaPayload: (icaResponse: unknown) => Array<Record<string, unknown>>;
  verifyTestNetworkAdmissionCredential?: (input: {
    credential: VerifiableCredentialV2;
    claims: ClaimsRecord;
    resource: LegalOrganizationVerificationTransactionResource;
  }) => Promise<TestNetworkAdmissionVerificationResult>;
  authorizeNewOffer?: (input: NewOfferAdmission) => Promise<DonationPilotApproval | void>;
  verifyIcaAdmission?: (input: IcaAdmissionRequest) => Promise<unknown | undefined>;
  reregisterExistingLegacyRepresentativeController?: (input: {
    claims: ClaimsRecord;
    credentials: Array<Record<string, unknown>>;
    environment?: string;
    jobMeta?: DidCommDecodedMetadata;
  }) => Promise<ClaimsRecord | undefined>;
  persistExistingTenantControllerBinding?: (input: {
    claims: ClaimsRecord;
    controller?: Record<string, unknown>;
    controllerCredential?: Record<string, unknown>;
    verifiedSignerKid?: string;
    transactionId?: string;
  }) => Promise<void>;
}>;

async function verifyLocalOrganizationAdmission(input: {
  deps: VerificationDeps;
  resource: LegalOrganizationVerificationTransactionResource;
  sector: string;
  claims: ClaimsRecord;
  controllerDid?: string;
}) {
  const { deps, resource, sector, claims, controllerDid } = input;
  const provenance = (deps.job as JobRequest & { organizationAdmissionTransport?: OrganizationAdmissionTransport }).organizationAdmissionTransport;
  if (!controllerDid || provenance?.actorDid !== controllerDid || !provenance.controllerKeyThumbprint
    || resource.controller?.did !== controllerDid) {
    throw new ManagerError('Local Network admission requires a verified controller.', IssueType.Security);
  }
  const proposal = resource.verification?.applicationProof;
  if (!proposal || typeof proposal !== 'object' || Array.isArray(proposal)) {
    throw new ManagerError('Local Network admission requires a signed application reference.', IssueType.Security);
  }
  const { applicationId, pdfSha256 } = proposal as Record<string, unknown>;
  if (typeof applicationId !== 'string' || !/^[a-zA-Z0-9._:-]{1,200}$/.test(applicationId)
    || typeof pdfSha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(pdfSha256)) {
    throw new ManagerError('Local Network admission requires a valid application reference.', IssueType.Security);
  }
  if (!deps.verifyIcaAdmission || !deps.authorizeNewOffer) {
    throw new ManagerError('Local Network admission requires ICA and host approval.', IssueType.NotSupported);
  }
  const applicationProof = { applicationId, pdfSha256 };
  const { controllerKeyThumbprint } = provenance;
  const evidence = await deps.verifyIcaAdmission({
    hostDid: deps.issuerDid, network: 'local-network', sector, controllerDid, controllerKeyThumbprint, claims, applicationProof,
  });
  if (!evidence) throw new ManagerError('Verified ICA admission evidence is required.', IssueType.Security);
  return { applicationProof, controllerKeyThumbprint, evidence };
}

export async function processOrganizationVerificationTransaction(
  deps: VerificationDeps,
): Promise<IDecodedDidcommPayload> {
  /**
   * Contract for first-time legal-organization onboarding:
   * - `_transaction` must return the canonical commercial Offer in
   *   `resource.meta.claims['org.schema.Offer.identifier']`
   * - the same value is mirrored in `resource.next.acceptedOffer.identifier`
   *   only as a workflow hint for `Order/_batch`
   * - follow-up commercial confirmation is mandatory and consumes
   *   `Order.acceptedOffer.identifier`
   *
   * Existing-tenant controller reissue is intentionally not handled here.
   * That contract belongs to `_issue`, which reuses the tenant and controller
   * seat without creating a new commercial Offer.
   */
  const entry = (deps.job.content?.body?.data?.[0] || {}) as LegalOrganizationVerificationTransactionEntry;
  const resource = (entry.resource || {}) as LegalOrganizationVerificationTransactionResource;
  const submittedClaims = resource.meta?.claims || {};
  const claims = normalizeContextualizedClaims(submittedClaims);
  const requestedSector = String(claims[SchemaOrgServiceClaim.Category] || '').trim();
  const resourceType = String(resource.verification?.resourceType || 'contract').trim() || 'contract';
  const hostNetwork = String(deps.job.sector || '').trim().toLowerCase();
  const runtimeNetwork = String(deps.config.networkMode || '').trim().toLowerCase();
  if (!requestedSector) {
    throw new ManagerError(`Missing required claim: '${HOST_TRANSACTION_REQUIRED_INPUT_CLAIMS[1]}'`, IssueType.Required);
  }

  const testNetworkAdmissionCredential = resource.organizationTestNetworkCredential;
  const sharedTestNetworkRoute = hostNetwork === 'test-network' && runtimeNetwork === 'test-network';
  const inMemoryTestNetworkSimulation = hostNetwork === 'test'
    && runtimeNetwork === 'test'
    && isLocalDemoSecurityModeForConfiguration(deps.config);
  if (testNetworkAdmissionCredential && !sharedTestNetworkRoute && !inMemoryTestNetworkSimulation) {
    throw new ManagerError(
      'Test Network admission VC is accepted only by Test Network or its explicit in-memory demo simulation.',
      IssueType.Security,
    );
  }
  if (testNetworkAdmissionCredential && resourceType !== 'contract') {
    throw new ManagerError('Test Network admission VC requires the canonical contract resource type.', IssueType.Security);
  }
  if (testNetworkAdmissionCredential && !deps.verifyTestNetworkAdmissionCredential) {
    throw new ManagerError('Host authorization verification is not configured.', IssueType.NotSupported);
  }
  const requestedLocalProof = resource.verification?.applicationProof !== undefined;
  if ((requestedLocalProof || (runtimeNetwork === 'local-network' && deps.verifyIcaAdmission))
    && (hostNetwork !== 'local-network' || runtimeNetwork !== 'local-network' || resourceType !== 'contract')) {
    throw new ManagerError('Local Network admission requires its own contract route and runtime.', IssueType.Security);
  }

  const registrationControllerDid = String(deps.job.content?.iss || '').trim() || undefined;
  const localAdmission = runtimeNetwork === 'local-network' && (requestedLocalProof || deps.verifyIcaAdmission)
    ? await verifyLocalOrganizationAdmission({ deps, resource, sector: requestedSector, claims, controllerDid: registrationControllerDid })
    : undefined;
  const verificationResponse = localAdmission
    ? { mode: 'ica-local-network' }
    : testNetworkAdmissionCredential
    ? await deps.verifyTestNetworkAdmissionCredential!({ credential: testNetworkAdmissionCredential, claims, resource })
    : await deps.forwardOrganizationVerificationTransactionToIca({
        job: deps.job,
        entry,
        // ICA verifies the caller's JWS over the byte-equivalent submitted
        // resource. Normalization is for host-side validation/persistence and
        // must not rewrite the signed verification payload in transit.
        claims: submittedClaims,
        resource,
        requestedSector,
        resourceType,
      });
  const vc = localAdmission ? [] : testNetworkAdmissionCredential
    ? [...(verificationResponse as TestNetworkAdmissionVerificationResult).credentials] as unknown as Array<Record<string, unknown>>
    : deps.extractCredentialResourcesFromIcaPayload(verificationResponse);
  const requestedPrimaryDid = typeof resource.organization?.did === 'string'
    ? resource.organization.did.trim()
    : '';
  if (requestedPrimaryDid && !/^did:[a-z0-9]+:.+$/i.test(requestedPrimaryDid)) {
    throw new ManagerError('Organization verification organization.did must be a valid DID.', IssueType.Value);
  }
  const environment = hostNetwork || runtimeNetwork || undefined;
  const reRegisteredClaims = localAdmission ? undefined : await deps.reregisterExistingLegacyRepresentativeController?.({
    claims,
    credentials: vc,
    environment,
    jobMeta: deps.job.content?.meta,
  });
  let donationPilotApproval: DonationPilotApproval | void = undefined;
  if (!reRegisteredClaims && deps.authorizeNewOffer) {
    const applicationProof = localAdmission?.applicationProof ?? (testNetworkAdmissionCredential
      ? (verificationResponse as TestNetworkAdmissionVerificationResult).applicationProof
      : undefined);
    const icaEvidence = localAdmission?.evidence ?? (testNetworkAdmissionCredential && await deps.verifyIcaAdmission?.({
      hostDid: deps.issuerDid,
      network: environment,
      sector: requestedSector,
      controllerDid: registrationControllerDid,
      claims,
      applicationProof,
    }));
    donationPilotApproval = await deps.authorizeNewOffer({
      hostDid: deps.issuerDid,
      network: environment,
      sector: requestedSector,
      organizationDid: requestedPrimaryDid || undefined,
      controllerDid: registrationControllerDid,
      ...(localAdmission ? { controllerKeyThumbprint: localAdmission.controllerKeyThumbprint } : {}),
      claims,
      applicationProof,
      evidence: icaEvidence || verificationResponse,
      evidenceSource: icaEvidence || !testNetworkAdmissionCredential ? 'ica' : 'host',
      credentials: vc,
    });
  }
  const processedClaims = reRegisteredClaims || await deps.createPendingTenantRegistrationFromClaims({
    claims,
    environment,
    jobMeta: deps.job.content?.meta,
    fallbackAlternateName: deps.job.tenantId,
    primaryDid: requestedPrimaryDid || undefined,
    registrationControllerDid,
    ...(donationPilotApproval ? { donationPilotApproval } : {}),
  });

  return {
    jti: uuidv4(),
    type: 'hosting-response',
    thid: deps.job.content?.thid as string,
    iss: deps.issuerDid,
    aud: deps.job.content?.iss as string,
    body: {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: getBundleResponseTypeForAction(deps.job.action),
      total: 1,
      data: [{
        type: ORGANIZATION_VERIFICATION_TRANSACTION_RESPONSE_TYPE,
        ...(vc.length > 0 ? { vc } : {}),
        resource: buildOrganizationVerificationTransactionResponseResource(
          verificationResponse,
          processedClaims,
          localAdmission || testNetworkAdmissionCredential ? 'host' : 'ica',
          !reRegisteredClaims,
        ),
        response: { status: String(HttpStatusCodes.Ok) },
      }],
    },
  };
}

export async function processOrganizationIssue(
  deps: VerificationDeps,
): Promise<IDecodedDidcommPayload> {
  /**
   * Contract for existing-tenant legal-organization reissue:
   * - `_issue` may re-emit controller activation material for the already
   *   existing tenant
   * - `_issue` must not mint a new commercial Offer when seats and order terms
   *   stay unchanged
   * - callers must therefore not expect
   *   `resource.meta.claims['org.schema.Offer.identifier']` nor a `resource.next`
   *   commercial step in this response
   */
  const entry = (deps.job.content?.body?.data?.[0] || {}) as LegalOrganizationVerificationTransactionEntry;
  const resource = (entry.resource || {}) as LegalOrganizationVerificationTransactionResource;
  const submittedClaims = resource.meta?.claims || {};
  const claims = normalizeContextualizedClaims(submittedClaims);
  const requestedSector = String(claims[SchemaOrgServiceClaim.Category] || '').trim();
  const resourceType = String(resource.verification?.resourceType || 'contract').trim() || 'contract';
  if (!requestedSector) {
    throw new ManagerError(`Missing required claim: '${SchemaOrgServiceClaim.Category}'`, IssueType.Required);
  }

  const icaResponse = await deps.forwardOrganizationVerificationTransactionToIca({
    job: deps.job,
    entry,
    claims: submittedClaims,
    resource,
    requestedSector,
    resourceType,
  });
  const vc = deps.extractCredentialResourcesFromIcaPayload(icaResponse);
  const processedClaims = await deps.createOrganizationIssueClaimsFromClaims({
    claims,
    environment: resourceType,
    fallbackAlternateName: deps.job.tenantId,
    bearerPayload: (deps.job.content as any)?.meta?.bearer?.jwt?.payload,
  });
  await deps.persistExistingTenantControllerBinding?.({
    claims: processedClaims,
    controller: resource.controller,
    controllerCredential: vc.find((credential) => {
      const types = Array.isArray(credential.type) ? credential.type : [credential.type];
      return types.includes('ServiceControllerCredential')
        || types.includes('OrganizationControllerCredential');
    }),
    verifiedSignerKid: deps.job.content?.meta?.jws?.protected?.kid as string | undefined,
    transactionId: deps.job.content?.thid as string | undefined,
  });

  return {
    jti: uuidv4(),
    type: 'hosting-response',
    thid: deps.job.content?.thid as string,
    iss: deps.issuerDid,
    aud: deps.job.content?.iss as string,
    body: {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: getBundleResponseTypeForAction(deps.job.action),
      total: 1,
      data: [{
        type: ORGANIZATION_ISSUE_RESPONSE_TYPE,
        ...(vc.length > 0 ? { vc } : {}),
        resource: buildOrganizationIssueResponseResource(icaResponse, processedClaims),
        response: { status: String(HttpStatusCodes.Ok) },
      }],
    },
  };
}

export function buildOrganizationVerificationTransactionResponseResource(
  verificationResponse: unknown,
  processedClaims: ClaimsRecord,
  source: 'ica' | 'host' = 'ica',
  includeNext = true,
): LegalOrganizationVerificationTransactionResponseResource {
  const offerId = String(processedClaims[HOST_TRANSACTION_REQUIRED_OUTPUT_CLAIMS[0]] || '').trim() || undefined;
  const hostVerification = source === 'host' && verificationResponse && typeof verificationResponse === 'object'
    ? Object.fromEntries(Object.entries(verificationResponse as Record<string, unknown>)
      .filter(([key]) => key !== 'credentials' && key !== 'applicationProof'))
    : verificationResponse;
  return {
    meta: { claims: processedClaims },
    ...(source === 'ica' ? { icaResponse: verificationResponse } : { verificationResponse: hostVerification }),
    ...(includeNext ? { next: {
      action: ORGANIZATION_VERIFICATION_TRANSACTION_NEXT_ACTION,
      acceptedOffer: {
        ...(offerId ? { identifier: offerId } : {}),
        identifierClaim: SchemaOrgOrderClaim.AcceptedOfferIdentifier,
      },
    } } : {}),
  };
}

export function buildOrganizationIssueResponseResource(
  icaResponse: unknown,
  processedClaims: ClaimsRecord,
): LegalOrganizationIssueResponseResource {
  return { meta: { claims: processedClaims }, icaResponse };
}

type IssueClaimsDeps = Readonly<{
  claims: ClaimsRecord;
  environment?: string;
  fallbackAlternateName?: string;
  bearerPayload?: Record<string, any>;
  config: { namespace: string; sectorsAllowed: GatewaySector[]; securityMode?: string;networkMode?: string;nodeEnv?: string };
  vaultRepository: {
    vaultExists(id: string): Promise<boolean>;
    getContainersInSection(vaultId: string, sectionId: string): Promise<any[]>;
  };
  kmsService: {
    unprotectConfidentialData?<T = any>(doc: ConfidentialStorageDoc, entityId: string): Promise<T>;
  };
  getEnvSectionId: (section: string) => string;
  applyLegalOrganizationIdentityCompatibility: (claims: ClaimsRecord) => ClaimsRecord;
  extractResources: (claims: ClaimsRecord, environment?: string) => { organization: any; service: any };
  handleServiceAttachment: (service: any) => Promise<any>;
  getCurrentUrnNetwork: () => string;
}>;

export async function createOrganizationIssueClaims(
  deps: IssueClaimsDeps,
): Promise<ClaimsRecord> {
  const normalizedClaims = deps.applyLegalOrganizationIdentityCompatibility(deps.claims);
  const alternateName = String(
    normalizedClaims[SchemaOrgOrganizationClaim.AlternateName]
    || deps.fallbackAlternateName
    || '',
  ).trim();
  const enrichedClaims: ClaimsRecord = {
    ...normalizedClaims,
    ...(alternateName ? { [SchemaOrgOrganizationClaim.AlternateName]: alternateName } : {}),
  };
  validateNewOrganizationClaims(enrichedClaims);

  if (!alternateName) {
    throw new ManagerError(`Missing required claim: '${SchemaOrgOrganizationClaim.AlternateName}'`, IssueType.Required);
  }
  if (!isValidTenantAlternateName(alternateName)) {
    throw new ManagerError(`Invalid alternateName format: '${alternateName}'`, IssueType.Value);
  }

  const requestedSector = enrichedClaims[SchemaOrgServiceClaim.Category] as GatewaySector;
  if (!requestedSector) {
    throw new ManagerError(`Missing required claim for existing tenant: '${SchemaOrgServiceClaim.Category}'`, IssueType.Required);
  }
  if (requestedSector === 'system') {
    throw new ManagerError("The 'system' sector is a reserved keyword and cannot be used by tenants.", IssueType.Forbidden);
  }
  if (!deps.config.sectorsAllowed.includes(requestedSector)) {
    throw new ManagerError(`The requested sector '${requestedSector}' is not supported by this gateway.`, IssueType.Value);
  }

  const vaultId = getTenantVaultId(requestedSector, alternateName);
  if (!await deps.vaultRepository.vaultExists(vaultId)) {
    throw new ManagerError(`Tenant not found for Organization/_issue: '${vaultId}'`, IssueType.NotFound);
  }

  const controllerIdentity = await resolveOrganizationIssueControllerIdentity({
    claims: enrichedClaims,
    bearerPayload: deps.bearerPayload,
    tenantVaultId: vaultId,
    securityMode: deps.config.securityMode,
    networkMode:deps.config.networkMode,
    nodeEnv:deps.config.nodeEnv,
    findStoredControllerRoleByEmail: async (tenantVaultId, email) => findStoredControllerRoleByEmail({
      tenantVaultId,
      email,
      vaultRepository: deps.vaultRepository,
      kmsService: deps.kmsService,
      getEnvSectionId: deps.getEnvSectionId,
    }),
  });
  const claimsForValidation: ClaimsRecord = {
    ...enrichedClaims,
    ...(controllerIdentity.email && !enrichedClaims[SchemaOrgPersonClaim.Email]
      ? { [SchemaOrgPersonClaim.Email]: controllerIdentity.email }
      : {}),
    ...(controllerIdentity.role && !getPersonOccupationClaim(enrichedClaims as Record<string, any> | undefined)
      ? { [SchemaOrgPersonClaim.HasOccupation]: controllerIdentity.role }
      : {}),
  };
  validateNewOrganizationClaims(claimsForValidation);

  const { organization, service } = deps.extractResources(claimsForValidation, deps.environment);
  const processedService = await deps.handleServiceAttachment(service);
  let processedClaims: ClaimsRecord = { ...claimsForValidation, ...(processedService?.meta?.claims || {}) };

  const jurisdiction = resolveOrganizationRouteJurisdiction(processedClaims);
  const isIndividualOrg = !!processedClaims['org.schema.Organization.owner.telephone'];
  if (!processedClaims[SchemaOrgOrganizationClaim.IdentifierReference]) {
    if (!isIndividualOrg) {
      (processedClaims as any)[SchemaOrgOrganizationClaim.IdentifierReference] = createOrganizationUrn({
        namespace: deps.config.namespace,
        network: deps.getCurrentUrnNetwork(),
        jurisdiction,
        sector: requestedSector,
        idType: processedClaims[SchemaOrgOrganizationClaim.IdentifierType] as string,
        idValue: processedClaims[SchemaOrgOrganizationClaim.IdentifierValue] as string,
      });
    } else {
      (processedClaims as any)[SchemaOrgOrganizationClaim.IdentifierReference] = alternateName || determineResourceId(organization.id, deps.environment);
    }
  }

  const { email: legalRepEmail, role: legalRepRole } = await resolveOrganizationIssueControllerIdentity({
    claims: processedClaims,
    bearerPayload: deps.bearerPayload,
    tenantVaultId: vaultId,
    securityMode: deps.config.securityMode,
    networkMode:deps.config.networkMode,
    nodeEnv:deps.config.nodeEnv,
    findStoredControllerRoleByEmail: async (tenantVaultId, email) => findStoredControllerRoleByEmail({
      tenantVaultId,
      email,
      vaultRepository: deps.vaultRepository,
      kmsService: deps.kmsService,
      getEnvSectionId: deps.getEnvSectionId,
    }),
  });
  if (!legalRepEmail) {
    throw new ManagerError(`Missing required claim for Organization/_issue: '${SchemaOrgPersonClaim.Email}'`, IssueType.Required);
  }
  if (!legalRepRole) {
    throw new ManagerError('Missing required controller occupation claim for Organization/_issue.', IssueType.Required);
  }

  try {
    // Controller authority is licensed as RESPRSN. The controller's ISCO-08
    // occupation remains a separate credential fact and never changes seats.
    const licensedRole = 'RESPRSN';
    const organizationOfficialId = resolveLedgerOrganizationId(processedClaims);
    const stableActorIdentifier = buildStableActorIdentifier({ contactKind: 'email', contact: legalRepEmail });
    const ledgerIdentity = buildIssuedRoleLicenseLedgerIdentity({
      organizationId: organizationOfficialId,
      jurisdiction,
      contactKind: 'email',
      contact: legalRepEmail,
      licensedRole,
    });
    const { activationCode } = await issueActivationCodeFromPool({
      vaultRepository: deps.vaultRepository as any,
      kmsService: deps.kmsService as any,
      tenantVaultId: vaultId,
      userClass: 'employee',
      type: 'mobile',
      email: legalRepEmail,
      role: licensedRole,
      ownerOrganizationId: organizationOfficialId,
      stableActorIdentifier,
      beforePersist: async () => ensureIssuedRoleLicenseOnLedger({
        identity: ledgerIdentity,
        sector: requestedSector,
      }).then(() => undefined),
    });
    (processedClaims as any)['org.schema.IndividualProduct.serialNumber'] = activationCode;
    (processedClaims as any)['org.schema.IndividualProduct.category'] = 'professional';
  } catch (error: any) {
    throw new ManagerError(
      `Unable to issue a controller activation code for existing tenant '${vaultId}': ${String(error?.message || error)}`,
      IssueType.Conflict,
    );
  }

  return processedClaims;
}

async function resolveOrganizationIssueControllerIdentity(input: {
  claims: ClaimsRecord;
  bearerPayload?: Record<string, any>;
  tenantVaultId: string;
  securityMode?: string;
  networkMode?:string;
  nodeEnv?:string;
  findStoredControllerRoleByEmail: (tenantVaultId: string, email: string | undefined) => Promise<string | undefined>;
}): Promise<{ email?: string; role?: string }> {
  const emailFromPayload = normalizeIndexedEmail(input.claims[SchemaOrgPersonClaim.Email]) as string | undefined;
  const emailFromBearer = normalizeIndexedEmail(
    (input.bearerPayload?.email as string | undefined)
    || (input.bearerPayload?.upn as string | undefined)
    || (input.bearerPayload?.preferred_username as string | undefined),
  ) as string | undefined;
  const roleFromPayload = getPersonOccupationClaim(input.claims as Record<string, any> | undefined);
  const isDemoMode=isLocalDemoSecurityModeForConfiguration(input);

  const email = isDemoMode ? (emailFromPayload || emailFromBearer) : emailFromBearer;
  let role = roleFromPayload || await input.findStoredControllerRoleByEmail(input.tenantVaultId, email);
  if (isDemoMode && !role) {
    role = 'RESPRSN';
    console.log('[GW][demo] Organization/_issue controller role fallback applied', {
      tenantVaultId: input.tenantVaultId,
      email,
      role,
    });
  }
  if (isDemoMode) {
    console.log('[GW][demo] Organization/_issue controller identity resolved', {
      tenantVaultId: input.tenantVaultId,
      email,
      role,
      usedBearerEmail: email === emailFromBearer && !!emailFromBearer,
      usedPayloadEmail: email === emailFromPayload && !!emailFromPayload,
    });
  }
  return { email, role };
}

async function findStoredControllerRoleByEmail(input: {
  tenantVaultId: string;
  email: string | undefined;
  vaultRepository: {
    getContainersInSection(vaultId: string, sectionId: string): Promise<any[]>;
  };
  kmsService: {
    unprotectConfidentialData?<T = any>(doc: ConfidentialStorageDoc, entityId: string): Promise<T>;
  };
  getEnvSectionId: (section: string) => string;
}): Promise<string | undefined> {
  const normalizedEmail = normalizeIndexedEmail(input.email) as string | undefined;
  if (!normalizedEmail) return undefined;

  const employeeDocs = await input.vaultRepository.getContainersInSection(
    input.tenantVaultId,
    input.getEnvSectionId('employees'),
  ) as ConfidentialStorageDoc[];
  for (const employeeDoc of employeeDocs) {
    let claims = (employeeDoc?.content as any)?.claims as Record<string, any> | undefined;
    if (!claims && typeof input.kmsService.unprotectConfidentialData === 'function') {
      try {
        const unprotected = await input.kmsService.unprotectConfidentialData(employeeDoc, input.tenantVaultId);
        claims = (unprotected as any)?.claims as Record<string, any> | undefined;
      } catch {
        claims = claims || undefined;
      }
    }
    const storedEmail = normalizeIndexedEmail(claims?.[SchemaOrgPersonClaim.Email]) as string | undefined;
    if (!storedEmail || storedEmail !== normalizedEmail) continue;
    const storedRole = getPersonOccupationClaim(claims);
    if (storedRole) return storedRole;
  }
  return undefined;
}
