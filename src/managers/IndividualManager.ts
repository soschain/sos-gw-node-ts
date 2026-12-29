// src/managers/IndividualManager.ts
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
import { GatewayResponseEntryTypes } from 'sos-data-utils-ts/gateway-response-contract';
import { HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract';

import { v4 as uuidv4} from 'uuid';
import { BundleType, getBundleResponseTypeForAction } from '../utils/bundle';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { BundleJsonApi, BundleEntry, BundleEntryRequest, ErrorEntry } from 'sos-data-utils-ts/bundle-contract';
import { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { IssueLevel, IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { SchemaOrgOfferClaim, SchemaOrgOrganizationClaim, SchemaOrgPersonClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { EntityConfig } from '../gdc-backend-utils-node/models/entity';
import { initializeCustomerServices } from '../utils/services'; 
import { createOperationOutcome } from '../utils/outcome';
import { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { GatewayParameterData } from 'sos-data-utils-ts/gateway-parameter-contract'; // extends the owned scalar attribute contract
import { CredentialManager } from './CredentialManager';
import { parseTenantUrn } from '../utils/urn';
import { getTenantVaultId } from '../utils/tenant';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { determineResourceId } from '../utils/resource';
import { uuidToBytes } from '../utils/uuid';
import { encodeBase58btc } from 'antifraud-data-utils-ts/encoding';
import { getJurisdictionGroup } from '../utils/jurisdiction';
import { normalizePhoneNumber } from '../utils/phone-number';
import { parseIdentifierType } from '../utils/identifier-parser';
import { generateUrnHash } from '../utils/urn-hash';
import { IBlockchainAdapter } from '../adapters/IBlockchainAdapter';
import { IncludedResource } from 'sos-data-utils-ts/bundle-contract';
import { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { EntityLifecycleStatus, EntityType } from '../gdc-backend-utils-node/models/enums';
import { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { generateLicenseOffer } from '../utils/offer';
import { prepareStripeSandboxLicenseOffer } from '../utils/order-communication';
import { getEnvSectionId } from '../utils/section-env';
import { extractSearchFiltersFromEntry, extractSearchFiltersFromParametersResource } from '../utils/search-request';
import { getSubjectScopedSectionId } from '../utils/individual-sections';
import {
  LICENSE_CATEGORY_INDIVIDUAL,
  LICENSE_STATUS_AVAILABLE,
  LICENSE_STATUS_ISSUED,
  LICENSE_USER_CLASS_CUSTOMER,
  LICENSE_USER_CLASS_INDIVIDUAL,
  SUBJECT_SECTION_INDIVIDUAL,
} from '../constants/domain';
import type { ITenantsManager } from './ITenantsManager';
import type { IHostRuntime } from './IHostRuntime';
import { ClaimConsent } from 'fhir-data-utils-ts';
import { getClaimValue } from '../utils/claims';
import { buildSearchResponseEntries } from '../utils/didcomm-response';
import { canonicalizeBundleEntryMetadata } from '../utils/canonical-entry-metadata';


const INDIVIDUAL_SECTION = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
const DEVICE_LICENSE_SECTION = getEnvSectionId('device-licenses');

export class IndividualManager {
  private vaultRepository: IVaultRepository;
  private kmsService: IKmsService;
  private tenantsManager: Pick<ITenantsManager, 'getTenantIdentifierUrn' | 'getCollectionName'>;
  private credentialManager: CredentialManager;
  private blockchainAdapter: IBlockchainAdapter;
  private network: string;
  private hostRuntime: IHostRuntime;

  /**
   * Creates an individual manager with only the narrow tenant/host dependencies
   * needed for current flows.
   *
   * Why the tenant resolver is still present:
   * - current response envelopes still use the tenant URN as `iss`
   * - some offer persistence paths still need the tenant physical collection
   *   name until that storage concern is pushed down into infrastructure
   *
   * Security boundary:
   * - this manager must not receive broad tenant-registry/decryption capability
   * - the only tenant-facing capability exposed here is the minimal read-only
   *   runtime resolver contract
   */
  constructor(
    vaultRepository: IVaultRepository,
    kmsService: IKmsService,
    tenantsManager: Pick<ITenantsManager, 'getTenantIdentifierUrn' | 'getCollectionName'>,
    credentialManager: CredentialManager,
    blockchainAdapter: IBlockchainAdapter,
    network: string,
    hostRuntime: IHostRuntime,
  ) {
    this.vaultRepository = vaultRepository;
    this.kmsService = kmsService;
    this.tenantsManager = tenantsManager;
    this.credentialManager = credentialManager;
    this.blockchainAdapter = blockchainAdapter;
    this.network = network;
    this.hostRuntime = hostRuntime;
  }

  public async process(job: JobRequest, environment?: string): Promise<IDecodedDidcommPayload> {
    // console.log('[IndividualManager] Processing job:', JSON.stringify(job, null, 2));
    const responseEntries: (BundleEntry | ErrorEntry)[] = [];
    const entries = job.content?.body?.data ?? [];
    
    // The Manager is responsible for constructing the vaultId from the job's context
    const tenantVaultId = getTenantVaultId(job.sector!, job.tenantId!);

    const issuerUrn = await this.tenantsManager.getTenantIdentifierUrn(tenantVaultId);
    if (!issuerUrn) {
      throw new ManagerError(`Tenant with vaultId '${tenantVaultId}' could not be resolved.`, IssueType.NotFound);
    }
    
    /** A `_batch` implies claim aggregation to create a single individual. */
    switch(job.action) {
      case '_batch':
      case '_create':
        try {
          const resultEntry = await this.processCreationBatch(entries, tenantVaultId, issuerUrn, environment);
          responseEntries.push(resultEntry);
        } catch (error: any) {
          const errorEntry = this.handleError(error, 'Customer-creation-batch-v1.0', job.content?.body);
          responseEntries.push(errorEntry);
        }
        break;
      
      case '_discovery':
        const discoveryResults = await this.processDiscoveryBatch(entries, job.sector!, job.resourceType!);
        responseEntries.push(...discoveryResults);
        break;
      case '_search':
        try {
          const resultEntries = await this.processSubjectSearch(job, tenantVaultId);
          responseEntries.push(...resultEntries);
        } catch (error: any) {
          const errorEntry = this.handleError(error, GatewayResponseEntryTypes.SubjectSearch, job.content?.body);
          responseEntries.push(errorEntry);
        }
        break;

      default:
        throw new ManagerError(`Unsupported action '${job.action}' for IndividualManager.`, IssueType.NotSupported);
    }

    const responseBundle: BundleJsonApi = {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: getBundleResponseTypeForAction(job.action),
      total: responseEntries.length,
      data: responseEntries,
    };

    const result: IDecodedDidcommPayload = {
      jti: uuidv4(),
      thid: job.content?.thid as string,
      iss: issuerUrn,
      aud: job.content?.aud as string,
      exp: Math.floor(Date.now() / 1000) + 300,
      type: 'api+json',
      body: responseBundle,
    };
    return result;
  }

  private async processCreationBatch(
    entries: BundleEntryRequest[],
    tenantVaultId: string,
    tenantUrn: string,
    environment?: string,
  ): Promise<BundleEntry> {
    
    const parsedTenantUrn = parseTenantUrn(tenantUrn);
    if (!parsedTenantUrn) {
      throw new ManagerError(`Invalid tenant URN format: '${tenantUrn}'`, IssueType.Value);
    }
    const sector = parsedTenantUrn.sector as GatewaySector;
    const jurisdiction = parsedTenantUrn.jurisdiction;

    const aggregatedClaims = this._aggregateBatchClaims(entries);
    const { person, service } = this._extractResources(aggregatedClaims, environment);
    const internalId = person.id;
    const publicUuidUrn = person.meta.claims[SchemaOrgPersonClaim.Identifier] as string;

    const licenseOffer = await this.tryConsumeIndividualSeatOrOffer({
      tenantVaultId,
      tenantId: String((aggregatedClaims as any)[SchemaOrgOrganizationClaim.AlternateName] || this.extractTenantIdFromVaultId(tenantVaultId)),
      individualId: internalId,
      sector,
      jurisdiction,
    });
    if (licenseOffer) return licenseOffer;

    const parametersToIndex = this._buildIndexParameters(aggregatedClaims);
    const indexedAttributes = await this.kmsService.protectAttributesNameAndValue(parametersToIndex, tenantVaultId);

    const multibaseId = encodeBase58btc(uuidToBytes(internalId));
    const customerUrn = `${tenantUrn}:individual:multibase:${multibaseId}`;
    
    const individualConfig: EntityConfig = {
      id: internalId,
      type: EntityType.Person,
      status: EntityLifecycleStatus.Active,
      claims: aggregatedClaims,
      didDocument: {
        '@context': 'https://www.w3.org/ns/did/v1',
        id: customerUrn,
        service: [],
      },
      didConfig: { service: [] },
      meta: {
        lastUpdated: new Date().toISOString(),
      },
    };

    individualConfig.didDocument!.service = initializeCustomerServices(individualConfig, sector);
    individualConfig.didConfig!.service = individualConfig.didDocument!.service;

    const docToStore: ConfidentialStorageDoc = {
      id: internalId,
      status: individualConfig.status,
      sequence: 0,
      indexed: { attributes: indexedAttributes },
      content: individualConfig,
    };
    const protectedDoc = await this.kmsService.protectConfidentialData(docToStore, tenantVaultId);
    await this.vaultRepository.put(tenantVaultId, [protectedDoc], INDIVIDUAL_SECTION);
    
    person.meta.claims[SchemaOrgPersonClaim.Identifier] = publicUuidUrn;

    return {
      type: GatewayResponseEntryTypes.IndividualCustomer,
      resource: {
        ...person,
        resourceType: ResourceTypesFhirR4.Person,
        contained: [
          { ...service, resourceType: 'Service' }
        ],
      },
      response: { status: String(HttpStatusCodes.Created) },
    };
  }

  private async processDiscoveryBatch(
    entries: BundleEntryRequest[],
    sector: string,
    resourceType: string,
  ): Promise<(BundleEntry | ErrorEntry)[]> {
    const tasksByTarget = new Map<string, { hash: string; originalEntry: BundleEntryRequest }[]>();
    const finalResults: (BundleEntry | ErrorEntry)[] = [];
    const entryMap = new Map(entries.map(e => [e.resource?.meta?.claims, e]));

    // 1. Prepare all discovery tasks and group them by target (channel + chaincode)
    for (const entry of entries) {
      const claims = entry.resource?.meta?.claims;
      const prepResult = this.prepareUrnAndJurisdiction(claims as any);

      if (!prepResult.urn) {
        finalResults.push({
          type: entry.type,
          ...canonicalizeBundleEntryMetadata(entry.meta as Record<string, unknown> | undefined),
          resource: entry.resource,
          response: {
            status: String(HttpStatusCodes.BadRequest),
            outcome: createOperationOutcome(IssueLevel.Error, IssueType.Invalid, 'Unsupported discovery claim type'),
          },
        });
        continue;
      }

      const hash = generateUrnHash(prepResult.urn);
      const channel = `${sector}-${prepResult.jurisdictionGroup}`;
      const chaincode = `discovery-${resourceType.toLowerCase()}`;
      const targetKey = `${channel}:${chaincode}`;

      if (!tasksByTarget.has(targetKey)) {
        tasksByTarget.set(targetKey, []);
      }
      tasksByTarget.get(targetKey)!.push({ hash, originalEntry: entry });
    }

    // 2. Execute batch queries for each target group
    const discoveryPromises = Array.from(tasksByTarget.entries()).map(async ([targetKey, tasks]) => {
      const [channel, chaincode] = targetKey.split(':');
      const hashesToQuery = tasks.map(t => t.hash);

      const foundDids = await this.blockchainAdapter.discoverDidsByHashes(hashesToQuery, channel, chaincode);

      foundDids.forEach((did, index) => {
        const originalTask = tasks[index];
        finalResults.push({
          type: originalTask.originalEntry.type,
          ...canonicalizeBundleEntryMetadata(originalTask.originalEntry.meta as Record<string, unknown> | undefined),
          resource: originalTask.originalEntry.resource,
          response: did
            ? { status: String(HttpStatusCodes.Ok), location: did }
            : { status: '404', outcome: createOperationOutcome(IssueLevel.Information, IssueType.NotFound, 'Identifier not found on the network') },
        });
      });
    });

    await Promise.all(discoveryPromises);
    
    // Re-sort results to match the original input order, because Promise.all does not guarantee order
    const sortedResults = [...finalResults].sort((a, b) => {
        const claimsA = JSON.stringify((a as BundleEntry).resource?.meta?.claims);
        const claimsB = JSON.stringify((b as BundleEntry).resource?.meta?.claims);
        return Array.from(entryMap.keys()).findIndex(k => JSON.stringify(k) === claimsA) - Array.from(entryMap.keys()).findIndex(k => JSON.stringify(k) === claimsB);
    });

    return sortedResults;
  }

  private async processSubjectSearch(
    job: JobRequest,
    tenantVaultId: string,
  ): Promise<BundleEntry[]> {
    const body = job.content?.body as any;
    const filters = this.extractSubjectSearchFilters(body);
    const subject = String(filters.subject?.[0] || '').trim();
    if (!subject) {
      throw new ManagerError("Missing required search parameter 'subject'.", IssueType.Required);
    }

    const tenantExists = await this.vaultRepository.vaultExists(tenantVaultId);
    if (!tenantExists) {
      throw new ManagerError(`Tenant vault not found: ${tenantVaultId}`, IssueType.NotFound);
    }

    const sectionId = getSubjectScopedSectionId(subject, SUBJECT_SECTION_INDIVIDUAL, 'consents');
    const matchesRaw = await this.vaultRepository.listContainersInSection(tenantVaultId, sectionId);
    const matches = this.filterConsentMatches(matchesRaw, filters);

    return buildSearchResponseEntries(
      GatewayResponseEntryTypes.SubjectSearch,
      matches,
      undefined,
      { resourceType: ResourceTypesFhirR4.Bundle, type: BundleType.Searchset },
    );
  }

  private extractSubjectSearchFilters(body: any): Record<string, string[]> {
    if (body?.resourceType === 'Parameters') {
      return extractSearchFiltersFromParametersResource(body);
    }

    const entries: any[] =
      (Array.isArray(body?.entry) && body.entry)
      || (Array.isArray(body?.data) && body.data)
      || [];
    if (entries.length > 0) {
      return extractSearchFiltersFromEntry(entries[0], 'Subject');
    }

    throw new ManagerError('Subject search requires FHIR Parameters or a Bundle search wrapper.', IssueType.Required);
  }

  private filterConsentMatches(
    matches: any[],
    filters: Record<string, string[]>,
  ): any[] {
    if (!Array.isArray(matches)) return [];

    const identifiers = new Set(filters.identifier || []);
    const actorIdentifiers = new Set(filters['actor-identifier'] || filters.actorIdentifier || []);
    const purposes = new Set(filters.purpose || []);
    const actorRoles = new Set(filters['actor-role'] || filters.actorRole || []);
    const actions = new Set(filters.action || []);
    const sourceReferences = new Set(filters['source-reference'] || filters.sourceReference || []);

    return matches.filter((record: any) => {
      const identifier = String(getClaimValue(record, ClaimConsent.identifier) || '').trim();
      const actorIdentifier = String(
        getClaimValue(record, ClaimConsent.actorIdentifier)
        || record?.['Consent.actorIdentifier']
        || '',
      ).trim();
      const purpose = String(getClaimValue(record, ClaimConsent.purpose) || '').trim();
      const actorRole = String(
        getClaimValue(record, ClaimConsent.actorRole)
        || record?.['Consent.actorRole']
        || '',
      ).trim();
      const action = String(getClaimValue(record, ClaimConsent.action) || '').trim();
      const sourceReference = String(getClaimValue(record, ClaimConsent.sourceReference) || '').trim();

      if (identifiers.size > 0 && !identifiers.has(identifier)) return false;
      if (actorIdentifiers.size > 0 && !actorIdentifiers.has(actorIdentifier)) return false;
      if (purposes.size > 0 && !purposes.has(purpose)) return false;
      if (actorRoles.size > 0 && !actorRoles.has(actorRole)) return false;
      if (actions.size > 0 && !actions.has(action)) return false;
      if (sourceReferences.size > 0 && !sourceReferences.has(sourceReference)) return false;
      return true;
    });
  }

  private prepareUrnAndJurisdiction(claims: ClaimsRecord): { urn?: string; jurisdictionGroup: 'eu' | 'global' } {
    let urn: string | undefined;
    let jurisdictionGroup: 'eu' | 'global' = 'global';

    const identifierType = claims[SchemaOrgPersonClaim.IdentifierType] as string;
    const identifierValue = claims[SchemaOrgPersonClaim.IdentifierValue] as string;
    const telephone = claims[SchemaOrgPersonClaim.Telephone] as string;

    if (identifierType && identifierValue) {
      const parsedId = parseIdentifierType(identifierType);
      if (parsedId.countryCode) {
        jurisdictionGroup = getJurisdictionGroup(parsedId.countryCode);
      }
      urn = `urn:${this.network}:${jurisdictionGroup}:identifier:${identifierType}:${identifierValue}`;
    } else if (telephone) {
      const normalizedPhone = normalizePhoneNumber(telephone);
      jurisdictionGroup = 'global';
      urn = `urn:${this.network}:${jurisdictionGroup}:mobile:E164:${normalizedPhone}`;
    }

    return { urn, jurisdictionGroup };
  }



  private _aggregateBatchClaims(entries: BundleEntryRequest[]): ClaimsRecord {
    const aggregatedClaims: ClaimsRecord = {};
    let anchorIdentifier: string | undefined;

    for (const entry of entries) {
      const claims = entry.resource?.meta?.claims;
      if (!claims) continue;
      const currentIdentifier = claims[SchemaOrgPersonClaim.Identifier] as string | undefined;
      if (currentIdentifier) {
        if (!anchorIdentifier) {
          anchorIdentifier = currentIdentifier;
        } else if (anchorIdentifier !== currentIdentifier) {
          throw new ManagerError(`Identifier inconsistency in batch: expected '${anchorIdentifier}', but found '${currentIdentifier}'.`, IssueType.Value);
        }
      }
      Object.assign(aggregatedClaims, claims);
    }
    if (!anchorIdentifier) {
      aggregatedClaims[SchemaOrgPersonClaim.Identifier] = `urn:uuid:${uuidv4()}`;
    }
    return aggregatedClaims;
  }

  private _buildIndexParameters(claims: ClaimsRecord): GatewayParameterData[] {
    const parameters: GatewayParameterData[] = [];
    for (const [key, value] of Object.entries(claims)) {
      if (key !== SchemaOrgPersonClaim.BirthDate) {
        if (typeof value === 'object' && value !== null && 'additionalType' in value && 'value' in value) {
          const val = value as any;
          parameters.push({ name: val.additionalType, value: val.value, unique: true, type: 'token' });
        } else if (key.startsWith('org.schema.')) {
          parameters.push({ name: key, value: value as string, type: 'string' });
        }
      }
    }
    return parameters;
  }

  /**
   * Extracts and builds Person and Service resources from a flat claims object.
   * This is a direct adaptation of the pattern used in HostingManager.
   */
  private _extractResources(claims: ClaimsRecord, environment?: string) {
    const resources: Record<string, any> = {};

    // Define the resource types to be extracted for a Customer creation
    const resourceTypes = ['Person', 'Service'];

    for (const type of resourceTypes) {
      const resourceClaims: Record<string, any> = {};
      let claimFound = false;

      for (const key in claims) {
        if (key.startsWith(`org.schema.${type}.`)) {
          resourceClaims[key] = claims[key];
          claimFound = true;
        }
      }

      if (claimFound) {
        const identifierClaim = resourceClaims[`org.schema.${type}.identifier`];
        const resourceId = determineResourceId(identifierClaim, environment);
        
        // Ensure the identifier claim is always a canonical URN.
        resourceClaims[`org.schema.${type}.identifier`] = `urn:uuid:${resourceId}`;
        
        resources[type.toLowerCase()] = {
          id: resourceId,
          type: type,
          meta: { claims: resourceClaims },
        };
      }
    }
    if (!resources.person || !resources.service) {
      throw new ManagerError(
        'Incomplete claims: Person and Service resources are required for individual creation.',
        IssueType.Required,
      );
    }
    return resources as { person: IncludedResource; service: IncludedResource };
  }

  private async tryConsumeIndividualSeatOrOffer(params: {
    tenantVaultId: string;
    tenantId: string;
    individualId: string;
    sector: string;
    jurisdiction: string;
  }): Promise<BundleEntry | undefined> {
    const licenseDocs =
      (await this.vaultRepository.getContainersInSection<ConfidentialStorageDoc>(
        params.tenantVaultId,
        DEVICE_LICENSE_SECTION,
      )) || [];

    const individualLicenseDocs = licenseDocs.filter((doc) => {
      const license = doc.content as DeviceLicense | undefined;
      if (!license || license.ownerOrganizationId) return false;
      // Backward compatibility: old tenant-capacity licenses used `customer`.
      const userClass = String(license.userClass);
      return userClass === LICENSE_USER_CLASS_INDIVIDUAL || userClass === LICENSE_USER_CLASS_CUSTOMER;
    });
    if (individualLicenseDocs.length === 0) {
      // No individual licenses in the vault => licensing not configured; do not gate.
      return undefined;
    }

    const availableDoc = individualLicenseDocs.find(
      (doc) => (doc.content as DeviceLicense).status === LICENSE_STATUS_AVAILABLE,
    );
    if (!availableDoc) {
      const allowedPaymentMethods = (process.env.ALLOWED_PAYMENT_METHODS || 'Stripe').split(',').map(s => s.trim()).filter(Boolean);
      const offerClaims = await prepareStripeSandboxLicenseOffer(generateLicenseOffer(
        1,
        this.hostRuntime.hostDid,
        params.jurisdiction,
        params.sector,
        allowedPaymentMethods,
        LICENSE_CATEGORY_INDIVIDUAL,
      ), params.tenantId, 1, 'personal');
      offerClaims[SchemaOrgOrganizationClaim.AlternateName] = params.tenantId;
      await this.persistCommercialIndividualOffer(params.tenantVaultId, offerClaims);
      return {
        type: GatewayResponseEntryTypes.IndividualLicenseOffer,
        resource: { meta: { claims: offerClaims } },
        response: { status: String(HttpStatusCodes.Ok) },
      };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const updatedLicense: DeviceLicense = {
      ...(availableDoc.content as DeviceLicense),
      status: LICENSE_STATUS_ISSUED,
      subjectId: params.individualId,
      issuedAt: nowSec,
    };
    await this.vaultRepository.put(
      params.tenantVaultId,
      [{ ...availableDoc, content: updatedLicense }],
      DEVICE_LICENSE_SECTION,
    );
    return undefined;
  }

  private extractTenantIdFromVaultId(tenantVaultId: string): string {
    const parts = String(tenantVaultId || '').split('_');
    return parts.length > 1 ? parts.slice(1).join('_') : String(tenantVaultId || '');
  }

  private async persistCommercialIndividualOffer(
    tenantVaultId: string,
    claims: Record<string, unknown>,
  ): Promise<void> {
    const tenantCollectionName = await this.tenantsManager.getCollectionName(tenantVaultId);
    const offerId = String(claims[SchemaOrgOfferClaim.Identifier] || '').trim();
    if (!tenantCollectionName || !offerId) return;

    const communicationDoc: ConfidentialStorageDoc = {
      id: offerId,
      status: EntityLifecycleStatus.Active,
      sequence: 0,
      content: { claims },
    };
    const secureCommunicationDoc = await this.kmsService.protectConfidentialData(communicationDoc, tenantVaultId);
    await this.vaultRepository.put(tenantCollectionName, [secureCommunicationDoc], getEnvSectionId('communications'));
  }

  private handleError(error: any, entryType: string = 'unknown', meta?: any): ErrorEntry {
    if (error instanceof ManagerError) {
      return {
        type: entryType,
        ...canonicalizeBundleEntryMetadata(meta),
        response: {
          status: error.status,
          outcome: createOperationOutcome(IssueLevel.Error, error.code, error.message),
        },
      };
    } else {
      console.error('Unexpected error during individual processing:', error);
      return {
        type: entryType,
        ...canonicalizeBundleEntryMetadata(meta),
        response: {
          status: String(HttpStatusCodes.InternalServerError),
          outcome: createOperationOutcome(
            IssueLevel.Error,
            IssueType.Exception,
            'An unexpected internal server error occurred.',
          ),
        },
      };
    }
  }
}
