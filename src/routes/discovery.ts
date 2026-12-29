import {
  findPublicNoticeIdBySecond, parsePublicNoticeSelection, publicNoticePayloadRevisionAddress, publicNoticeRevisionAddress,
  readActivePublicNoticeRevision, type PublicNoticeVersionDocument,
} from '../services/PublicNoticeVersion';
import { resolveLedgerOrganizationId } from '../utils/ledger-organization-registration-helpers';
// src/routes/discovery.ts
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.
// Always create JSDoc, do not use strings inline in keys nor values, use types instead, and reuse the data test examples.

import type { OrganizationRecipient } from '../services/organization-recipient-discovery';
import * as express from 'express';
import { bindOrganizationRegistrationEvidence, buildHostOrganizationStatement, getIssuedOrganizationCredential, getParticipantGaiaXCredential, getSignedHostOrganizationCredential } from '../utils/organization-discovery-credential';
import type { IDiscoveryTenantRegistry } from '../managers/IDiscoveryTenantRegistry';
import type { PublicOfferingCatalogManager } from '../managers/PublicOfferingCatalogManager';
import { DiscoveryService } from '../services/DiscoveryService';
import { readPublishedHealthDcat } from '../services/PublishedHealthDcatDiscovery';
import { getTenantVaultId, resolveOrganizationRouteJurisdiction } from '../utils/tenant';
import { pingHandler } from './handlers/discovery/ping.handler';
import { signVerifiableCredential } from '../utils/vc-signer';
import { findSigningMethod, toPublicJwkSet } from '../utils/did-backend';
import { buildStatusListCredential, buildStatusListEntry, createStatusListEncodedList } from '../utils/status-list';
import { DataspaceWellKnownPaths } from 'sos-data-utils-ts/gateway-did-profile';
import { SchemaOrgOrganizationClaim, SchemaOrgServiceClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { isEuCountryCode, normalizeCountryCode } from 'sos-data-utils-ts/eu-countries';
import {
  parseServiceCapabilityTokens,
} from 'sos-data-utils-ts/service-capabilities';
import {
  getServiceOfferingRole,
  isContinuityProviderCapability,
  type ContinuityServiceCapabilityValue,
  type ServiceOfferingRole,
} from 'sos-data-utils-ts/continuity-service-capabilities';
import { buildGatewayDataspaceVersionMetadata } from 'sos-data-utils-ts/gateway-dataspace-routing';
import { buildGatewayDataspaceCatalogArtifactPath, buildGatewayDataspaceCatalogCollectionPath, buildGatewayDataspaceCatalogDatasetPath, buildGatewayDataspaceCatalogRequestPath, buildGatewayDataspaceBasePath, buildGatewayDataspaceOfferingCatalogPath, buildGatewayDataspaceVersionPath } from 'sos-data-utils-ts/gateway-dataspace-routing';
import { getBaseUrlFromDidWeb } from '../utils/did-backend';
import { isFhirSector, isResearchSector } from '../utils/sector';
import { hasProviderServiceCapabilityClaim } from '../utils/services';
import { getTenantServiceCapabilityClaim } from '../utils/service-capability-claims';
import { buildGaiaXServiceOfferingCredentialDraft } from 'antifraud-data-utils-ts/gaia-x-projection';

import { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { ILogger } from '../loggers/ILogger';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import { TenantStatusService } from '../services/TenantStatusService';
import { CommunicationRequestClaim, DocumentReferenceClaim } from 'fhir-data-utils-ts/claims';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import { assertPublicNotificationDatasetName, PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import { readClaimsOnlyContent, type FlatClaims } from '../utils/fhir-flat-claims';
import { donationServiceTypeForDataset, projectDonationNoticeDcat, publishedDonationServiceTypes } from '../services/PublishedDonationServiceAuthority';
const STATUS_LIST_BITS = 16384;
const STATUS_LIST_PURPOSE = 'revocation' as const;
const STATUS_LIST_INDEX = 0;
const HOSTING_OFFERING_FILENAME = 'service-offering-hosting.json';

/**
 * Restores the canonical casing of a VAT-based tenant route identifier.
 *
 * Older DID normalizers lowercased every non-final `did:web` path segment, so
 * a canonical tenant such as `VATES-G02793479` could arrive as
 * `vates-g02793479`. Discovery accepts that legacy spelling without changing
 * opaque non-VAT tenant identifiers or the DID document it publishes.
 */
function canonicalizeHostedTenantRouteId(tenantId: string): string {
  const normalized = String(tenantId || '').trim();
  return /^vat[a-z]{2}[-a-z0-9._]+$/i.test(normalized)
    ? normalized.toUpperCase()
    : normalized;
}

/**
 * Creates the router for synchronous, public discovery endpoints.
 * @param tenantsCacheManager Discovery-scoped tenant registry dependency.
 * @param discoveryService The service to generate discovery documents.
 * @param kmsService The service to retrieve cryptographic keys.
 * @param logger The logging service.
 * @param cryptography The existing process-owned cryptography resource for ping serialization.
 * @returns An Express router.
 */
export function createDiscoveryRouter(
  tenantsCacheManager: IDiscoveryTenantRegistry,
  discoveryService: DiscoveryService,
  kmsService: IKmsService,
  logger: ILogger,
  vaultRepository: IVaultRepository,
  cryptography: Pick<ICryptography, 'jwsToCompact'>,
  offeringCatalog?: Pick<PublicOfferingCatalogManager, 'read' | 'hasPublications'>,
  gatewayPublicUrl?: string,
  hostTerms?: Readonly<{ termsUrl?: string; termsSha256?: string }>,
  organizationRecipient?: (input: { domain: unknown; sector: unknown }) => Promise<OrganizationRecipient | null>,
): express.Router {
  const router = express.Router();
  const tenantStatusService = new TenantStatusService(tenantsCacheManager, vaultRepository, kmsService);
  const publicNotificationSearchPath = '/api/public-notifications/search';
  const toDatasetId = (publisherDid: string): string => encodeURIComponent(publisherDid);

  const sendDcatArtifact = (req: express.Request, res: express.Response, catalog: object) => {
    const jsonLd = 'application/ld+json';
    res.append('Vary', 'Accept');
    if (req.headers.accept && req.accepts(['application/json', jsonLd]) === jsonLd) res.type(jsonLd);
    return res.json(catalog);
  };

  type ProviderDataset = {
    datasetId: string;
    publisherDid: string;
    title: string;
    baseUrl: string;
    didDocumentUrl: string;
    operationalUrl: string;
    alternateName?: string;
    sector?: string;
    jurisdiction?: string;
    routeJurisdiction?: string;
    serviceTypeClaim?: string;
    termsOfService?: string;
    termsOfServiceHash?: string;
  };

  type ServiceOfferingKind = Exclude<ServiceOfferingRole, 'digital-twin'> | 'research';

  type ProviderServiceOffering = {
    id: string;
    kind: ServiceOfferingKind;
    publisherDid: string;
    title: string;
    endpointUrl: string;
    sector?: string;
    jurisdiction?: string;
    serviceTypes: ContinuityServiceCapabilityValue[];
  };

  type NormalizedHostingOperatorDiscoveryMatch = {
    operatorDid: string;
    title?: string;
    discoveryUrl?: string;
    catalogUrl?: string;
    matchedCapabilities: string[];
    record: {
      subjectId: string;
      serviceTypes: string[];
      categories: string[];
      areaServed: string[];
      addressCountry?: string;
      coverageScope?: string;
    };
  };

  type NormalizedPublishedProviderDiscoveryMatch = {
    providerDid: string;
    title?: string;
    hostingOperatorDid: string;
    hostingOperatorTitle?: string;
    discoveryUrl?: string;
    catalogUrl?: string;
    record: {
      providerDid: string;
      serviceType: string;
      category: string;
      areaServed?: string;
      endpointUrl?: string;
      discoveryUrl?: string;
      catalogUrl?: string;
    };
    hostingOperator: NormalizedHostingOperatorDiscoveryMatch['record'];
  };

  const parseCategory = (value: unknown): string => {
    if (typeof value !== 'string') return '';
    const first = value.split(',')[0]?.trim() || '';
    return first;
  };

  const parseJurisdiction = (value: unknown): string => {
    if (typeof value !== 'string') return '';
    return value.trim().toUpperCase();
  };

  const parseAreaServedClaim = (value: unknown): string[] => {
    if (Array.isArray(value)) {
      return Array.from(new Set(value
        .flatMap((entry) => parseAreaServedClaim(entry))
        .map((entry) => entry.trim())
        .filter(Boolean)));
    }
    if (typeof value !== 'string') return [];
    return Array.from(new Set(value.split(',').map((entry) => entry.trim()).filter(Boolean)));
  };

  const inferCoverageScope = (countryCode: string | undefined): string | undefined => {
    const normalized = normalizeCountryCode(countryCode);
    if (!normalized) return undefined;
    return isEuCountryCode(normalized) ? 'EU' : normalized;
  };

  /**
   * Builds the absolute public origin of the current request.
   */
  const configuredPublicUrl = URL.parse(gatewayPublicUrl ?? '');
  const buildPublicOrigin = (req: express.Request): string => configuredPublicUrl?.protocol === 'https:'
    ? configuredPublicUrl.origin
    : `${req.protocol}://${req.get('host')}`;

  /**
   * Returns whether the resolved participant is currently allowed to publish
   * discovery/catalog metadata.
   *
   * Lifecycle rule:
   * - DIDs and key material may remain resolvable for auditability
   * - dataspace publication endpoints (`dspace-version`, DCAT, provider listings)
   *   must disappear when the participant authorization is not operational
   */
  const isDiscoveryPublicationOperational = async (vaultId: string): Promise<boolean> =>
    tenantsCacheManager.isTenantOperational(vaultId);

  /**
   * Builds an absolute public URL from a GW CORE path contract.
   */
  const buildAbsoluteUrl = (publicOrigin: string, path: string): string =>
    new URL(path, publicOrigin).toString();

  /**
   * Appends a path suffix to a tenant operational base URL while preserving the
   * tenant-scoped DSP prefix already encoded in that base URL.
   */
  const appendTenantPath = (baseUrl: string, suffix: string): string =>
    `${String(baseUrl).replace(/\/$/, '')}${suffix.startsWith('/') ? suffix : `/${suffix}`}`;

  const getTenantServiceClaim = (tenantConfig: any, claimName: string): string | undefined => {
    const topLevelClaim = tenantConfig?.claims?.[claimName];
    if (typeof topLevelClaim === 'string' && topLevelClaim.trim()) {
      return topLevelClaim;
    }
    const providerClaim = tenantConfig?.provider?.service?.[claimName];
    if (typeof providerClaim === 'string' && providerClaim.trim()) {
      return providerClaim;
    }
    return undefined;
  };

  const toProviderDataset = (tenantConfig: any): ProviderDataset | null => {
    const publisherDid = tenantConfig?.didDocument?.id as string | undefined;
    if (!publisherDid) return null;
    const didDocumentUrl =
      tenantConfig?.didDocument?.service?.find((service: any) => service.id === `${publisherDid}#did-document`)?.serviceEndpoint as string | undefined;
    const title =
      (tenantConfig?.claims?.[SchemaOrgOrganizationClaim.LegalName] as string | undefined) ||
      (tenantConfig?.claims?.[SchemaOrgOrganizationClaim.Name] as string | undefined) ||
      (tenantConfig?.claims?.[SchemaOrgOrganizationClaim.AlternateName] as string | undefined) ||
      publisherDid;
    const baseUrl = didDocumentUrl
      ? didDocumentUrl.replace(/\/\.well-known\/did\.json$/, '')
      : getBaseUrlFromDidWeb(publisherDid);
    const operationalUrl =
      getTenantServiceClaim(tenantConfig, SchemaOrgServiceClaim.Url) ||
      baseUrl;
    const alternateName = (tenantConfig?.claims?.[SchemaOrgOrganizationClaim.AlternateName] as string | undefined)?.trim();
    const sector = parseCategory(getTenantServiceClaim(tenantConfig, SchemaOrgServiceClaim.Category));
    const jurisdiction = parseJurisdiction(tenantConfig?.claims?.[SchemaOrgOrganizationClaim.AddressCountry]);
    const serviceTypeClaim = getTenantServiceCapabilityClaim(tenantConfig);
    return {
      datasetId: toDatasetId(publisherDid),
      publisherDid,
      title,
      baseUrl,
      didDocumentUrl: didDocumentUrl || `${baseUrl}/.well-known/did.json`,
      operationalUrl,
      alternateName,
      sector,
      jurisdiction,
      routeJurisdiction: tenantConfig?.claims ? resolveOrganizationRouteJurisdiction(tenantConfig.claims) : undefined,
      serviceTypeClaim,
      termsOfService: getTenantServiceClaim(tenantConfig, SchemaOrgServiceClaim.TermsOfService),
      termsOfServiceHash: getTenantServiceClaim(tenantConfig, `${SchemaOrgServiceClaim.TermsOfService}#hash`),
    };
  };

  const buildTenantContextPath = (dataset: ProviderDataset): string | undefined => {
    if (!dataset.alternateName || !dataset.sector || !dataset.jurisdiction) {
      return undefined;
    }
    return `/${dataset.alternateName}/cds-${dataset.jurisdiction.toLowerCase()}/v1/${dataset.sector}`;
  };

  const buildServiceOfferingUrl = (
    publicOrigin: string,
    dataset: ProviderDataset,
    kind: ServiceOfferingKind,
  ): string => {
    const contextualPath = buildTenantContextPath(dataset);
    if (contextualPath) {
      return `${publicOrigin}${contextualPath}/.well-known/service-offering-${kind}.json`;
    }
    return `${dataset.baseUrl}/.well-known/service-offering-${kind}.json`;
  };

  const buildServiceOfferingTypeLabel = (kind: ServiceOfferingKind): string =>
    kind === 'index'
      ? 'Index'
      : kind === 'personal-backup'
        ? 'Personal Backup'
        : 'Research Digital Twin';

  const resolveDefaultOfferingKinds = (dataset: ProviderDataset): ServiceOfferingKind[] => {
    const kinds: ServiceOfferingKind[] = ['index'];
    if (dataset.sector && isResearchSector(dataset.sector as any)) {
      kinds.push('research');
    }
    return kinds;
  };

  const buildServiceOfferings = (
    dataset: ProviderDataset,
    publicOrigin: string,
  ): ProviderServiceOffering[] => {
    const explicitCapabilityClaim = String(dataset.serviceTypeClaim || '').trim();
    const explicitTokens = parseServiceCapabilityTokens(explicitCapabilityClaim)
      .filter((token) => isContinuityProviderCapability(token));
    const kinds: ServiceOfferingKind[] = explicitTokens.length > 0
      ? Array.from(new Set(explicitTokens.map((token) => {
          const role = getServiceOfferingRole(token);
          return role === 'digital-twin' ? 'research' : role;
        }).filter((kind): kind is ServiceOfferingKind => Boolean(kind))))
      : resolveDefaultOfferingKinds(dataset);

    return kinds.map((kind) => {
      const offeringRole: ServiceOfferingRole = kind === 'research' ? 'digital-twin' : kind;
      const serviceTypes = explicitTokens.filter(
        (token) => getServiceOfferingRole(token) === offeringRole,
      );
      return {
        id: buildServiceOfferingUrl(publicOrigin, dataset, kind),
        kind,
        publisherDid: dataset.publisherDid,
        title: `${dataset.title} ${buildServiceOfferingTypeLabel(kind)} Service Offering`,
        endpointUrl: dataset.operationalUrl,
        sector: dataset.sector,
        jurisdiction: dataset.jurisdiction,
        serviceTypes,
      };
    }).filter((offering) => offering.serviceTypes.length > 0);
  };

  const toServiceOfferingNode = (offering: ProviderServiceOffering) => ({
    '@id': offering.id,
    '@type': 'dcat:DataService',
    'dcterms:title': offering.title,
    'dcterms:publisher': { '@id': offering.publisherDid },
    'dcat:endpointURL': offering.endpointUrl,
    'dcat:theme': offering.sector || undefined,
    'dcterms:spatial': offering.jurisdiction || undefined,
    'dcat:keyword': offering.serviceTypes.length ? offering.serviceTypes : undefined,
  });

  const buildCatalog = (catalogBaseUrl: string, publicOrigin: string, datasets: ProviderDataset[],
    additionalServices: readonly ReturnType<typeof toServiceOfferingNode>[] = [],
    research?: Awaited<ReturnType<typeof readPublishedHealthDcat>>,
    donations?: ReturnType<typeof projectDonationNoticeDcat>) => ({
    '@context': {
      dcat: 'http://www.w3.org/ns/dcat#',
      dcterms: 'http://purl.org/dc/terms/',
      odrl: 'http://www.w3.org/ns/odrl/2/',
      'dcat:endpointURL': { '@type': '@id' },
    },
    '@id': `${catalogBaseUrl}`,
    '@type': 'dcat:Catalog',
    'dcat:service': [...datasets.flatMap((dataset) => buildServiceOfferings(dataset, publicOrigin).map(toServiceOfferingNode)), ...additionalServices, ...(research?.services ?? []), ...(donations?.services ?? [])],
    'dcat:dataset': [...datasets.map((dataset) => ({
      '@id': `${catalogBaseUrl}/datasets/${dataset.datasetId}`,
      '@type': 'dcat:Dataset',
      'dcterms:title': dataset.title,
      'dcterms:identifier': dataset.datasetId,
      'dcterms:publisher': { '@id': dataset.publisherDid },
      'dcat:theme': dataset.sector || undefined,
      'dcterms:spatial': dataset.jurisdiction || undefined,
      'dcat:service': buildServiceOfferings(dataset, publicOrigin).map((offering) => ({ '@id': offering.id })),
      'dcat:distribution': [
        {
          '@type': 'dcat:Distribution',
          'dcat:accessURL': dataset.didDocumentUrl,
        },
      ],
      'odrl:hasPolicy': {
        '@type': 'odrl:Set',
      },
    })), ...(research?.datasets ?? []), ...(donations?.datasets ?? [])],
  });

  const tenantPublishedResearch = async (req: express.Request, vaultId: string, catalogUrl: string, dataset: ProviderDataset) => {
    if (vaultId === 'host' || (await tenantsCacheManager.getTenantJurisdiction(vaultId))?.toUpperCase() !== req.params.jurisdiction.toUpperCase()) return undefined;
    const collection = await tenantsCacheManager.getCollectionName(vaultId);
    if (!collection) return undefined;
    return readPublishedHealthDcat(vaultRepository, kmsService, collection, vaultId, catalogUrl, dataset.publisherDid);
  };

  const tenantDonationNoticeCatalogue = async (
    req: express.Request, vaultId: string, dataset: ProviderDataset, publicOrigin: string,
  ) => {
    if (vaultId === 'host' || dataset.sector !== DataspaceSectors.HealthCare
      || !dataset.alternateName || !hasProviderServiceCapabilityClaim(dataset.serviceTypeClaim)) return undefined;
    const jurisdiction = (await tenantsCacheManager.getTenantJurisdiction(vaultId))?.toUpperCase();
    if (!jurisdiction || jurisdiction !== req.params.jurisdiction.toUpperCase()) return undefined;
    const collectionName = await tenantsCacheManager.getCollectionName(vaultId);
    if (!collectionName) return undefined;
    const issuerDid = dataset.publisherDid;
    const serviceTypes = await publishedDonationServiceTypes(vaultRepository, kmsService, {
      collectionName, vaultId, issuerDid, jurisdiction,
    });
    const catalogueUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogArtifactPath({
      tenantId: dataset.alternateName, jurisdiction: jurisdiction.toLowerCase(),
      version: req.params.version, sector: dataset.sector,
    }));
    const endpointUrl = buildAbsoluteUrl(publicOrigin, publicNotificationSearchPath);
    return projectDonationNoticeDcat({ catalogueUrl, endpointUrl, issuerDid, jurisdiction }, serviceTypes);
  };

  const buildHostCatalog = (catalogUrl: string, publicOrigin: string, providers: ProviderDataset[],
    hostingService?: ReturnType<typeof toServiceOfferingNode>) => ({
    ...buildCatalog(catalogUrl, publicOrigin, providers, hostingService ? [hostingService] : []),
    'dcat:catalog': providers.flatMap(provider => {
      if (!provider.alternateName || !provider.routeJurisdiction || !provider.sector) return [];
      return [{ '@id': buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogArtifactPath({
        tenantId: provider.alternateName,
        jurisdiction: provider.routeJurisdiction.toLowerCase(),
        version: 'v1',
        sector: provider.sector,
      })) }];
    }),
  });

  const tenantCommercialCatalogueService = async (req: express.Request, vaultId: string, dataset: ProviderDataset) => {
    if (!offeringCatalog || vaultId === 'host') return [];
    const jurisdiction = await tenantsCacheManager.getTenantJurisdiction(vaultId);
    if (jurisdiction?.toUpperCase() !== req.params.jurisdiction.toUpperCase() || !await offeringCatalog.hasPublications(vaultId)) return [];
    const endpointUrl = buildAbsoluteUrl(buildPublicOrigin(req), buildGatewayDataspaceOfferingCatalogPath({
      tenantId: req.params.tenantId, jurisdiction: req.params.jurisdiction, version: req.params.version, sector: req.params.sector,
    }));
    return [{ '@id': endpointUrl, '@type': 'dcat:DataService',
      'dcterms:title': `${dataset.title} offering catalogue`,
      'dcterms:publisher': { '@id': dataset.publisherDid }, 'dcat:endpointURL': endpointUrl,
      'dcat:theme': req.params.sector, 'dcterms:spatial': jurisdiction, 'dcat:keyword': undefined,
    }];
  };

  const filterDatasets = (datasets: ProviderDataset[], filters: any): ProviderDataset[] => {
    if (!filters || typeof filters !== 'object') return datasets;
    const sectorFilter = typeof filters.sector === 'string' ? filters.sector.toLowerCase() : '';
    const jurisdictionFilter = typeof filters.jurisdiction === 'string' ? filters.jurisdiction.toUpperCase() : '';
    return datasets.filter((dataset) => {
      if (sectorFilter && (dataset.sector || '').toLowerCase() !== sectorFilter) return false;
      if (jurisdictionFilter && dataset.jurisdiction?.toUpperCase() !== jurisdictionFilter
        && dataset.routeJurisdiction?.toUpperCase() !== jurisdictionFilter) return false;
      return true;
    });
  };

  const filterProviderDatasets = (datasets: ProviderDataset[]): ProviderDataset[] =>
    datasets.filter((dataset) => hasProviderServiceCapabilityClaim(dataset.serviceTypeClaim));

  const matchesDiscoveryFilter = (
    category: string | undefined,
    jurisdiction: string | undefined,
    areaServed: readonly string[],
    input: { sector?: string; jurisdiction?: string; coverageScope?: string },
  ): boolean => {
    const normalizedSector = String(input.sector || '').trim().toLowerCase();
    const normalizedJurisdiction = parseJurisdiction(input.jurisdiction);
    const normalizedCoverageScope = String(input.coverageScope || '').trim().toUpperCase();
    if (normalizedSector && String(category || '').trim().toLowerCase() !== normalizedSector) return false;
    if (normalizedJurisdiction && !areaServed.map((entry) => entry.toUpperCase()).includes(normalizedJurisdiction)) return false;
    if (normalizedCoverageScope && !areaServed.map((entry) => entry.toUpperCase()).includes(normalizedCoverageScope)) return false;
    return true;
  };

  const buildHostDiscoveryMatch = async (
    hostDid: string,
    publicOrigin: string,
    tenants: any[],
    requiredCapabilities: readonly string[],
    routeContext?: Readonly<{ hostCoverageScope?: string; hostNetwork?: string; version?: string }>,
  ): Promise<NormalizedHostingOperatorDiscoveryMatch> => {
    const hostTenant = await tenantsCacheManager.getTenant('host');
    const hostClaims = hostTenant?.claims || {};
    const hostCountry = parseJurisdiction(hostClaims[SchemaOrgOrganizationClaim.AddressCountry]);
    const hostCoverageScope = inferCoverageScope(hostCountry);
    const aggregatedServiceTypes = Array.from(new Set(
      tenants.flatMap((tenant) => parseServiceCapabilityTokens(String(getTenantServiceCapabilityClaim(tenant) || '')))
        .filter((token) => isContinuityProviderCapability(token)),
    ));
    const aggregatedCategories = Array.from(new Set(
      tenants
        .map((tenant) => parseCategory(getTenantServiceClaim(tenant, SchemaOrgServiceClaim.Category)))
        .filter(Boolean),
    ));
    const aggregatedAreaServed = Array.from(new Set([
      ...parseAreaServedClaim(hostClaims[SchemaOrgServiceClaim.AreaServed]),
      ...(hostCountry ? [hostCountry] : []),
      ...(hostCoverageScope ? [hostCoverageScope] : []),
    ]));

    return {
      operatorDid: hostDid,
      title:
        (hostClaims[SchemaOrgOrganizationClaim.LegalName] as string | undefined)?.trim() ||
        (hostClaims[SchemaOrgOrganizationClaim.Name] as string | undefined)?.trim() ||
        hostDid,
      discoveryUrl: (routeContext?.hostCoverageScope || hostCoverageScope) && routeContext?.hostNetwork
        ? buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceVersionPath({
          participantId: 'host',
          jurisdiction: routeContext?.hostCoverageScope || hostCoverageScope,
          version: routeContext.version || 'v1',
          hostNetwork: routeContext.hostNetwork,
        }))
        : undefined,
      catalogUrl: (routeContext?.hostCoverageScope || hostCoverageScope) && routeContext?.hostNetwork
        ? buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogArtifactPath({
          participantId: 'host',
          jurisdiction: routeContext?.hostCoverageScope || hostCoverageScope,
          version: routeContext.version || 'v1',
          hostNetwork: routeContext.hostNetwork,
        }))
        : undefined,
      matchedCapabilities: [...requiredCapabilities],
      record: {
        subjectId: hostDid,
        serviceTypes: aggregatedServiceTypes,
        categories: aggregatedCategories,
        areaServed: aggregatedAreaServed,
        addressCountry: hostCountry || undefined,
        coverageScope: hostCoverageScope,
      },
    };
  };

  const buildNormalizedPublishedProviderMatches = (
    datasets: ProviderDataset[],
    hostMatch: NormalizedHostingOperatorDiscoveryMatch,
    publicOrigin: string,
    input: { sector?: string; providerCapability?: string; jurisdiction?: string; coverageScope?: string },
  ): NormalizedPublishedProviderDiscoveryMatch[] =>
    datasets.flatMap((dataset) => {
      const offerings = buildServiceOfferings(dataset, publicOrigin);
      return offerings.flatMap((offering) =>
        offering.serviceTypes
          .filter((serviceType) => isContinuityProviderCapability(serviceType))
          .filter((serviceType) => {
            const requestedCapability = String(input.providerCapability || '').trim();
            if (requestedCapability && serviceType !== requestedCapability) return false;
            const coverageEntries = Array.from(new Set([
              ...(dataset.jurisdiction ? [dataset.jurisdiction] : []),
              ...(inferCoverageScope(dataset.jurisdiction) ? [inferCoverageScope(dataset.jurisdiction)!] : []),
            ]));
            return matchesDiscoveryFilter(dataset.sector, dataset.jurisdiction, coverageEntries, input);
          })
          .map((serviceType) => ({
            providerDid: dataset.publisherDid,
            title: dataset.title,
            hostingOperatorDid: hostMatch.operatorDid,
            hostingOperatorTitle: hostMatch.title,
            discoveryUrl: appendTenantPath(dataset.baseUrl, DataspaceWellKnownPaths.VersionMetadata),
            catalogUrl: appendTenantPath(dataset.baseUrl, buildGatewayDataspaceCatalogArtifactPath()),
            record: {
              providerDid: dataset.publisherDid,
              serviceType,
              category: dataset.sector || '',
              areaServed: dataset.jurisdiction || inferCoverageScope(dataset.jurisdiction),
              endpointUrl: offering.endpointUrl,
              discoveryUrl: appendTenantPath(dataset.baseUrl, DataspaceWellKnownPaths.VersionMetadata),
              catalogUrl: appendTenantPath(dataset.baseUrl, buildGatewayDataspaceCatalogArtifactPath()),
            },
            hostingOperator: hostMatch.record,
          })),
      );
    });

  const buildServiceOfferingArtifact = (
    dataset: ProviderDataset,
    kind: ServiceOfferingKind,
    publicOrigin: string,
  ) => {
    const offering = buildServiceOfferings(dataset, publicOrigin).find((candidate) => candidate.kind === kind);
    if (!offering) return undefined;
    // A Gaia-X terms hash attests the referenced document bytes. Hashing the
    // URL text would be a different statement, so omit the VC until the real
    // content hash produced by service attachment ingestion is available.
    if (!dataset.termsOfService || !dataset.termsOfServiceHash) return undefined;
    const claims = {
      [SchemaOrgServiceClaim.Name]: offering.title,
      [SchemaOrgServiceClaim.Url]: offering.endpointUrl,
      [SchemaOrgServiceClaim.ServiceType]: offering.serviceTypes.join(','),
      [SchemaOrgServiceClaim.Category]: offering.sector,
    };
    return buildGaiaXServiceOfferingCredentialDraft({
      claims,
      credentialId: `${offering.id}.vc`,
      subjectId: offering.id,
      issuerId: offering.publisherDid,
      providedByCredentialId: `${dataset.baseUrl}/.well-known/legal-participant.vc.json`,
      termsAndConditionsUrl: dataset.termsOfService,
      termsAndConditionsHash: dataset.termsOfServiceHash,
      validFrom: new Date().toISOString(),
    });
  };

  /** Projects the host's own service from its configured legal identity and terms. */
  const readHostHostingOffering = async (req: express.Request, hostDid: string) => {
    const host = await tenantsCacheManager.getTenant('host');
    // Runtime configuration supplies both values together so a document
    // change cannot accidentally reuse the hash of the previous version.
    const { termsUrl, termsSha256: termsHash } = hostTerms?.termsSha256 ? hostTerms : {
      termsUrl: getTenantServiceClaim(host, SchemaOrgServiceClaim.TermsOfService),
      termsSha256: getTenantServiceClaim(host, `${SchemaOrgServiceClaim.TermsOfService}#hash`),
    };
    if (!host?.governanceVc || !termsUrl || !termsHash || !/^[a-f0-9]{64}$/iu.test(termsHash)) {
      return undefined;
    }

    const { hostCoverageScope, version, hostNetwork } = req.params;
    const scope = { participantId: 'host' as const, jurisdiction: hostCoverageScope, version, hostNetwork };
    const origin = configuredPublicUrl?.protocol === 'https:'
      ? configuredPublicUrl.origin
      : hostDid.startsWith('did:web:') ? getBaseUrlFromDidWeb(hostDid) : undefined;
    if (!origin) return undefined;
    const baseUrl = buildAbsoluteUrl(origin, buildGatewayDataspaceBasePath(scope).replace(/\/dsp$/, ''));
    const id = `${baseUrl}/.well-known/${HOSTING_OFFERING_FILENAME}`;
    const configuredTitle = host.claims?.[SchemaOrgOrganizationClaim.LegalName]
      || host.claims?.[SchemaOrgOrganizationClaim.Name] || hostDid;
    const title = `${configuredTitle} Hosting Service`;
    const endpointUrl = getTenantServiceClaim(host, SchemaOrgServiceClaim.Url)
      || buildAbsoluteUrl(origin, buildGatewayDataspaceVersionPath(scope));
    const service = {
      '@id': id,
      '@type': 'dcat:DataService',
      'dcterms:title': title,
      'dcterms:publisher': { '@id': hostDid },
      'dcat:endpointURL': endpointUrl,
      'dcat:theme': undefined,
      'dcterms:spatial': hostCoverageScope,
      'dcat:keyword': undefined,
    };
    const credential = buildGaiaXServiceOfferingCredentialDraft({
      claims: { [SchemaOrgServiceClaim.Name]: title, [SchemaOrgServiceClaim.Url]: endpointUrl },
      credentialId: id,
      subjectId: `${id}#service`,
      issuerId: hostDid,
      providedByCredentialId: `${baseUrl}/.well-known/legal-participant.vc.json`,
      termsAndConditionsUrl: termsUrl,
      termsAndConditionsHash: termsHash,
      validFrom: new Date().toISOString(),
    });
    return { service, credential };
  };

  const getPublicationSigningKeys = async (vaultId: string) => {
    const { keys } = await kmsService.getPublicJwks(vaultId);
    const compatible = keys.find(key => key.kty === 'EC' && key.use === 'sig'
      && (key.alg === 'ES256' || key.alg === 'ES384'));
    if (!compatible?.kid) throw new Error('A compatible credential signing key is required for publication.');
    const postQuantum = keys.find(key => key.use === 'sig' && key.purpose === 'vc_sign' && key.alg === 'ML-DSA-65');
    return { compatible, postQuantum };
  };

  const signDetachedOrganizationPublication = async (credential: Record<string, unknown>, issuer: string, vaultId: string) => {
    const { proof, ...statement } = credential;
    const { compatible, postQuantum } = await getPublicationSigningKeys(vaultId);
    const created = new Date().toISOString();
    const signers = postQuantum ? [compatible, postQuantum] : [compatible];
    const existing = (Array.isArray(proof) ? proof : proof ? [proof] : []) as Record<string, unknown>[];
    const attestations = await Promise.all(signers.map(async ({ kid }) => {
      const verificationMethod = `${issuer}#${kid}`;
      return existing.find(proof => proof?.verificationMethod === verificationMethod) ?? {
        type: 'JsonWebSignature2020',
        created,
        proofPurpose: 'assertionMethod',
        verificationMethod,
        jws: await kmsService.createDetachedJws(statement, kid!, vaultId, 'vc_sign'),
      };
    }));
    const currentMethods = new Set(attestations.map(proof => proof.verificationMethod));
    return { ...statement, proof: [...attestations,
      ...existing.filter(proof => !currentMethods.has(proof?.verificationMethod))] };
  };

  /** Signs the compatible compact VC-JWT before it is published in its envelope. */
  const signGaiaXEnvelopedCredential = async (credential: Record<string, unknown>, vaultId: string) => {
    const { compatible } = await getPublicationSigningKeys(vaultId);
    const issuer = credential.issuer;
    if (typeof issuer !== 'string' || !issuer.startsWith('did:web:')) throw new Error('Expected a did:web credential issuer.');
    const jwt = await kmsService.createCompactJws(credential, compatible.kid!, vaultId, 'vc_sign', {
      typ: 'vc+jwt',
      cty: 'vc',
      kid: `${issuer}#${compatible.kid}`,
      iss: issuer,
    });
    return {
      ...credential,
      proof: {
        type: 'EnvelopedVerifiableCredential',
        id: `data:application/vc+jwt,${jwt}`,
      },
    };
  };

  /**
   * @openapi
   * /host/ping:
   *   get:
   *     tags: [Discovery]
   *     summary: Ping (host root)
   *     description: Root-level liveness check for the host runtime.
   *     responses:
   *       '200': { description: OK }
   *       '503': { description: Service Unavailable }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/ping:
   *   get:
   *     tags: [Discovery]
   *     summary: Ping (host)
   *     description: Canonical health check for the host runtime scoped by coverage scope, version, and host network.
   *     responses:
   *       '200': { description: OK }
   *       '503': { description: Service Unavailable }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/ping:
   *   get:
   *     tags: [Discovery]
   *     summary: Ping (tenant)
   *     description: Health check for a tenant resolved by its CDS path.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/did.json:
   *   get:
   *     tags: [Discovery]
   *     summary: DID document (host)
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: OK }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/did.json:
   *   get:
   *     tags: [Discovery]
   *     summary: DID document (tenant, compatibility alias)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/did.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Resolve the standards-defined path-based did:web document
   *     description: Canonical resolution URL for a tenant whose did:web identifier contains path segments. Returns the same document as the retained .well-known compatibility alias.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/jwks.json:
   *   get:
   *     tags: [Discovery]
   *     summary: JWKS (host)
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: OK }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/jwks.json:
   *   get:
   *     tags: [Discovery]
   *     summary: JWKS (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/openid-configuration:
   *   get:
   *     tags: [Discovery]
   *     summary: OpenID configuration (host)
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: OK }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/openid-configuration:
   *   get:
   *     tags: [Discovery]
   *     summary: OpenID configuration (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/smart-configuration:
   *   get:
   *     tags: [Discovery]
   *     summary: SMART configuration (host)
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: OK }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/smart-configuration:
   *   get:
   *     tags: [Discovery]
   *     summary: SMART configuration (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/legal-participant.vc.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Gaia-X Legal Participant VC (host)
   *     description: Signed JWT envelope with a digest-bound ICA organization credential link when the fiscal identifiers match.
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: OK }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/legal-participant.vc.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Gaia-X Legal Participant VC (tenant)
   *     description: Signed JWT envelope with a digest-bound ICA organization credential link when the fiscal identifiers match.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/service-offering-index.json:
   *   get:
   *     tags: [Discovery]
   *     summary: DSP index service offering (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/service-offering-personal-backup.json:
   *   get:
   *     tags: [Discovery]
   *     summary: DSP personal backup service offering (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/service-offering-research.json:
   *   get:
   *     tags: [Discovery]
   *     summary: DSP research service offering (tenant)
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/{section}/{format}/metadata:
   *   get:
   *     tags: [Discovery]
   *     summary: FHIR CapabilityStatement (tenant)
   *     description: Returns the capability statement for the exact tenant FHIR server base.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *       - in: path
   *         name: section
   *         required: true
   *         schema: { type: string, enum: [individual, digitaltwin, entity] }
   *       - in: path
   *         name: format
   *         required: true
   *         schema: { type: string, enum: [org.hl7.fhir.r4, org.hl7.fhir.r5] }
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/{section}/{format}/.well-known/smart-configuration:
   *   get:
   *     tags: [Discovery]
   *     summary: SMART configuration for one tenant FHIR server base
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *       - in: path
   *         name: section
   *         required: true
   *         schema: { type: string, enum: [individual, digitaltwin, entity] }
   *       - in: path
   *         name: format
   *         required: true
   *         schema: { type: string, enum: [org.hl7.fhir.r4, org.hl7.fhir.r5] }
   *     responses:
   *       '200': { description: OK }
   *       '404': { description: Not Found }
   */

  // Middleware to resolve the tenant vaultId based on path parameters and verify existence.
  const resolveTenant = async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const { tenantId, jurisdiction, version, sector } = req.params;

    // The 'host' is a special case that doesn't use the structured CDS path.
    if (req.path.startsWith('/host')) {
      res.locals.vaultId = 'host';
      // Quick check to ensure host is loaded before proceeding.
      if (!(await tenantsCacheManager.getDidDocument('host'))) {
        return res.status(503).type('text').send('Service Unavailable: Host configuration not loaded.');
      }
      return next();
    }

    // For all standard tenants, all parts of the CDS path are required.
    if (!tenantId || !jurisdiction || !version || !sector) {
      return res.status(400).type('text').send('Bad Request: A valid CDS path is required.');
    }

    const canonicalTenantId = canonicalizeHostedTenantRouteId(tenantId);
    const vaultId = getTenantVaultId(sector, canonicalTenantId);
    
    // Use the public getDidDocument method to check for the tenant's existence.
    // This avoids exposing the entire internal EntityConfig in the middleware.
    const didDocument = await tenantsCacheManager.getDidDocument(vaultId);

    if (!didDocument) {
      console.warn(`[DiscoveryRouter] Tenant not found for vaultId '${vaultId}' constructed from path.`);
      return res.status(404).type('text').send('Not Found');
    }
    
    res.locals.vaultId = vaultId; // Pass the resolved vaultId to the next handler.
    next();
  };
  
  // --- Route Definitions ---
  // Define separate, unambiguous route structures for host and tenants.
  const hostPingPrefix = '/host';
  const hostScopedWellKnownPrefix = '/host/cds-:hostCoverageScope/:version/:hostNetwork/.well-known';
  // This new route aligns with the hosted DID web specification for tenants.
  const tenantDidPrefix = '/:tenantId/cds-:jurisdiction/:version/:sector';
  const tenantWellKnownPrefix = '/:tenantId/cds-:jurisdiction/:version/:sector/.well-known';
  const tenantControllerDidPrefix = '/:tenantId/cds-:jurisdiction/:version/:sector/employee/:memberId/:role';

  /**
   * Resolves the host's root did:web identifier at its standards-defined URL.
   * CDS-scoped discovery remains available below `/host/cds-*`, but a DID such
   * as `did:web:gateway.example` must resolve at `/.well-known/did.json`.
   *
   * @openapi
   * /.well-known/did.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Resolve the root host DID document
   *     responses:
   *       200:
   *         description: Public host DID document
   *       503:
   *         description: Host configuration is not loaded
   */
  router.get('/.well-known/did.json', async (_req, res) => {
    const didDocument = await tenantsCacheManager.getDidDocument('host');
    if (!didDocument) return res.status(503).type('text').send('Service Unavailable');
    return res.json(didDocument);
  });

  /**
   * @openapi
   * /jwks.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Resolve the root host public JWK Set
   *     responses:
   *       200:
   *         description: Public host keys advertised by the root host DID
   *       500:
   *         description: Host keys could not be loaded
   */
  router.get('/jwks.json', async (_req, res) => {
    try {
      return res.json(toPublicJwkSet(await kmsService.getPublicJwks('host')));
    } catch (error) {
      logger.error('Failed to get root host JWKS', error as Error, { vaultId: 'host' });
      return res.status(500).type('text').send('Internal Server Error: Could not retrieve key set.');
    }
  });

  router.get(
    [`${hostPingPrefix}/ping`, `${hostScopedWellKnownPrefix}/ping`, `${tenantWellKnownPrefix}/ping`],
    resolveTenant,
    pingHandler(cryptography),
  );

  router.get(
    [
      `${hostScopedWellKnownPrefix}/did.json`,
      `${tenantDidPrefix}/did.json`,
      `${tenantWellKnownPrefix}/did.json`,
    ],
    resolveTenant,
    async (_req, res) => {
    // The final handler's responsibility is to fetch the specific document it needs.
    const didDocument = await tenantsCacheManager.getDidDocument(res.locals.vaultId);
    // The existence check was already done in resolveTenant, so we can be confident it exists.
    res.json(didDocument);
    },
  );

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/tenant-status.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Read the safe organization tenant and controller lifecycle status
   *     responses:
   *       200:
   *         description: Tenant lifecycle, controller DIDs, public kids and DCR state
   *       404:
   *         description: Tenant is not registered
   */
  router.get(`${tenantWellKnownPrefix}/tenant-status.json`, resolveTenant, async (_req, res) => {
    const status = await tenantStatusService.build(res.locals.vaultId);
    if (!status) return res.status(404).type('text').send('Not Found');
    res.set('Cache-Control', 'no-store');
    return res.json(status);
  });

  /**
   * Resolves a separately governed employee did:web document under the tenant
   * DID. Employees and controllers are read from their protected employee
   * records; only the exact public DID document crosses this boundary.
   */
  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/employee/{memberId}/{role}/did.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Resolve a governed organization employee DID document
   *     responses:
   *       200:
   *         description: Public employee DID document
   *       404:
   *         description: Employee DID is not registered for this tenant
   */
  router.get(`${tenantControllerDidPrefix}/did.json`, resolveTenant, async (req, res) => {
    const employeeDidDocument = await tenantStatusService.resolveEmployeeDidDocument(
      res.locals.vaultId,
      req.params.memberId,
      req.params.role,
    );
    if (!employeeDidDocument) {
      return res.status(404).type('text').send('Not Found');
    }
    return res.json(employeeDidDocument);
  });

  router.get([`${hostScopedWellKnownPrefix}/jwks.json`, `${tenantWellKnownPrefix}/jwks.json`], resolveTenant, async (req, res) => {
    try {
      const vaultId = res.locals.vaultId;
      const jwks = toPublicJwkSet(await kmsService.getPublicJwks(vaultId));
      const entityConfig = await tenantsCacheManager.getTenant(vaultId);
      const legacySignAlg = (entityConfig?.legacyX509DerBase64 || entityConfig?.legacyX509ChainBase64?.length)
        ? (entityConfig?.legacySignAlg || process.env.LEGACY_SIGN_ALG)
        : undefined;
      const legacyX5c = entityConfig?.legacyX509ChainBase64;
      const legacyDerBase64 = entityConfig?.legacyX509DerBase64;
      if (legacySignAlg && legacyDerBase64 && jwks?.keys?.length) {
        const wellKnownBase = vaultId === 'host'
          ? `/host/cds-${req.params.hostCoverageScope}/${req.params.version}/${req.params.hostNetwork}/.well-known`
          : `/${req.params.tenantId}/cds-${req.params.jurisdiction}/${req.params.version}/${req.params.sector}/.well-known`;
        const legacyX5u = `${req.protocol}://${req.get('host')}${wellKnownBase}/x509.der`;
        const combinedChain = legacyDerBase64
          ? [legacyDerBase64, ...(legacyX5c || [])]
          : (legacyX5c || []);
        const uniqueChain = combinedChain.filter((value: string, index: number, self: string[]) => self.indexOf(value) === index);
        for (const key of jwks.keys) {
          if ((key as any).alg === legacySignAlg) {
            (key as any).x5u = legacyX5u;
            if (uniqueChain.length) {
              (key as any).x5c = uniqueChain;
            }
          }
        }
      }
      res.json(jwks);
    } catch (error) {
      // If keys are not found for the entity, it's a server-side issue.
      logger.error('Failed to get JWKS', error as Error, { vaultId: res.locals.vaultId });
      res.status(500).type('text').send('Internal Server Error: Could not retrieve key set.');
    }
  });

  router.get([`${hostScopedWellKnownPrefix}/x509.der`, `${tenantWellKnownPrefix}/x509.der`], resolveTenant, async (req, res) => {
    const vaultId = res.locals.vaultId;
    const entityConfig = await tenantsCacheManager.getTenant(vaultId);
    const derBase64 = entityConfig?.legacyX509DerBase64;
    const chainBase64 = entityConfig?.legacyX509ChainBase64 || [];
    const combined = derBase64 ? [derBase64, ...chainBase64] : chainBase64;
    const uniqueChain = combined.filter((value: string, index: number, self: string[]) => self.indexOf(value) === index);
    if (!uniqueChain.length) {
      return res.status(404).type('text').send('Not Found');
    }
    const derBuffers = uniqueChain.map((entry: string) => Buffer.from(entry, 'base64'));
    const derBytes = Buffer.concat(derBuffers);
    res.type('application/pkix-cert').send(derBytes);
  });

  /**
   * @openapi
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/organization.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Signed organization identity for the host operator
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: ICA-issued credential or host-signed OrganizationCredential with a schema.org Organization subject }
   *       '404': { description: Organization credential unavailable }
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/organization.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Original ICA-issued organization credential for the tenant
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: Original signed OrganizationCredential with a schema.org Organization subject }
   *       '404': { description: Organization credential unavailable }
   */
  router.get([`${hostScopedWellKnownPrefix}/organization.json`, `${tenantWellKnownPrefix}/organization.json`], resolveTenant, async (_req, res, next) => {
    try {
      const vaultId = res.locals.vaultId;
      const entity = await tenantsCacheManager.getTenant(vaultId);
      const issued = getIssuedOrganizationCredential(entity);
      if (issued) return res.type('application/json').send(JSON.stringify(issued));
      const statement = vaultId === 'host'
        ? getSignedHostOrganizationCredential(entity) ?? buildHostOrganizationStatement(entity) : undefined;
      if (!statement) return res.status(404).type('text').send('Not Found');
      return res.json(await signDetachedOrganizationPublication({ ...statement }, statement.issuer, vaultId));
    } catch (error) {
      return next(error);
    }
  });

  const bindPublicOrganizationEvidence = (
    req: express.Request,
    declaration: NonNullable<ReturnType<typeof getParticipantGaiaXCredential>>,
    entity: NonNullable<Parameters<typeof getParticipantGaiaXCredential>[0]>,
  ) => bindOrganizationRegistrationEvidence(
    declaration,
    entity,
    `${req.baseUrl}${req.path.slice(0, req.path.lastIndexOf('/'))}/organization.json`,
    configuredPublicUrl?.origin,
  );

  /**
   * @openapi
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/vc.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Participant-signed Legal Person declaration for the host
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: Credential JSON with a digest-bound ICA link when the fiscal identifiers match }
   *       '404': { description: Legal Person declaration unavailable }
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/vc.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Participant-signed Legal Person declaration for the tenant
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: Credential JSON with a digest-bound ICA link when the fiscal identifiers match }
   *       '404': { description: Legal Person declaration unavailable }
   */
  router.get([`${hostScopedWellKnownPrefix}/vc.json`, `${tenantWellKnownPrefix}/vc.json`], resolveTenant, async (req, res) => {
    const vaultId = res.locals.vaultId;
    const entityConfig = await tenantsCacheManager.getTenant(vaultId);
    const vc = getParticipantGaiaXCredential(entityConfig);
    if (!vc) return res.status(404).type('text').send('Not Found');
    const statement = bindPublicOrganizationEvidence(req, vc, entityConfig) ?? vc;
    return res.json(await signDetachedOrganizationPublication({ ...statement }, statement.issuer, vaultId));
  });

  router.get(
    [`${hostScopedWellKnownPrefix}/self-description.json`, `${tenantWellKnownPrefix}/self-description.json`],
    resolveTenant,
    async (req, res) => {
      const entityConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
      const selfDescription = entityConfig?.selfDescriptionVc;
      if (!selfDescription) return res.status(404).type('text').send('Not Found');
      if (!entityConfig?.didDocument?.id || selfDescription.issuer !== entityConfig.didDocument.id
        || selfDescription.credentialSubject?.id !== selfDescription.issuer) return res.json(selfDescription);
      return res.json(await signDetachedOrganizationPublication(
        { ...selfDescription }, selfDescription.issuer, res.locals.vaultId,
      ));
    },
  );

  router.get([`${hostScopedWellKnownPrefix}/status-list.json`, `${tenantWellKnownPrefix}/status-list.json`], resolveTenant, async (req, res) => {
    try {
      const vaultId = res.locals.vaultId;
      const entityConfig = await tenantsCacheManager.getTenant(vaultId);
      const didDoc = entityConfig?.didDocument;
      if (!entityConfig || !didDoc) {
        return res.status(404).type('text').send('Not Found');
      }

      const legacySignAlg = (entityConfig?.legacyX509DerBase64 || entityConfig?.legacyX509ChainBase64?.length)
        ? (entityConfig?.legacySignAlg || process.env.LEGACY_SIGN_ALG)
        : undefined;
      const verificationMethodId = findSigningMethod(didDoc, legacySignAlg) || (didDoc.assertionMethod?.[0] as string);
      const assertionMethodIds = new Set((didDoc.assertionMethod || [])
        .map((method: any) => typeof method === 'string' ? method : method.id)
        .filter(Boolean));
      const pqcSignMethod = didDoc.verificationMethod?.find((method: any) =>
        assertionMethodIds.has(method.id) && (method.publicKeyJwk as any)?.alg?.startsWith('ML-DSA'))?.id as string | undefined;
      const pqcSignAlg = pqcSignMethod
        ? (didDoc.verificationMethod?.find((method: any) => method.id === pqcSignMethod)?.publicKeyJwk as any)?.alg
        : undefined;
      if (!verificationMethodId && !pqcSignMethod) {
        throw new Error('No assertionMethod found in DID document to sign the status list.');
      }

      const wellKnownBase = vaultId === 'host'
        ? `/host/cds-${req.params.hostCoverageScope}/${req.params.version}/${req.params.hostNetwork}/.well-known`
        : `/${req.params.tenantId}/cds-${req.params.jurisdiction}/${req.params.version}/${req.params.sector}/.well-known`;
      const listUrl = `${req.protocol}://${req.get('host')}${wellKnownBase}/status-list.json`;
      const encodedList = createStatusListEncodedList(STATUS_LIST_BITS);

      const unsignedStatusListVc = buildStatusListCredential({
        issuerDid: didDoc.id,
        listUrl,
        statusPurpose: STATUS_LIST_PURPOSE,
        encodedList,
      });

      let signedStatusListVc = unsignedStatusListVc;
      if (verificationMethodId) {
        signedStatusListVc = await signVerifiableCredential(
          signedStatusListVc,
          verificationMethodId,
          kmsService,
          vaultId,
          { signerAlg: legacySignAlg },
        );
      }
      if (pqcSignMethod && pqcSignMethod !== verificationMethodId) {
        signedStatusListVc = await signVerifiableCredential(
          signedStatusListVc,
          pqcSignMethod,
          kmsService,
          vaultId,
          { signerAlg: pqcSignAlg },
        );
      }

      res.json(signedStatusListVc);
    } catch (error: any) {
      console.error(`[DiscoveryRouter] Failed to generate Status List VC for vaultId '${res.locals.vaultId}':`, error);
      res.status(500).type('text').send('Internal Server Error: ' + error.message);
    }
  });

  router.get([`${hostScopedWellKnownPrefix}/legal-participant.vc.json`, `${tenantWellKnownPrefix}/legal-participant.vc.json`], resolveTenant, async (req, res) => {
    const vaultId = res.locals.vaultId;
    const entity = await tenantsCacheManager.getTenant(vaultId);
    const credential = getParticipantGaiaXCredential(entity);
    if (!credential) return res.status(404).type('text').send('Not Found');
    const { proof, ...statement } = credential;
    const contexts = [...new Set([...(statement['@context'] ?? []), 'https://w3id.org/gaia-x/development#'])];
    const payload = bindPublicOrganizationEvidence(req, credential, entity) ?? { ...statement, '@context': contexts };
    const wrapped = await signGaiaXEnvelopedCredential(payload, vaultId);
    return res.json({ '@context': 'https://www.w3.org/ns/credentials/v2', ...wrapped.proof });
  });

  /**
   * @openapi
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/service-offering-hosting.json:
   *   get:
   *     tags: [Discovery]
   *     summary: Read the signed hosting service offering of the host operator
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: Signed Gaia-X hosting service offering }
   *       '404': { description: Hosting offering is not configured }
   *       '503': { description: Host publication is unavailable }
   */
  router.get(`${hostScopedWellKnownPrefix}/${HOSTING_OFFERING_FILENAME}`, async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');
    const offering = await readHostHostingOffering(req, hostDid.id);
    if (!offering) return res.status(404).type('text').send('Not Found');
    return res.json(await signGaiaXEnvelopedCredential(offering.credential, 'host'));
  });

  router.get(`${tenantWellKnownPrefix}/service-offering-index.json`, resolveTenant, async (req, res) => {
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = tenantConfig ? toProviderDataset(tenantConfig) : null;
    const artifact = dataset ? buildServiceOfferingArtifact(dataset, 'index', buildPublicOrigin(req)) : undefined;
    if (!artifact) return res.status(404).type('text').send('Not Found');
    res.json(await signGaiaXEnvelopedCredential(artifact, res.locals.vaultId));
  });

  router.get(`${tenantWellKnownPrefix}/service-offering-research.json`, resolveTenant, async (req, res) => {
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = tenantConfig ? toProviderDataset(tenantConfig) : null;
    const artifact = dataset ? buildServiceOfferingArtifact(dataset, 'research', buildPublicOrigin(req)) : undefined;
    if (!artifact) return res.status(404).type('text').send('Not Found');
    res.json(await signGaiaXEnvelopedCredential(artifact, res.locals.vaultId));
  });

  router.get(`${tenantWellKnownPrefix}/service-offering-personal-backup.json`, resolveTenant, async (req, res) => {
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = tenantConfig ? toProviderDataset(tenantConfig) : null;
    const artifact = dataset ? buildServiceOfferingArtifact(dataset, 'personal-backup', buildPublicOrigin(req)) : undefined;
    if (!artifact) return res.status(404).type('text').send('Not Found');
    res.json(await signGaiaXEnvelopedCredential(artifact, res.locals.vaultId));
  });

  router.get([`${hostScopedWellKnownPrefix}/openid-configuration`, `${tenantWellKnownPrefix}/openid-configuration`], resolveTenant, (req, res) => {
    const config = discoveryService.getOpenIdConfiguration(res.locals.vaultId);
    if (config) {
      res.json(config);
    } else {
      res.status(404).type('text').send('Not Found');
    }
  });

  router.get([`${hostScopedWellKnownPrefix}/openid-credential-issuer`, `${tenantWellKnownPrefix}/openid-credential-issuer`], resolveTenant, async (req, res) => {
    const config = await discoveryService.getOpenIdCredentialIssuerMetadata(res.locals.vaultId);
    if (config) {
      res.json(config);
    } else {
      res.status(404).type('text').send('Not Found');
    }
  });

  /**
   * @openapi
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/.well-known/dspace-version:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Host DSP version-discovery entrypoint
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200': { description: DSP version metadata returned }
   *       '503': { description: Host not available }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/.well-known/dspace-version:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Hosted tenant DSP version-discovery entrypoint
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: DSP version metadata returned }
   *       '404': { description: Tenant not found }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/dsp/catalog/request:
   *   post:
   *     tags: [Data Catalog Discovery]
   *     summary: Operator DSP catalog request
   *     description: Returns a DCAT catalog with provider datasets and links to the matching tenants' catalog artifacts.
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               filters:
   *                 type: object
   *                 properties:
   *                   sector: { type: string }
   *                   jurisdiction: { type: string }
   *     responses:
   *       '200': { description: DSP catalog response }
   *       '503': { description: Host not available }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/dsp/catalog/dcat.json:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Operator DSP catalog artifact
   *     description: Includes links to the catalog artifacts of discoverable provider tenants.
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *     responses:
   *       '200':
   *         description: DCAT catalog artifact
   *         content:
   *           application/json: { schema: { type: object } }
   *           application/ld+json: { schema: { type: object } }
   *       '503': { description: Host not available }
   *
   * /host/cds-{hostCoverageScope}/{version}/{hostNetwork}/dsp/catalog/datasets/{id}:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Read one provider dataset from operator catalog
   *     parameters:
   *       - $ref: '#/components/parameters/HostCoverageScope'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/HostRegistrySector'
   *       - in: path
   *         name: id
   *         required: true
   *         schema: { type: string }
   *     responses:
   *       '200': { description: Dataset found }
   *       '404': { description: Dataset not found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/dsp/catalog/request:
   *   post:
   *     tags: [Data Catalog Discovery]
   *     summary: Hosted provider catalog request (tenant scoped)
   *     description: Includes published research dataset metadata and linked data services for the resolved tenant.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200': { description: DSP catalog response }
   *       '404': { description: Tenant not found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/dsp/catalog/dcat.json:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Hosted provider DSP catalog artifact
   *     description: Includes published research dataset metadata and linked data services. Archived catalogue records are excluded.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200':
   *         description: DCAT catalog artifact
   *         content:
   *           application/json: { schema: { type: object } }
   *           application/ld+json: { schema: { type: object } }
   *       '404': { description: Tenant not found }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/dsp/catalog/offerings.json:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Read an operational tenant's published offerings
   *     security: []
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *     responses:
   *       '200':
   *         description: Public offering projection, which may be empty before the first publication.
   *         headers:
   *           Cache-Control: { schema: { type: string, enum: [no-store] } }
   *         content:
   *           application/json:
   *             schema: { type: array, items: { type: object } }
   *       '404': { description: Tenant unavailable or jurisdiction mismatch. }
   *
   * /{tenantId}/cds-{jurisdiction}/{version}/{sector}/dsp/catalog/datasets/{id}:
   *   get:
   *     tags: [Data Catalog Discovery]
   *     summary: Read one provider dataset from hosted tenant catalog
   *     description: Reads a provider dataset or the public metadata of a currently published research dataset.
   *     parameters:
   *       - $ref: '#/components/parameters/TenantId'
   *       - $ref: '#/components/parameters/Jurisdiction'
   *       - $ref: '#/components/parameters/Version'
   *       - $ref: '#/components/parameters/Sector'
   *       - in: path
   *         name: id
   *         required: true
   *         schema: { type: string }
   *     responses:
   *       '200': { description: Dataset found }
   *       '404': { description: Not found }
   */
  // --- DSP catalog endpoints (synchronous/public discovery) ---
  router.post(buildGatewayDataspaceCatalogRequestPath({
    participantId: 'host',
    jurisdiction: ':hostCoverageScope',
    version: ':version',
    hostNetwork: ':hostNetwork',
  }), async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');

    const allTenants = await tenantsCacheManager.listAutodiscoverableTenants();
    const datasets = filterProviderDatasets(allTenants
      .map(toProviderDataset)
      .filter((d): d is ProviderDataset => !!d));

    const filtered = filterDatasets(datasets, req.body?.filters);
    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      participantId: 'host',
      jurisdiction: req.params.hostCoverageScope,
      version: req.params.version,
      hostNetwork: req.params.hostNetwork,
    }));
    const hosting = await readHostHostingOffering(req, hostDid.id);
    res.json(buildHostCatalog(catalogBaseUrl, publicOrigin, filtered, hosting?.service));
  });

  router.get(buildGatewayDataspaceVersionPath({
    participantId: 'host',
    jurisdiction: ':hostCoverageScope',
    version: ':version',
    hostNetwork: ':hostNetwork',
  }), async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');

    res.json(buildGatewayDataspaceVersionMetadata(buildGatewayDataspaceBasePath({
      participantId: 'host',
      jurisdiction: req.params.hostCoverageScope,
      version: req.params.version,
      hostNetwork: req.params.hostNetwork,
    })));
  });

  /**
   * @openapi
   * /api/dataspace-discovery/organization:
   *   get:
   *     tags: [Discovery]
   *     summary: Find one registered organization by exact domain and sector
   *     parameters:
   *       - { name: domain, in: query, required: true, schema: { type: string } }
   *       - { name: sector, in: query, required: true, schema: { type: string } }
   *     responses:
   *       200: { description: Verified public identity or a null match }
   *       400: { description: Invalid domain or unsupported sector }
   *       503: { description: Organization verification unavailable }
   */
  router.get('/api/dataspace-discovery/organization', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!organizationRecipient) return res.status(503).json({ error: 'organization_verification_unavailable' });
    try {
      const match = await organizationRecipient({ domain: req.query.domain, sector: req.query.sector });
      return res.json({ match });
    } catch (error) {
      // Only input validation may return 400; all authority failures fail closed.
      if (error instanceof TypeError && error.message.startsWith('Organization recipient search requires')) {
        return res.status(400).json({ error: 'invalid_organization_search' });
      }
      return res.status(503).json({ error: 'organization_verification_unavailable' });
    }
  });

  /**
   * @openapi
   * /api/dataspace-discovery/providers:
   *   post:
   *     tags:
   *       - Discovery
   *     summary: Resolve published service providers for backend/BFF consumption
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *     responses:
   *       '200': { description: Normalized autodiscovery DTOs returned }
   *       '503': { description: Host DID document is unavailable }
   */
  router.post('/api/dataspace-discovery/providers', async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');

    const publicOrigin = buildPublicOrigin(req);
    const autodiscoverableTenants = await tenantsCacheManager.listAutodiscoverableTenants();
    const datasets = filterProviderDatasets(autodiscoverableTenants
      .map(toProviderDataset)
      .filter((d): d is ProviderDataset => !!d));

    const providerCapability = String(req.body?.providerCapability || '').trim();
    const hostMatch = await buildHostDiscoveryMatch(
      hostDid.id,
      publicOrigin,
      autodiscoverableTenants,
      providerCapability ? [providerCapability] : [],
      {
        hostCoverageScope: req.body?.hostCoverageScope || req.body?.coverageScope,
        hostNetwork: req.body?.hostNetwork || req.body?.hostNetworkOrBusinessSector,
        version: req.body?.version || 'v1',
      },
    );
    const providers = buildNormalizedPublishedProviderMatches(
      datasets,
      hostMatch,
      publicOrigin,
      {
        sector: req.body?.sector,
        providerCapability,
        jurisdiction: req.body?.jurisdiction,
        coverageScope: req.body?.coverageScope,
      },
    );

    res.json({
      providers,
      hostingOperators: [hostMatch],
    });
  });

  /**
   * Public, read-only projection of active dataset notifications. For donation
   * topics, view "publishers" lists verified centres with active collection
   * services even before publication. Both views receive public topic names.
   * Subscriber identity and preferences remain in the consuming BFF.
   * @openapi
   * /api/public-notifications/search:
   *   post:
   *     tags: [Discovery]
   *     summary: Find active public notices or verified donation publishers
   *     security: []
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [datasetNames]
   *             properties:
   *               datasetNames:
   *                 type: array
   *                 minItems: 1
   *                 maxItems: 50
   *                 items: { type: string }
   *               view: { type: string, enum: [publishers], description: List active publishers for donation topics }
   *               scope:
   *                 type: object
   *                 additionalProperties: false
   *                 required: [jurisdiction, sector]
   *                 properties:
   *                   jurisdiction: { type: string, example: CA-BC }
   *                   sector: { type: string, example: animal-care }
   *                   organization: { type: string, example: 'urn:org:bn:clinic-example' }
   *               version:
   *                 type: object
   *                 additionalProperties: false
   *                 required: [publicationSecond]
   *                 description: Exact public revision. Requires one dataset and the legal organization in scope.
   *                 properties:
   *                   notificationId: { type: string, example: notice-1 }
   *                   publicationSecond: { type: integer, minimum: 1, example: 1798500000 }
   *             example:
   *               datasetNames: [ca-bc_animal-care_public_blood-donation_dog_alert]
   *               scope: { jurisdiction: CA-BC, sector: animal-care, organization: 'urn:org:bn:clinic-example' }
   *               version: { notificationId: notice-1, publicationSecond: 1798500000 }
   *     responses:
   *       '200':
   *         description: Active notifications or verified publishers and their supported topics
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - type: object
   *                   required: [notifications]
   *                   properties:
   *                     notifications:
   *                       type: array
   *                       items:
   *                         type: object
   *                         properties:
   *                           publicationSecond:
   *                             type: integer
   *                             description: Allocated UTC epoch second when exact version content is retained.
   *                           publicationVersion: { type: string, description: Stored revision identifier for exact readback }
   *                           organization: { type: string, description: Legal organization when scope is supplied }
   *                           jurisdiction: { type: string }
   *                           sector: { type: string }
   *                 - type: object
   *                   required: [publishers]
   *                   properties:
   *                     publishers:
   *                       type: array
   *                       items:
   *                         type: object
   *                         required: [issuerDid, issuerName, datasetNames]
   *                         properties:
   *                           issuerDid: { type: string }
   *                           issuerName: { type: string }
   *                           datasetNames: { type: array, items: { type: string } }
   *                           organization: { type: string, description: Legal organization when scope is supplied }
   *                           jurisdiction: { type: string }
   *                           sector: { type: string }
   *       '400': { description: Invalid view, public topics, scope or version }
   *       '404': { description: Exact public revision unavailable in this scope }
   *       '503': { description: Host publication is unavailable }
   */
  router.post(publicNotificationSearchPath, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');
    const datasetNames = Array.from(new Set((Array.isArray(req.body?.datasetNames) ? req.body.datasetNames : [])
      .map((value: unknown) => String(value || '').trim().toLowerCase())
      .filter((value: string) => /^[a-z0-9-]+(?:_[a-z0-9-]+)+$/.test(value)))) as string[];
    if (!datasetNames.length || datasetNames.length > 50) {
      return res.status(400).json({ error: 'datasetNames must contain between 1 and 50 valid public topics.' });
    }
    let selection: ReturnType<typeof parsePublicNoticeSelection>;
    try { selection = parsePublicNoticeSelection(req.body?.scope, req.body?.version, datasetNames.length); }
    catch { return res.status(400).json({error:'Invalid public publication scope or version.'}); }
    const {scope, version: exactVersion} = selection;
    const view = req.body?.view;
    const publisherView = view === 'publishers';
    if (publisherView && exactVersion) return res.status(400).json({error:'A version requires a publication search.'});
    if (view !== undefined && !publisherView) {
      return res.status(400).json({ error: 'The supported explicit view is publishers.' });
    }
    if (publisherView && !datasetNames.every(dataset => {
      try {
        return Boolean(donationServiceTypeForDataset(assertPublicNotificationDatasetName(dataset)));
      } catch {
        return false;
      }
    })) {
      return res.status(400).json({ error: 'Publisher discovery requires valid donation topics.' });
    }
    const requested = new Set(datasetNames);
    const now = Date.now();
    const publishers: ({issuerDid: string; issuerName: string; datasetNames: string[]; organization?: string; jurisdiction?: string; sector?: string})[] = [];
    const notifications: any[] = [];
    for (const tenant of await tenantsCacheManager.listAutodiscoverableTenants()) {
      const tenantId = String(tenant?.claims?.[SchemaOrgOrganizationClaim.AlternateName] || '').trim();
      const sector = parseCategory(getTenantServiceClaim(tenant, SchemaOrgServiceClaim.Category));
      const issuerDid = String(tenant?.didDocument?.id || '').trim();
      if (!tenantId || !sector || !issuerDid.startsWith('did:')) continue;
      const issuerReference = `Organization/${tenantId}`;
      const vaultId = getTenantVaultId(sector, tenantId);
      const collectionName = String(tenant?.collectionName || await tenantsCacheManager.getCollectionName(vaultId) || '');
      if (!collectionName) continue;
      const tenantJurisdiction = String(await tenantsCacheManager.getTenantJurisdiction(vaultId) || '').toUpperCase();
      if (!tenantJurisdiction || (scope && (scope.jurisdiction !== tenantJurisdiction || scope.sector !== sector))) continue;
      let organization: string | undefined;
      if (scope) {
        try { organization = resolveLedgerOrganizationId(tenant.claims); } catch { continue; }
        if (scope.organization && scope.organization !== organization) continue;
      }
      const datasetPrefix = `${tenantJurisdiction.toLowerCase()}_${sector}${sector === 'public-health' ? '_' : '_public_'}`;
      const donationDatasets = datasetNames.filter(dataset => dataset.startsWith(datasetPrefix) && donationServiceTypeForDataset(dataset));
      const donationTypes = donationDatasets.length
        ? await publishedDonationServiceTypes(vaultRepository, kmsService, {collectionName, vaultId, issuerDid, jurisdiction: tenantJurisdiction})
        : undefined;
      const issuerName = String(tenant?.claims?.[SchemaOrgOrganizationClaim.Name] || tenantId);
      if (publisherView) {
        const availableTopics = donationDatasets.filter(dataset => {
          const type = donationServiceTypeForDataset(dataset);
          return type && donationTypes?.has(type);
        });
        if (availableTopics.length) publishers.push({
          issuerDid, issuerName, datasetNames: availableTopics,
          ...(scope ? {organization, jurisdiction:tenantJurisdiction, sector} : {}),
        });
        continue;
      }
      const readNotice = (id: string) => vaultRepository.get<PublicNoticeVersionDocument>(collectionName, id, 'care-communication-requests');
      const readClaims = async (record: ConfidentialStorageDoc) =>
        readClaimsOnlyContent(await kmsService.unprotectConfidentialData<unknown>(record, vaultId));
      const one = (claims: FlatClaims, name: string) => {
        const value = claims[name];
        const values = (Array.isArray(value) ? value : [value]).map(String).map(item => item.trim()).filter(Boolean);
        return value !== undefined && values.length === 1 ? values[0] : '';
      };
      const available = (claims: FlatClaims) => {
        const dataset = one(claims, PublicAlertOperationalClaim.DatasetName).toLowerCase();
        const donationType = donationServiceTypeForDataset(dataset);
        return requested.has(dataset) && dataset.startsWith(datasetPrefix)
          && (!donationType || donationTypes?.has(donationType))
          && one(claims, CommunicationRequestClaim.InformationProvider) === issuerReference
          && one(claims, CommunicationRequestClaim.Status) === 'active'
          && Date.parse(one(claims, CommunicationRequestClaim.AuthoredOn)) <= now
          && now < Date.parse(one(claims, CommunicationRequestClaim.OccurrencePeriodEnd));
      };
      let head: PublicNoticeVersionDocument | undefined;
      let records: PublicNoticeVersionDocument[];
      if (exactVersion) {
        const noticeId = exactVersion.notificationId
          ?? await findPublicNoticeIdBySecond(vaultRepository, collectionName, exactVersion.publicationSecond);
        if (!noticeId) continue;
        head = await readNotice(noticeId);
        if (!head || head.id !== noticeId) continue;
        const headClaims = await readClaims(head).catch(() => undefined);
        if (!headClaims || !available(headClaims)) continue;
        const selected = await readActivePublicNoticeRevision(head, exactVersion.publicationSecond, sequence => {
          const address = publicNoticeRevisionAddress(noticeId, sequence);
          return vaultRepository.get<PublicNoticeVersionDocument>(collectionName, address.documentId, address.sectionId);
        });
        records = selected ? [selected] : [];
      } else {
        records = await vaultRepository.listContainersInSection<PublicNoticeVersionDocument>(collectionName, 'care-communication-requests');
      }
      if (!records.length) continue;
      const documentRecords = exactVersion || records.every(record => record.payloadRetained) ? []
        : await vaultRepository.listContainersInSection<ConfidentialStorageDoc>(collectionName, 'organization-document-references');
      const documents = new Map<string, FlatClaims>();
      for (const record of documentRecords) {
        try {
          const content = await kmsService.unprotectConfidentialData<any>(record, vaultId);
          const claims = readClaimsOnlyContent(content);
          if (claims) documents.set(record.id, claims);
        } catch { continue; }
      }
      for (const record of records) {
        try {
          const claims = await readClaims(record);
          if (!claims || !available(claims)) continue;
          const get = (name: string) => one(claims, name);
          const publicationVersion = get('CommunicationRequest.meta.versionId');
          if (exactVersion && (!publicationVersion || !record.payloadRetained)) continue;
          const datasetName = get(PublicAlertOperationalClaim.DatasetName).toLowerCase();
          const publishedAt = get(CommunicationRequestClaim.AuthoredOn);
          const validUntil = get(CommunicationRequestClaim.OccurrencePeriodEnd);
          const payloadId = get(CommunicationRequestClaim.PayloadReference).replace(/^DocumentReference\//u, '');
          let payloadClaims = documents.get(payloadId);
          if (record.payloadRetained) {
            const address = publicNoticePayloadRevisionAddress(record.id, record.sequence);
            const stored = await vaultRepository.get<ConfidentialStorageDoc>(collectionName, address.documentId, address.sectionId);
            payloadClaims = stored ? await readClaims(stored) ?? undefined : undefined;
          }
          const rawPayloadContentType = payloadClaims?.[DocumentReferenceClaim.ContentType];
          const payloadContentType = String(Array.isArray(rawPayloadContentType) ? rawPayloadContentType[0] || '' : rawPayloadContentType || '').trim();
          const payloadData = Array.isArray(payloadClaims?.[DocumentReferenceClaim.ContentData])
            ? String(payloadClaims?.[DocumentReferenceClaim.ContentData]?.[0] || '')
            : String(payloadClaims?.[DocumentReferenceClaim.ContentData] || '');
          if (payloadContentType !== 'text/markdown' || !payloadData) continue;
          if (head) {
            const current = await readNotice(head.id);
            if (!current || current.sequence !== head.sequence || current.publicationSecond !== head.publicationSecond) continue;
          }
          const attachments = claims[CommunicationRequestClaim.About];
          notifications.push({
            notificationId: record.id, datasetName,
            ...(scope ? {organization, jurisdiction:tenantJurisdiction, sector} : {}),
            ...(exactVersion ? {publicationVersion} : {}),
            ...(record.payloadRetained && Number.isSafeInteger(record.publicationSecond) && record.publicationSecond! > 0
              ? {publicationSecond: record.publicationSecond} : {}),
            issuerReference, issuerDid, status: 'active',
            issuerName,
            subject: get(CommunicationRequestClaim.Note),
            bodyMarkdown: Buffer.from(payloadData, 'base64').toString('utf8'),
            attachmentReferences: (Array.isArray(attachments) ? attachments : attachments === undefined ? [] : [attachments]).map(String),
            locations: [tenantJurisdiction],
            publishedAt, validUntil,
          });
        } catch {
          continue;
        }
      }
    }
    if (publisherView) {
      publishers.sort((left, right) => left.issuerName.localeCompare(right.issuerName) || left.issuerDid.localeCompare(right.issuerDid));
      return res.json({ publishers });
    }
    if (exactVersion && notifications.length !== 1) return res.status(404).json({error:'Public publication version unavailable.'});
    notifications.sort((left, right) => String(right.publishedAt).localeCompare(String(left.publishedAt)));
    return res.json({ notifications });
  });

  router.get(buildGatewayDataspaceCatalogArtifactPath({
    participantId: 'host',
    jurisdiction: ':hostCoverageScope',
    version: ':version',
    hostNetwork: ':hostNetwork',
  }), async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');

    const allTenants = await tenantsCacheManager.listAutodiscoverableTenants();
    const datasets = filterProviderDatasets(allTenants
      .map(toProviderDataset)
      .filter((d): d is ProviderDataset => !!d));
    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      participantId: 'host',
      jurisdiction: req.params.hostCoverageScope,
      version: req.params.version,
      hostNetwork: req.params.hostNetwork,
    }));
    const hosting = await readHostHostingOffering(req, hostDid.id);
    sendDcatArtifact(req, res, buildHostCatalog(catalogBaseUrl, publicOrigin, datasets, hosting?.service));
  });

  router.get(buildGatewayDataspaceCatalogDatasetPath({
    participantId: 'host',
    jurisdiction: ':hostCoverageScope',
    version: ':version',
    hostNetwork: ':hostNetwork',
  }, ':id'), async (req, res) => {
    if (!(await isDiscoveryPublicationOperational('host'))) {
      return res.status(503).type('text').send('Service Unavailable');
    }
    const hostDid = await tenantsCacheManager.getDidDocument('host');
    if (!hostDid?.id) return res.status(503).type('text').send('Service Unavailable');

    const allTenants = await tenantsCacheManager.listAutodiscoverableTenants();
    const datasets = filterProviderDatasets(allTenants
      .map(toProviderDataset)
      .filter((d): d is ProviderDataset => !!d));
    const dataset = datasets.find((d) => d.datasetId === req.params.id);
    if (!dataset) return res.status(404).type('text').send('Not Found');

    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      participantId: 'host',
      jurisdiction: req.params.hostCoverageScope,
      version: req.params.version,
      hostNetwork: req.params.hostNetwork,
    }));
    const [single] = buildCatalog(catalogBaseUrl, publicOrigin, [dataset])['dcat:dataset'];
    res.json(single);
  });

  router.get(buildGatewayDataspaceVersionPath({
    tenantId: ':tenantId',
    jurisdiction: ':jurisdiction',
    version: ':version',
    sector: ':sector',
  }), resolveTenant, async (req, res) => {
    if (!(await isDiscoveryPublicationOperational(res.locals.vaultId))) {
      return res.status(404).type('text').send('Not Found');
    }

    res.json(buildGatewayDataspaceVersionMetadata(buildGatewayDataspaceBasePath({
      tenantId: req.params.tenantId,
      jurisdiction: req.params.jurisdiction,
      version: req.params.version,
      sector: req.params.sector,
    })));
  });

  router.post(buildGatewayDataspaceCatalogRequestPath({
    tenantId: ':tenantId',
    jurisdiction: ':jurisdiction',
    version: ':version',
    sector: ':sector',
  }), resolveTenant, async (req, res) => {
    if (!(await isDiscoveryPublicationOperational(res.locals.vaultId))) {
      return res.status(404).type('text').send('Not Found');
    }
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = toProviderDataset(tenantConfig);
    if (!dataset) return res.status(404).type('text').send('Not Found');
    const filtered = filterDatasets([dataset], req.body?.filters);

    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      tenantId: req.params.tenantId,
      jurisdiction: req.params.jurisdiction,
      version: req.params.version,
      sector: req.params.sector,
    }));
    const services = filtered.length ? await tenantCommercialCatalogueService(req, res.locals.vaultId, dataset) : [];
    const research = filtered.length ? await tenantPublishedResearch(req, res.locals.vaultId, catalogBaseUrl, dataset) : undefined;
    const donations = filtered.length
      ? await tenantDonationNoticeCatalogue(req, res.locals.vaultId, dataset, publicOrigin) : undefined;
    res.set('Cache-Control', 'no-store').json(buildCatalog(catalogBaseUrl, publicOrigin, filtered, services, research, donations));
  });

  router.get(buildGatewayDataspaceCatalogArtifactPath({
    tenantId: ':tenantId',
    jurisdiction: ':jurisdiction',
    version: ':version',
    sector: ':sector',
  }), resolveTenant, async (req, res) => {
    if (!(await isDiscoveryPublicationOperational(res.locals.vaultId))) {
      return res.status(404).type('text').send('Not Found');
    }
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = toProviderDataset(tenantConfig);
    if (!dataset) return res.status(404).type('text').send('Not Found');

    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      tenantId: req.params.tenantId,
      jurisdiction: req.params.jurisdiction,
      version: req.params.version,
      sector: req.params.sector,
    }));
    const [services, research, donations] = await Promise.all([
      tenantCommercialCatalogueService(req, res.locals.vaultId, dataset),
      tenantPublishedResearch(req, res.locals.vaultId, catalogBaseUrl, dataset),
      tenantDonationNoticeCatalogue(req, res.locals.vaultId, dataset, publicOrigin),
    ]);
    res.set('Cache-Control', 'no-store');
    sendDcatArtifact(req, res, buildCatalog(catalogBaseUrl, publicOrigin, [dataset], services, research, donations));
  });

  const offeringsPath = buildGatewayDataspaceOfferingCatalogPath({
    tenantId: ':tenantId', jurisdiction: ':jurisdiction', version: ':version', sector: ':sector',
  });
  router.get(offeringsPath, resolveTenant, async (req, res) => {
    const { vaultId } = res.locals;
    const jurisdiction = await tenantsCacheManager.getTenantJurisdiction(vaultId);
    if (!offeringCatalog || vaultId === 'host' || jurisdiction?.toUpperCase() !== req.params.jurisdiction.toUpperCase()
      || !(await isDiscoveryPublicationOperational(vaultId))) {
      return res.status(404).type('text').send('Not Found');
    }
    res.set('Cache-Control', 'no-store').json(await offeringCatalog.read(vaultId));
  });

  router.get(buildGatewayDataspaceCatalogDatasetPath({
    tenantId: ':tenantId',
    jurisdiction: ':jurisdiction',
    version: ':version',
    sector: ':sector',
  }, ':id'), resolveTenant, async (req, res) => {
    if (!(await isDiscoveryPublicationOperational(res.locals.vaultId))) {
      return res.status(404).type('text').send('Not Found');
    }
    const tenantConfig = await tenantsCacheManager.getTenant(res.locals.vaultId);
    const dataset = toProviderDataset(tenantConfig);
    if (!dataset) return res.status(404).type('text').send('Not Found');

    const publicOrigin = buildPublicOrigin(req);
    const catalogBaseUrl = buildAbsoluteUrl(publicOrigin, buildGatewayDataspaceCatalogCollectionPath({
      tenantId: req.params.tenantId,
      jurisdiction: req.params.jurisdiction,
      version: req.params.version,
      sector: req.params.sector,
    }));
    if (req.params.id.startsWith('research:')) {
      res.set('Cache-Control', 'no-store');
      const research = await tenantPublishedResearch(req, res.locals.vaultId, catalogBaseUrl, dataset);
      const resource = research?.datasets.find(entry => `research:${entry['dcterms:identifier']}` === req.params.id);
      if (!resource) return res.status(404).type('text').send('Not Found');
      return res.json({ '@context': buildCatalog(catalogBaseUrl, publicOrigin, [])['@context'], ...resource });
    }
    if (dataset.datasetId !== req.params.id) return res.status(404).type('text').send('Not Found');
    const [single] = buildCatalog(catalogBaseUrl, publicOrigin, [dataset])['dcat:dataset'];
    res.json(single);
  });

  // --- FHIR-Specific Endpoints ---
  const checkFhirSector = async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const sector = await tenantsCacheManager.getTenantSector(res.locals.vaultId);
    if (isFhirSector(sector)) {
      return next();
    }
    res.status(404).type('text').send('Not Found');
  };

  router.get([`${hostScopedWellKnownPrefix}/smart-configuration`, `${tenantWellKnownPrefix}/smart-configuration`], resolveTenant, checkFhirSector, async (req, res) => {
    const config = await discoveryService.getSmartConfiguration(res.locals.vaultId);
    if (config) {
      res.json(config);
    } else {
      res.status(404).type('text').send('Not Found');
    }
  });
  
  const tenantFhirBasePath = '/:tenantId/cds-:jurisdiction/:version/:sector/:section/:format';

  /** Publishes discovery for the exact tenant, sector, section and FHIR format base. */
  router.get(`${tenantFhirBasePath}/metadata`, resolveTenant, checkFhirSector, async (req, res) => {
    const statement = await discoveryService.getCapabilityStatement(res.locals.vaultId, {
      section: req.params.section,
      format: req.params.format,
    });
    if (statement) {
      res.json(statement);
    } else {
      res.status(404).type('text').send('Not Found');
    }
  });

  router.get(`${tenantFhirBasePath}/.well-known/smart-configuration`, resolveTenant, checkFhirSector, async (req, res) => {
    const config = await discoveryService.getSmartConfiguration(res.locals.vaultId, {
      section: req.params.section,
      format: req.params.format,
    });
    if (config) {
      res.json(config);
    } else {
      res.status(404).type('text').send('Not Found');
    }
  });
  return router;
}
