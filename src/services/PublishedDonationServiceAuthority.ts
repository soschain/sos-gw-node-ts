import { HealthcareServiceClaim } from 'fhir-data-utils-ts/claims';
import { BloodDonationServiceType } from 'fhir-data-utils-ts/terminology-models';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import {
  ClaimsDirectoryServiceSchemaorg as ServiceClaim,
  ClaimsPlaceSchemaorg as PlaceClaim,
  normalizeDirectoryFlatClaimsResource,
} from 'sos-data-utils-ts/place-service-directory';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { readClaimsOnlyContent } from '../utils/fhir-flat-claims';

export function donationServiceTypeForDataset(dataset: string): string | undefined {
  if (dataset.includes('_health-care_public_blood-donation_whole-blood_')) return BloodDonationServiceType.WholeBlood;
  if (dataset.endsWith('_health-care_public_blood-donation_plasmapheresis')) return BloodDonationServiceType.Plasma;
  return undefined;
}

/** A verified publishing tenant must still have a current offering for the collection modality. */
export async function publishedDonationServiceTypes(
  repository: IVaultRepository,
  kms: IKmsService,
  tenant: Readonly<{collectionName: string; vaultId: string; issuerDid: string; jurisdiction: string}>,
): Promise<ReadonlySet<string>> {
  const activeSection = async (section: string) => {
    const records = await repository.listContainersInSection<ConfidentialStorageDoc>(tenant.collectionName, section);
    const active = records.filter(record => record.status === 'active');
    const opened = await Promise.all(active.map(async record => {
      try {
        return [record.id, await kms.unprotectConfidentialData<unknown>(record, tenant.vaultId)] as const;
      } catch {
        return undefined;
      }
    }));
    return new Map(opened.flatMap(value => value ? [value] : []));
  };
  const [clinicalServices, publicServices, places] = await Promise.all([
    activeSection('healthcare-services'), activeSection('services'), activeSection('places'),
  ]);
  const verified = new Set<string>();
  const activeLocations = new Set<string>();
  for (const [id, content] of places) {
    const place = directoryClaims(id, content, 'Place');
    if (place?.[PlaceClaim.ownerIdentifier]?.[0] !== tenant.issuerDid) continue;
    const jurisdiction = place[PlaceClaim.addressRegion]?.[0] || place[PlaceClaim.addressCountry]?.[0];
    if (jurisdiction?.toUpperCase() === tenant.jurisdiction.toUpperCase()) activeLocations.add(id);
  }
  for (const [id, content] of clinicalServices) {
    const clinical = readClaimsOnlyContent(content);
    const listing = directoryClaims(id, publicServices.get(id), 'Service');
    if (!listing || clinical?.[HealthcareServiceClaim.Active]?.[0] !== 'true') continue;
    const department = clinical[HealthcareServiceClaim.Organization]?.[0];
    if (department !== `Organization/${listing[ServiceClaim.providerIdentifier]?.[0]}`) continue;
    const publishedLocations = listing[ServiceClaim.placeIdentifier] ?? [];
    if (!publishedLocations.some(place => activeLocations.has(place) && clinical[HealthcareServiceClaim.Location]?.includes(`Location/${place}`))) continue;
    for (const type of clinical[HealthcareServiceClaim.ServiceType] ?? []) {
      if (listing[ServiceClaim.serviceType]?.includes(type)) verified.add(type);
    }
  }
  return verified;
}

function directoryClaims(id: string, content: unknown, type: 'Place' | 'Service') {
  if (!content || typeof content !== 'object' || !('resource' in content)) return undefined;
  try {
    const record = normalizeDirectoryFlatClaimsResource(content.resource);
    return record.resourceType === type && record.id === id ? record.meta.claims : undefined;
  } catch {
    return undefined;
  }
}
