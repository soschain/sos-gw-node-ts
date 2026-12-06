import { assertTenantClearingHouseTrust as assertPinnedTenantTrust, type TenantClearingHouseTrust } from 'antifraud-data-utils-ts/clearing-house';
export type { TenantClearingHouseTrust } from 'antifraud-data-utils-ts/clearing-house';

/** Deployment-owned trust selection; callers never supply endpoints or keys. */
export function resolveConfiguredClearingHouseTrust(tenantDid: string): TenantClearingHouseTrust {
  const trust = configuredTrust(tenantDid);
  if (!trust) throw new Error('No Clearing House trust configured for this tenant.');
  return trust;
}

function configuredTrust(tenantDid: string): (TenantClearingHouseTrust & {
  workforceSources?: Record<string, TenantClearingHouseTrust>;
  equipmentSources?: Record<string, TenantClearingHouseTrust>;
}) | undefined {
  const entries = JSON.parse(process.env.CLEARING_HOUSE_TENANTS_JSON || '{}');
  return Object.hasOwn(entries, tenantDid) ? entries[tenantDid] : undefined;
}

export function configuredWorkforceTrust(tenantDid: string, clinicDid: string): TenantClearingHouseTrust | undefined {
  const sources = configuredTrust(tenantDid)?.workforceSources;
  return sources && Object.hasOwn(sources, clinicDid) ? sources[clinicDid] : undefined;
}

export function configuredEquipmentTrust(tenantDid: string, ownerDid: string): TenantClearingHouseTrust | undefined {
  const sources = configuredTrust(tenantDid)?.equipmentSources;
  return sources && Object.hasOwn(sources, ownerDid) ? sources[ownerDid] : undefined;
}

export function resolveConfiguredWorkforceTrust(tenantDid: string, clinicDid: string): TenantClearingHouseTrust {
  const trust = configuredWorkforceTrust(tenantDid, clinicDid);
  if (!trust) throw new Error('No workforce verifier is configured for this clinic.');
  return trust;
}

/** Loopback HTTP is available only to an explicitly opted-in local test. */
export function assertTenantClearingHouseTrust(trust: TenantClearingHouseTrust, tenantDid: string, allowLocalTestEndpoint = false): URL {
  return assertPinnedTenantTrust(trust, tenantDid, allowLocalTestEndpoint && process.env.NODE_ENV === 'test');
}
