import { CommunicationClaim } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { canonicalizeFhirClaims, normalizeContextualizedClaims } from './claims';

export function normalizeCommunicationStorageClaims(rawClaims: Record<string, unknown> | undefined): Record<string, string> {
  if (!rawClaims || typeof rawClaims !== 'object' || Array.isArray(rawClaims)) {
    throw new ManagerError('Communication requires resource.meta.claims.', IssueType.Required);
  }
  const normalized = canonicalizeFhirClaims(
    normalizeContextualizedClaims(rawClaims as Record<string, any>),
    Format.FHIR_API,
  );
  const allowed = new Set<string>(['@context', '@type', ...Object.values(CommunicationClaim)]);
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(normalized)) {
    if (!allowed.has(name) && name.startsWith(`Communication.`)) {
      throw new ManagerError(`Unsupported Communication claim '${name}'.`, IssueType.Invalid);
    }
    if (!allowed.has(name)) continue;
    if (typeof value !== 'string' || !value.trim()) {
      throw new ManagerError(`Communication claim '${name}' must be a non-empty string.`, IssueType.Invalid);
    }
    result[name] = value.trim();
  }
  return result;
}

export function readCommunicationStorageClaims(content: unknown): Record<string, string> {
  if (!content || typeof content !== 'object' || Array.isArray(content)) {
    throw new ManagerError(
      'Historical native Communication requires an explicit recoverable migration.',
      IssueType.Invalid,
    );
  }
  const value = content as Record<string, unknown>;
  if (Object.keys(value).length !== 1 || !value.claims || typeof value.claims !== 'object' || Array.isArray(value.claims)) {
    throw new ManagerError(
      'Historical native Communication requires an explicit recoverable migration.',
      IssueType.Invalid,
    );
  }
  return normalizeCommunicationStorageClaims(value.claims as Record<string, unknown>);
}
