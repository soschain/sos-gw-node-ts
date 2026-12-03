import { IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { ObservationClaim, type VitalSignObservationGraph } from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { normalizeIncidentHeartRateClaims, type IncidentDeviceBinding } from './incident-device-heart-rate';

export type IncidentDeviceUploadScope = Readonly<{
  tenantId: string;
  jurisdiction: string;
  sector: string;
  /** Derived from verified actor and client authentication by the transport. */
  actorDid: string;
  clientId: string;
  subjectDid: string;
  deviceId: string;
}>;

export type IncidentDeviceUploadGrant = Readonly<{
  scope: IncidentDeviceUploadScope;
  binding: IncidentDeviceBinding;
  startsAt: string;
  validUntil: string;
  /** Resolved by the authority into the selected custodian and tenant vault. */
  record(binding: IncidentDeviceBinding, observation: VitalSignObservationGraph): Promise<void>;
}>;

type Dependencies = Readonly<{
  resolveAuthorization(scope: IncidentDeviceUploadScope): Promise<IncidentDeviceUploadGrant | undefined>;
  clock?: () => Date;
}>;

const uploadScopeFields = ['tenantId', 'jurisdiction', 'sector', 'actorDid', 'clientId', 'subjectDid', 'deviceId'] as const;

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

export function readIncidentDeviceObservationClaims(input: unknown): Record<string, unknown> {
  const resource = object(input);
  const meta = object(resource?.meta);
  const claims = object(meta?.claims);
  if (resource?.resourceType !== ResourceTypesFhirR4.Observation || !meta || !claims
    || Object.keys(resource).some(field => !['resourceType', 'meta', 'id'].includes(field))
    || Object.keys(meta).some(field => field !== 'claims')
    || (resource.id !== undefined && resource.id !== claims[ObservationClaim.Identifier])) {
    throw new ManagerError('Invalid incident device observation.', IssueType.Invalid);
  }
  return claims;
}

function denied(): ManagerError {
  return new ManagerError('Incident device upload is not authorized.', IssueType.Forbidden);
}

/** Validates the capture command without allowing it to select its patient, writer or freshness window. */
export class IncidentDeviceIngestService {
  private readonly clock: () => Date;

  constructor(private readonly dependencies: Dependencies) {
    this.clock = dependencies.clock ?? (() => new Date());
  }

  async record(input: IncidentDeviceUploadScope, resource: unknown): Promise<void> {
    const { tenantId, jurisdiction, sector, actorDid, clientId, subjectDid, deviceId } = input;
    const request = Object.freeze({ tenantId, jurisdiction, sector, actorDid, clientId, subjectDid, deviceId });
    if (!uploadScopeFields.every(field => typeof request[field] === 'string' && request[field].trim())) throw denied();
    const claims = readIncidentDeviceObservationClaims(resource);
    const grant = await this.dependencies.resolveAuthorization(request);
    const now = this.clock().getTime();
    if (!grant || !uploadScopeFields.every(field => request[field] === grant.scope[field])) throw denied();

    const startsAt = Date.parse(grant.startsAt);
    const expiresAt = Date.parse(grant.validUntil);
    if (!Number.isFinite(startsAt) || !Number.isFinite(expiresAt) || !Number.isFinite(now)
      || startsAt > now || expiresAt <= now || !grant.binding.patientId || grant.binding.deviceId !== deviceId) {
      throw denied();
    }

    const observation = normalizeIncidentHeartRateClaims(claims, grant.binding, startsAt, now);
    await grant.record(grant.binding, observation);
  }
}
