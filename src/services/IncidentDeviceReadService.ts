import { IssueType } from 'fhir-data-utils-ts';
import type { VitalSignObservationGraph } from 'fhir-data-utils-ts/vital-sign-observations';
import { checkedIncidentHeartRate, type IncidentDeviceBinding } from './incident-device-heart-rate';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';

export type IncidentDeviceReadScope = Readonly<{
  tenantId: string;
  jurisdiction: string;
  sector: string;
  incidentId: string;
  responderDid: string;
  subjectDid: string;
}>;

type CustodianReadAccess = IncidentDeviceBinding & Readonly<{
  accessToken?: string;
  measuredSince: string;
}>;

export type IncidentDeviceReadGrant = Readonly<{
  request: IncidentDeviceReadScope;
  grantId: string;
  revision: string;
  validUntil: string;
  sourceId: string;
  access: CustodianReadAccess;
}>;

export type IncidentDeviceReadAudit = Readonly<{
  request: IncidentDeviceReadScope;
  grantId: string;
  revision: string;
  sourceId: string;
  observationId?: string;
}>;

type IncidentDeviceReadDependencies = Readonly<{
  /** Resolve verified current incident, assignment, subject consent and linked device server-side. */
  resolveAuthorization(request: IncidentDeviceReadScope): Promise<IncidentDeviceReadGrant | undefined>;
  /**
   * Check the same grant revision and record the disclosure decision atomically.
   * Closing the incident, revoking consent or changing the assignment or device
   * invalidates the revision. Return true only after the audit commits.
   */
  authorizeAndRecordDisclosure(audit: IncidentDeviceReadAudit): Promise<boolean>;
  sources: ReadonlyMap<string, Readonly<{
    readLatest(access: CustodianReadAccess): Promise<VitalSignObservationGraph | undefined>;
  }>>;
  clock?: () => Date;
}>;

const scopeFields = ['tenantId', 'jurisdiction', 'sector', 'incidentId', 'responderDid', 'subjectDid'] as const;

function denied(): ManagerError {
  return new ManagerError('Incident device read is not authorized.', IssueType.Forbidden);
}

/** Server-side read service. The caller supplies the responder from verified authentication. */
export class IncidentDeviceReadService {
  private readonly clock: () => Date;

  constructor(private readonly dependencies: IncidentDeviceReadDependencies) {
    this.clock = dependencies.clock ?? (() => new Date());
  }

  async readLatest(input: IncidentDeviceReadScope): Promise<Readonly<{
    observation: VitalSignObservationGraph;
    sourceId: string;
  }> | undefined> {
    const request = Object.freeze({
      tenantId: input.tenantId, jurisdiction: input.jurisdiction, sector: input.sector,
      incidentId: input.incidentId, responderDid: input.responderDid, subjectDid: input.subjectDid,
    });
    if (!scopeFields.every(field => typeof request[field] === 'string' && request[field].trim())) throw denied();
    const grant = await this.dependencies.resolveAuthorization(request);
    if (!grant || !scopeFields.every(field => grant.request[field] === request[field])) throw denied();

    const { grantId, revision, validUntil, sourceId } = grant;
    const access = Object.freeze({ ...grant.access });
    const source = this.dependencies.sources.get(sourceId);
    const expiry = Date.parse(validUntil);
    if (!source || !grantId || !revision || !Number.isFinite(Date.parse(access.measuredSince))
      || !this.isCurrent(expiry)) throw denied();

    const supplied = await source.readLatest(access);
    const observedAt = this.clock().getTime();
    if (!this.isCurrent(expiry, observedAt)) throw denied();
    const observation = supplied && checkedIncidentHeartRate(supplied, access, Date.parse(access.measuredSince), observedAt);
    const committed = await this.dependencies.authorizeAndRecordDisclosure({
      request, grantId, revision, sourceId,
      ...(observation && { observationId: observation.primary.entryId }),
    });
    if (committed !== true || !this.isCurrent(expiry)) throw denied();
    return observation && Object.freeze({ observation, sourceId });
  }

  private isCurrent(expiry: number, now = this.clock().getTime()): boolean {
    return Number.isFinite(now) && expiry > now;
  }
}
