import { ObservationStatuses, IssueType } from 'fhir-data-utils-ts';
import {
  buildVitalSignObservation, ObservationClaim, VitalSignCode, VitalSignUnit, type VitalSignObservationGraph,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';

export type IncidentDeviceReadScope = Readonly<{
  tenantId: string;
  jurisdiction: string;
  sector: string;
  incidentId: string;
  responderDid: string;
  subjectDid: string;
}>;

type CustodianReadAccess = Readonly<{
  accessToken: string;
  patientId: string;
  deviceId: string;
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

function safeHeartRate(
  graph: VitalSignObservationGraph,
  access: CustodianReadAccess,
  now: number,
): VitalSignObservationGraph {
  const entry = graph.primary;
  const claims = entry.claims;
  const subject = `Patient/${access.patientId}`;
  const device = `Device/${access.deviceId}`;
  const measuredAt = claims[ObservationClaim.EffectiveDateTime];
  const measuredAtMs = Date.parse(measuredAt);
  const status = claims[ObservationClaim.Status];
  const pulse = Number(claims[ObservationClaim.ValueQuantityNumber]);
  if (entry.resourceType !== 'Observation' || !entry.entryId
    || claims[ObservationClaim.Identifier] !== entry.entryId
    || claims[ObservationClaim.Subject] !== subject || claims[ObservationClaim.Device] !== device
    || claims[ObservationClaim.Code] !== VitalSignCode.heartRate
    || claims[ObservationClaim.ValueQuantityUnit] !== VitalSignUnit.heartRate
    || (status !== ObservationStatuses.Final && status !== ObservationStatuses.Preliminary)
    || !Number.isFinite(measuredAtMs) || measuredAtMs < Date.parse(access.measuredSince) || measuredAtMs > now
    || !Number.isFinite(pulse) || pulse <= 0) {
    throw new ManagerError('Invalid incident device observation.', IssueType.Invalid);
  }
  return buildVitalSignObservation({
    kind: 'heart-rate', entryId: entry.entryId, subjectReference: subject,
    deviceReference: device, measuredAt, status, value: pulse,
  });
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
    const observation = supplied && safeHeartRate(supplied, access, observedAt);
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
