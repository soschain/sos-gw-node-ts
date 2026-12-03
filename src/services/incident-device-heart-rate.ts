import { IssueType, ObservationStatuses } from 'fhir-data-utils-ts';
import {
  buildVitalSignObservation, ObservationClaim, VitalSignCode, VitalSignUnit,
  type VitalSignObservationGraph,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';

export type IncidentDeviceBinding = Readonly<{ patientId: string; deviceId: string }>;

export function normalizeIncidentHeartRateClaims(
  claims: Readonly<Record<string, unknown>> | undefined,
  binding: IncidentDeviceBinding,
  measuredSince: number,
  now: number,
): VitalSignObservationGraph {
  const subject = `Patient/${binding.patientId}`;
  const device = `Device/${binding.deviceId}`;
  const id = claims?.[ObservationClaim.Identifier];
  const time = claims?.[ObservationClaim.EffectiveDateTime];
  const timeMs = typeof time === 'string' ? Date.parse(time) : NaN;
  const status = claims?.[ObservationClaim.Status];
  const pulseClaim = claims?.[ObservationClaim.ValueQuantityNumber];
  const pulse = typeof pulseClaim === 'string' || typeof pulseClaim === 'number' ? Number(pulseClaim) : NaN;
  if (typeof id !== 'string' || !id
    || claims?.[ObservationClaim.Subject] !== subject || claims?.[ObservationClaim.Device] !== device
    || claims?.[ObservationClaim.Code] !== VitalSignCode.heartRate
    || claims?.[ObservationClaim.ValueQuantityUnit] !== VitalSignUnit.heartRate
    || (status !== ObservationStatuses.Final && status !== ObservationStatuses.Preliminary)
    || typeof time !== 'string' || !Number.isFinite(timeMs)
    || timeMs < measuredSince || timeMs > now || !Number.isFinite(pulse) || pulse <= 0) {
    throw new ManagerError('Invalid incident device observation.', IssueType.Invalid);
  }

  return buildVitalSignObservation({
    kind: 'heart-rate', entryId: id, subjectReference: subject,
    deviceReference: device, measuredAt: new Date(timeMs).toISOString(), status, value: pulse,
  });
}

export function checkedIncidentHeartRate(
  graph: VitalSignObservationGraph,
  binding: IncidentDeviceBinding,
  measuredSince: number,
  now: number,
): VitalSignObservationGraph {
  const entry = graph.primary;
  if (entry.resourceType !== 'Observation'
    || entry.entryId !== entry.claims[ObservationClaim.Identifier]
    || graph.components.length > 0) {
    throw new ManagerError('Invalid incident device observation.', IssueType.Invalid);
  }
  return normalizeIncidentHeartRateClaims(entry.claims, binding, measuredSince, now);
}
