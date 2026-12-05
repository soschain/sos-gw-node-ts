import { IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { FhirCodeSystem } from 'fhir-data-utils-ts/observation-claims';
import {
  VitalSignCode, VitalSignUnit, type VitalSignDeviceReading, type VitalSignKind, type VitalSignObservationStatus,
} from 'fhir-data-utils-ts/vital-sign-observations';
import { isPatientDeviceReference } from 'sos-sdk-core-ts/patient-device-association-directory';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { DeviceCollectionImport } from '../managers/CommunicationManager';
import type { RegisteredDidcommTransportEvidence } from '../utils/individual-registration-admission';
import type { createPatientDeviceAssociationRuntime } from './patient-device-association-runtime';

type Runtime = Pick<ReturnType<typeof createPatientDeviceAssociationRuntime>, 'recordDeviceReadingCollection'>;
const kinds = new Map<string, VitalSignKind>([
  [VitalSignCode.bloodPressure, 'blood-pressure'],
  [VitalSignCode.temperature, 'temperature'],
  [VitalSignCode.heartRate, 'heart-rate'],
  [VitalSignCode.oxygenSaturation, 'oxygen-saturation'],
  [VitalSignCode.respiratoryRate, 'respiratory-rate'],
  [VitalSignCode.bodyWeight, 'body-weight'],
]);
const units = Object.values(VitalSignUnit);

function object(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input) ? input as Record<string, unknown> : {};
}

function invalidReading(): never {
  throw new ManagerError('The device collection contains an invalid or unsupported vital sign Observation.', IssueType.Invalid);
}

function codingTokens(concept: unknown): string[] {
  const { coding } = object(concept);
  return Array.isArray(coding) ? coding.map(item => {
    const { system, code } = object(item);
    return typeof system === 'string' && typeof code === 'string' ? `${system}|${code}` : '';
  }) : [];
}

function quantity(input: unknown) {
  const { value, system, code, comparator } = object(input);
  const unit = units.find(candidate => candidate === `${FhirCodeSystem.Ucum}|${code}`);
  if (typeof value !== 'number' || !Number.isFinite(value) || system !== FhirCodeSystem.Ucum
    || !unit || comparator !== undefined) invalidReading();
  return { value, unit };
}

function readObservation(input: unknown): {
  patientReference: string;
  reference: string;
  reading: VitalSignDeviceReading & { status: VitalSignObservationStatus };
} {
  const resource = object(input);
  const { id, status, effectiveDateTime: measuredAt, component } = resource;
  const patientReference = object(resource.subject).reference;
  const device = object(resource.device).reference;
  const reference = typeof device === 'string' && device.startsWith('Device/') ? `urn:uuid:${device.slice(7)}` : '';
  const codes = codingTokens(resource.code).map(token => kinds.get(token)).filter(kind => kind !== undefined);
  if (resource.resourceType !== ResourceTypesFhirR4.Observation || !isPatientDeviceReference(reference)
    || typeof patientReference !== 'string' || !/^Patient\/[A-Za-z0-9.-]{1,64}$/u.test(patientReference)
    || typeof id !== 'string' || !/^[A-Za-z0-9.-]{1,64}$/u.test(id)
    || typeof measuredAt !== 'string' || codes.length !== 1
    || (status !== 'registered' && status !== 'preliminary' && status !== 'final')) invalidReading();
  const [kind] = codes;
  let reading: VitalSignDeviceReading;
  if (kind === 'blood-pressure') {
    if (!Array.isArray(component) || component.length !== 2 || resource.valueQuantity !== undefined) invalidReading();
    const parts = [VitalSignCode.systolic, VitalSignCode.diastolic].map(code => {
      const match = component.filter(part => codingTokens(object(part).code).includes(code));
      if (match.length !== 1) invalidReading();
      const { value, unit } = quantity(object(match[0]).valueQuantity);
      if (unit !== VitalSignUnit.bloodPressure) invalidReading();
      return value;
    });
    const [systolic, diastolic] = parts;
    reading = { kind, entryId: id, measuredAt, systolic, diastolic };
  } else {
    if (component !== undefined) invalidReading();
    reading = { kind, entryId: id, measuredAt, ...quantity(resource.valueQuantity) };
  }
  return { patientReference, reference, reading: { ...reading, status } };
}

/** FHIR R4 attachment boundary. The queued job carries verified transport identity. */
export function createPatientDeviceCommunicationImport(runtime: Runtime): DeviceCollectionImport {
  return async ({ job, issuer, subjectDid, collection }) => {
    // Only the Gateway ingress can set this field, after verifying the registered signing key.
    const transport = (job as JobRequest & { authenticatedTransport?: RegisteredDidcommTransportEvidence }).authenticatedTransport;
    const senderDid = transport?.actorDid;
    const { tenantId, sector, jurisdiction } = job;
    if (transport?.kind !== 'registered-didcomm' || !transport.signingKeyId || !transport.signingKeyThumbprint
      || !senderDid?.startsWith('did:web:') || senderDid !== job.content?.iss || !tenantId || !sector || !jurisdiction) {
      throw new ManagerError('A device collection requires a signed sender and authenticated provider route.', IssueType.Forbidden);
    }
    if (!Array.isArray(collection.entry) || !collection.entry.length) invalidReading();
    const observations = collection.entry.map(item => readObservation(object(item).resource));
    const { patientReference, reference } = observations[0];
    if (observations.some(observation => observation.reference !== reference || observation.patientReference !== patientReference)) {
      throw new ManagerError('A device collection must contain readings from one device for one patient.', IssueType.Invalid);
    }
    await runtime.recordDeviceReadingCollection({
      tenantId, sector, jurisdiction, issuer, senderDid, reference, permittedKinds: [...kinds.values()],
    }, subjectDid, observations.map(observation => observation.reading), patientReference);
  };
}
