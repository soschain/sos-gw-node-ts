import { VitalSignCode, type VitalSignKind } from 'fhir-data-utils-ts/vital-sign-observations';

/** The Gateway's FHIR R4 device import accepts these primary vital-sign codes. */
export const deviceObservationKinds: ReadonlyMap<string, VitalSignKind> = new Map([
  [VitalSignCode.bloodPressure, 'blood-pressure'],
  [VitalSignCode.temperature, 'temperature'],
  [VitalSignCode.heartRate, 'heart-rate'],
  [VitalSignCode.oxygenSaturation, 'oxygen-saturation'],
  [VitalSignCode.respiratoryRate, 'respiratory-rate'],
  [VitalSignCode.bodyWeight, 'body-weight'],
]);
