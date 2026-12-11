import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { getHealthcareRoleByClaim, isPatientDeviceCareRole } from 'sos-data-utils-ts/healthcare-roles';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { isPatientDeviceAssociationId } from 'sos-sdk-core-ts/patient-device-association-directory';
import { normalizeConsentActorRole } from '../utils/consent';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';

const prefix = `organization/${ResourceTypesFhirR4.DeviceUseStatement}.`;
export function clinicalDeviceRoleAllowed(role: string, patientKind?: 'person' | 'animal'): boolean {
  const occupation = getHealthcareRoleByClaim(normalizeConsentActorRole(role, 'professional'));
  return occupation !== undefined && isPatientDeviceCareRole(occupation.claim, patientKind);
}

export function requestsClinicalDeviceAssignment(scope: string): boolean {
  return scope.split(/\s+/u).some(token => token.toLowerCase().startsWith(prefix.toLowerCase()));
}

/** The clinical assignment capability is standalone and carries one exact individual reference. */
export function parseClinicalDeviceAssignmentScope(scope: unknown) {
  if (typeof scope !== 'string' || !scope.startsWith(prefix) || /\s/u.test(scope)) return undefined;
  const [permission, query, extra] = scope.slice(prefix.length).split('?');
  if ((permission !== 'c' && permission !== 'r' && permission !== 'u') || !query || extra !== undefined) return undefined;
  const params = new URLSearchParams(query);
  const subject = params.get('subject');
  if (params.size !== 1 || !subject || !/^did:web:[^\s/?#*]{1,1015}$/u.test(subject)) return undefined;
  return { permission, subject };
}

/** Remote routine access is limited to a single patient and a single device's observations. */
export function parseDelegatedDeviceReadScope(scope: unknown) {
  if (typeof scope !== 'string') return undefined;
  const tokens = scope.trim().split(/\s+/u);
  if (tokens.length !== 2) return undefined;
  const root = tokens.find(token => /^organization\/Composition\.rs?\?/u.test(token));
  const observation = tokens.find(token => /^organization\/Observation\.rs?\?/u.test(token));
  if (!root || !observation || root.split('?').length !== 2 || observation.split('?').length !== 2) return undefined;
  const rootFilters = new URLSearchParams(root.split('?')[1]);
  const filters = new URLSearchParams(observation.split('?')[1]);
  const subject = rootFilters.get('subject');
  const section = rootFilters.get('section');
  const device = filters.get('device');
  if (rootFilters.size !== 2 || filters.size !== 2 || !subject || !/^did:web:[^\s/?#*]{1,1015}$/u.test(subject)
    || filters.get('subject') !== subject || !section || /[*,]/u.test(section)
    || normalizeCodeSystemAndValue(section) !== normalizeCodeSystemAndValue(HealthcareCoreSections.MedicalDevices.attributeValue)
    || !device?.startsWith('Device/') || !isPatientDeviceAssociationId(device.slice('Device/'.length))) return undefined;
  return { scope, subject, deviceReference: `urn:uuid:${device.slice('Device/'.length)}` };
}
