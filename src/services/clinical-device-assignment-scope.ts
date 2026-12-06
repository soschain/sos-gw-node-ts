import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { normalizeConsentActorRole } from '../utils/consent';

const prefix = `organization/${ResourceTypesFhirR4.DeviceUseStatement}.`;
const personRoles = new Set([
  HealthcareActorRoles.MedicalDoctors, HealthcareActorRoles.GeneralistMedicalPractitioner,
  HealthcareActorRoles.SpecialistMedicalPractitioner, HealthcareActorRoles.NursingProfessional,
  HealthcareActorRoles.Paramedic,
].map(role => normalizeConsentActorRole(role, 'professional')));
const animalRoles = new Set([
  HealthcareActorRoles.Veterinarian, HealthcareActorRoles.VeterinaryTechnicianOrAssistant,
].map(role => normalizeConsentActorRole(role, 'professional')));

export function clinicalDeviceRoleAllowed(role: string, patientKind?: 'person' | 'animal'): boolean {
  const normalized = normalizeConsentActorRole(role, 'professional');
  return (patientKind !== 'animal' && personRoles.has(normalized)) || (patientKind !== 'person' && animalRoles.has(normalized));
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
