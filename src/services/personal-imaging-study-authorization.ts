import { parsePersonalImagingStudyScope } from 'sos-data-utils-ts/personal-imaging-study-contract';
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors';
import {
  individualMemberAssurance,
  registeredIndividualControllerMethods,
} from './registered-individual-member-authority';

type Route = Readonly<{ tenantId: string; jurisdiction: string; sector: string }>;
const imagingSectors = new Set<string>([
  DataspaceSectors.HealthCare, DataspaceSectors.HealthTech, DataspaceSectors.AnimalCare, DataspaceSectors.AnimalTech,
]);
export const supportsPersonalImagingStudySector = (sector: string): boolean => imagingSectors.has(sector);
type Options = Readonly<{
  resolveTenant(route: Route): Promise<Readonly<{ issuer: string; collection: string; vaultId: string }> | undefined>;
  verify(bearer: string, vaultId: string): Promise<Record<string, unknown>>;
  verifyCurrentController(input: Readonly<{ vaultId: string; actorDid: string; clientId: string; subjectDid: string }>): Promise<boolean>;
}>;

export function createPersonalImagingStudyAuthorization(options: Options) {
  return async (input: Route & Readonly<{ bearer: string; subjectDid: string }>) => {
    if (!supportsPersonalImagingStudySector(input.sector)) return undefined;
    const tenant = await options.resolveTenant(input);
    if (!tenant) return undefined;
    const { issuer, vaultId, collection } = tenant;
    const grant = await options.verify(input.bearer, vaultId);
    const { sub: actorDid, client_id: clientId, amr } = grant;
    if (grant.iss !== issuer || grant.aud !== issuer || grant.acr !== individualMemberAssurance
      || typeof actorDid !== 'string' || !actorDid.startsWith('did:web:')
      || typeof clientId !== 'string' || !clientId.trim()
      || !Array.isArray(amr) || !registeredIndividualControllerMethods.every(method => amr.includes(method))
      || grant.emergency === true || grant.break_glass_incident_id !== undefined
      || parsePersonalImagingStudyScope(grant.scope) !== input.subjectDid) return undefined;
    if (!await options.verifyCurrentController({ actorDid, clientId, vaultId, subjectDid: input.subjectDid })) return undefined;
    return { collection, vaultId, subjectDid: input.subjectDid };
  };
}
