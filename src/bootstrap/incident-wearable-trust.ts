import { normalizeUuid } from 'antifraud-data-utils-ts';
import { normalizePublicAliasList } from 'antifraud-data-utils-ts/public-aliases';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { stringify as formatUuid } from 'uuid';
import { TaskClaim } from 'fhir-data-utils-ts/claims';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { ClinicalCreatorBinding } from 'sos-data-utils-ts/clinical-creator-contract';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { readIndividualOrganizationIdentity } from 'sos-data-utils-ts/individual-registration-contract';
import type { IReplayProtectionStore } from '../adapters/replay-protection-store';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { careCoordinationTriageStorageSection } from '../managers/CareCoordinationManager';
import { loadRegisteredIndividualMemberAuthority } from '../services/registered-individual-member-authority';
import { getClinicalCreatorBindingsSectionId } from '../utils/clinical-creator-binding';
import { normalizeConsentActorRole } from '../utils/consent';
import { readClaimsOnlyContent } from '../utils/fhir-flat-claims';
import { getTenantVaultId } from '../utils/tenant';
import { SUBJECT_SECTION_INDIVIDUAL } from '../constants/domain';
import { getEnvSectionId } from '../utils/section-env';
import { GatewayClaim } from '../shared/gateway-claim-contract';
import { getClaimValue } from '../utils/claims';
import type { RegionalWearableSharingTrust } from './incident-device-runtime';

export function createRegionalWearableSharingTrust(options: Readonly<{
  repository: IVaultRepository;
  tenantCollection(vaultId: string): Promise<string | undefined>;
  tenantProviderDid(vaultId: string): Promise<string | undefined>;
  kms: IKmsService;
  replay: IReplayProtectionStore;
}>): RegionalWearableSharingTrust {
  const { repository, kms, replay } = options;
  const trust: RegionalWearableSharingTrust = {
    replay,
    async resolveControllerPatient(scope) {
      const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
      const authority = await loadRegisteredIndividualMemberAuthority({
        holder: scope.clientId, vaultId, kmsService: kms, vaultRepository: repository,
      });
      if (authority.profile.actorDid !== scope.actorDid || authority.licence.authorizedSubjectDid !== scope.subjectDid
        || authority.role !== normalizeConsentActorRole(HealthcareActorRoles.Controller, 'family')) return undefined;
      const patient = normalizeUuid(authority.licence.subjectId);
      return patient ? formatUuid(Buffer.from(patient, 'hex')) : undefined;
    },
    async resolveDisclosureSubject(scope) {
      const task = await trust.caseStorage.readTaskClaims(scope);
      const patient = task?.[TaskClaim.For];
      const patientKey = typeof patient === 'string' && patient.startsWith('Patient/')
        ? normalizeUuid(patient.slice('Patient/'.length)) : undefined;
      if (!patientKey) return undefined;
      const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
      const [collection, providerDid] = await Promise.all([
        options.tenantCollection(vaultId), options.tenantProviderDid(vaultId),
      ]);
      if (!collection || !providerDid) return undefined;
      const section = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
      const patientId = formatUuid(Buffer.from(patientKey, 'hex'));
      const records = await Promise.all([patientKey, patientId].map(id => repository.get<ConfidentialStorageDoc>(collection, id, section)));
      const [record, duplicate] = records.filter(document => document !== undefined);
      if (duplicate || record?.status !== EntityLifecycleStatus.Active || !record.jwe || record.content !== undefined) return undefined;
      const { claims } = await kms.unprotectConfidentialData<{ claims?: Record<string, unknown> }>(record, vaultId);
      if (!claims || typeof claims !== 'object' || Array.isArray(claims)) return undefined;
      const canonicalSubjectIdentifier = getClaimValue<string>(claims, GatewayClaim.OrganizationDid);
      const aliases = normalizePublicAliasList(getClaimValue<string | string[]>(claims, SchemaOrgOrganizationClaim.SameAs));
      const alias = scope.subjectDid === canonicalSubjectIdentifier ? aliases[0] : aliases.find(value => value === scope.subjectDid);
      if (!canonicalSubjectIdentifier || !alias) return undefined;
      try {
        return readIndividualOrganizationIdentity({ organizationId: record.id, providerDid,
          canonicalSubjectIdentifier, publicCardAlias: alias }).canonicalSubjectIdentifier;
      } catch {
        return undefined;
      }
    },
    caseStorage: {
      async readTaskClaims(scope) {
        const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
        const collection = await options.tenantCollection(vaultId);
        if (!collection) return undefined;
        const document = await repository.get<ConfidentialStorageDoc>(collection, scope.incidentId, careCoordinationTriageStorageSection);
        if (document?.status !== EntityLifecycleStatus.Active || document.content !== undefined || !document.jwe) return undefined;
        const claims = readClaimsOnlyContent(await kms.unprotectConfidentialData(document, vaultId));
        return claims && Object.fromEntries(Object.entries(claims)
          .filter(([, values]) => values.length === 1)
          .map(([name, [value]]) => [name, value]));
      },
      readClinicalCreatorBindings(scope) {
        const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
        return repository.listContainersInSection<ClinicalCreatorBinding & { id: string }>(vaultId, getClinicalCreatorBindingsSectionId());
      },
    },
  };
  return trust;
}
