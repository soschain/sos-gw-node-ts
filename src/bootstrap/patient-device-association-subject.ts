import { normalizeUuid } from 'antifraud-data-utils-ts';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { stringify as formatUuid } from 'uuid';
import { SUBJECT_SECTION_INDIVIDUAL } from '../constants/domain';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { AnimalIndividualRegistration, GatewayClaim } from '../shared/gateway-claim-contract';
import { getClaimValue } from '../utils/claims';
import { getEnvSectionId } from '../utils/section-env';

type Options = Readonly<{
  repository: Pick<IVaultRepository, 'get' | 'listContainersInSection'>;
  kms: Pick<IKmsService, 'unprotectConfidentialData'>;
  resolveProvider(vaultId: string): Promise<Readonly<{ collection: string; issuer: string }> | undefined>;
}>;

/** Resolves a previously authorized canonical DID against its active provider registration. */
export function createPatientDeviceAssociationSubjectResolver({ repository, kms, resolveProvider }: Options) {
  return async ({ vaultId, subjectDid, licensedId }: Readonly<{ vaultId: string; subjectDid: string; licensedId?: string }>) => {
    const provider = await resolveProvider(vaultId);
    if (!provider || !subjectDid.startsWith(`${provider.issuer}:individual:multibase:`)) return undefined;
    const section = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
    const licensed = licensedId === undefined ? undefined : normalizeUuid(licensedId);
    if (licensedId !== undefined && !licensed) return undefined;
    const ids = licensed
      ? [licensed, formatUuid(Buffer.from(licensed, 'hex'))]
      : (await repository.listContainersInSection<ConfidentialStorageDoc>(provider.collection, section))
        .filter(({ status }) => status === EntityLifecycleStatus.Active).map(({ id }) => id);

    const matches = ids.filter(id => {
      if (!normalizeUuid(id)) return false;
      const secureIdTypeIndividual = SecureIdTypesIndividual.Uuid;
      return buildIndividualDidWeb({
        providerDidWeb: provider.issuer,
        secureIdTypeIndividual,
        secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual, privateIdValueIndividual: id }),
      }) === subjectDid;
    });
    const records = (await Promise.all(matches.map(id => repository.get<ConfidentialStorageDoc>(provider.collection, id, section))))
      .filter(record => record !== undefined);
    if (records.length !== 1) return undefined;
    const [record] = records;
    if (record.status !== EntityLifecycleStatus.Active || record.content !== undefined || !record.jwe) return undefined;
    const { claims } = await kms.unprotectConfidentialData<{ claims?: Record<string, unknown> }>(record, vaultId);
    if (!claims || getClaimValue(claims, GatewayClaim.OrganizationDid) !== subjectDid) return undefined;
    const kind = getClaimValue(claims, SchemaOrgOrganizationClaim.AdditionalType) === AnimalIndividualRegistration.SubjectKind
      ? 'animal' as const : 'person' as const;
    const patientId = formatUuid(Buffer.from(normalizeUuid(record.id)!, 'hex'));
    return { target: { kind, reference: subjectDid }, patientReference: `Patient/${patientId}` };
  };
}
