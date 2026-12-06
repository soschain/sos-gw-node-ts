import { normalizeUuid } from 'antifraud-data-utils-ts';
import { normalizePublicAliasList } from 'antifraud-data-utils-ts/public-aliases';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { parseAnimalCardDidWeb } from 'sos-data-utils-ts/animal-card-interoperability';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { parsePrintedHumanCardLocator } from 'sos-data-utils-ts/printed-card-identity';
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
  kms: Pick<IKmsService, 'protectAttributesNameAndValue' | 'unprotectConfidentialData'>;
  resolveProvider(vaultId: string): Promise<Readonly<{ collection: string; issuer: string }> | undefined>;
}>;

function canonicalPatientDid(issuer: string, id: string): string {
  return buildIndividualDidWeb({
    providerDidWeb: issuer,
    secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
    secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: id }),
  });
}

/** Resolves an active patient at one provider. Only verified clinical callers can enable printed-card lookup. */
export function createPatientDeviceAssociationSubjectResolver({ repository, kms, resolveProvider }: Options) {
  return async ({ vaultId, subjectDid, licensedId, allowPrintedCard, includeCardAliases }: Readonly<{
    vaultId: string; subjectDid: string; licensedId?: string; allowPrintedCard?: true; includeCardAliases?: true;
  }>) => {
    const provider = await resolveProvider(vaultId);
    if (!provider) return undefined;
    const canonical = subjectDid.startsWith(`${provider.issuer}:individual:multibase:`);
    const printedKind = allowPrintedCard && !canonical && licensedId === undefined && subjectDid.startsWith('did:web:')
      ? (parseAnimalCardDidWeb(subjectDid) ? 'animal' : parsePrintedHumanCardLocator(subjectDid) ? 'person' : undefined) : undefined;
    if (!canonical && !printedKind) return undefined;
    const section = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
    const licensed = licensedId === undefined ? undefined : normalizeUuid(licensedId);
    if (licensedId !== undefined && !licensed) return undefined;
    const candidates = licensed
      ? await Promise.all([...new Set([licensed, formatUuid(Buffer.from(licensed, 'hex'))])].map(id =>
        repository.get<ConfidentialStorageDoc>(provider.collection, id, section)))
      : await repository.listContainersInSection<ConfidentialStorageDoc>(provider.collection, section);
    const active = candidates.filter(record => record !== undefined)
      .filter(record => record.status === EntityLifecycleStatus.Active && normalizeUuid(record.id));
    const aliasClaim = SchemaOrgOrganizationClaim.SameAs;
    const protectAliases = (values: readonly string[]) => kms.protectAttributesNameAndValue(
      values.map(value => ({ name: aliasClaim, value, type: 'string' })), vaultId,
    );
    let records = active;
    let protectedCard: Awaited<ReturnType<typeof protectAliases>>[number] | undefined;
    if (canonical) {
      records = active.filter(record => canonicalPatientDid(provider.issuer, record.id) === subjectDid);
    } else {
      const [protectedAlias] = await protectAliases([subjectDid]);
      if (!protectedAlias) return undefined;
      protectedCard = protectedAlias;
      records = [];
      for (const record of active) {
        const attributes = record.indexed?.attributes ?? [];
        const legacyAliases = attributes.flatMap(attribute => attribute.name === aliasClaim && typeof attribute.value === 'string' ? [attribute.value] : []);
        // Compare existing legacy aliases through the same vault HMAC as the scanned card.
        const protectedLegacyAliases = legacyAliases.length ? await protectAliases(legacyAliases) : [];
        if ([...attributes, ...protectedLegacyAliases].some(({ name, value }) => name === protectedAlias.name && value === protectedAlias.value)) {
          records.push(record);
          if (records.length > 1) return undefined;
        }
      }
    }
    if (records.length !== 1) return undefined;
    const record = await repository.get<ConfidentialStorageDoc>(provider.collection, records[0].id, section);
    if (!record || record.status !== EntityLifecycleStatus.Active || record.content !== undefined || !record.jwe) return undefined;
    const { claims } = await kms.unprotectConfidentialData<{ claims?: Record<string, unknown> }>(record, vaultId);
    const reference = canonicalPatientDid(provider.issuer, record.id);
    if (!claims || getClaimValue(claims, GatewayClaim.OrganizationDid) !== reference) return undefined;
    const kind = getClaimValue(claims, SchemaOrgOrganizationClaim.AdditionalType) === AnimalIndividualRegistration.SubjectKind
      ? 'animal' as const : 'person' as const;
    const aliases = protectedCard || includeCardAliases ? normalizePublicAliasList(getClaimValue(claims, aliasClaim)) : [];
    if (protectedCard) {
      if (kind !== printedKind) return undefined;
      const confirmed = await protectAliases(aliases);
      if (!confirmed.some(({ name, value }) => name === protectedCard?.name && value === protectedCard?.value)) return undefined;
    }
    const patientId = formatUuid(Buffer.from(normalizeUuid(record.id)!, 'hex'));
    return { target: { kind, reference }, patientReference: `Patient/${patientId}`,
      ...(includeCardAliases && { cardAliases: aliases.filter(alias => alias.startsWith('did:web:')
        && (kind === 'animal' ? Boolean(parseAnimalCardDidWeb(alias)) : Boolean(parsePrintedHumanCardLocator(alias)))) }) };
  };
}
