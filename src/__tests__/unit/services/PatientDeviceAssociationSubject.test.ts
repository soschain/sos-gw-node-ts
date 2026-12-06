// Flow contract: resolve the exact active provider patient by canonical DID or a verified printed card alias without opening unrelated records.
import { jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD } from 'sos-data-utils-ts/portal-demo-fixtures';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { createPatientDeviceAssociationSubjectResolver } from '../../../bootstrap/patient-device-association-subject';
import { SUBJECT_SECTION_INDIVIDUAL } from '../../../constants/domain';
import { getEnvSectionId } from '../../../utils/section-env';
import { AnimalIndividualRegistration, GatewayClaim } from '../../../shared/gateway-claim-contract';
import { EntityLifecycleStatus } from '../../../gdc-backend-utils-node/models/enums';

const subjectDid = buildIndividualDidWeb({
  providerDidWeb: example.didWeb,
  secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
  secureIdValueIndividual: buildSecureIdValueIndividual({
    secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
    privateIdValueIndividual: example.resourceUuid,
  }),
});
const unrelated = example.organizationScopedResources.serviceUuid;
const collection = example.demoOrganizationUuids.animalCare;
const scope = { vaultId: example.tenantId, subjectDid };

it('opens only the matched active record and derives the patient identity and species from the provider', async () => {
  const repository = new VaultMemRepository();
  const section = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
  await repository.put<ConfidentialStorageDoc>(collection, [example.resourceUuid, unrelated].map(id => ({
    id, status: EntityLifecycleStatus.Active, sequence: 1, jwe: { ciphertext: id },
  })), section);
  const opened = jest.fn();
  const resolve = createPatientDeviceAssociationSubjectResolver({
    repository,
    resolveProvider: async () => ({ collection, issuer: example.didWeb }),
    kms: { protectAttributesNameAndValue: jest.fn(async () => []), async unprotectConfidentialData<T>(record: ConfidentialStorageDoc) {
      opened(record.id);
      return { claims: {
        [GatewayClaim.OrganizationDid]: subjectDid,
        [SchemaOrgOrganizationClaim.AdditionalType]: AnimalIndividualRegistration.SubjectKind,
      } } as T;
    } },
  });
  await expect(resolve(scope)).resolves.toEqual({ target: { kind: 'animal', reference: subjectDid }, patientReference: `Patient/${example.resourceUuid}` });
  await expect(resolve({ ...scope, subjectDid: example.subjectCardProviders.secondAnimalIndexDid })).resolves.toBeUndefined();
  expect(opened.mock.calls).toEqual([[example.resourceUuid]]);
});

it.each(['human', 'animal'] as const)('binds a printed %s card to exactly one active patient in the requested vault', async subjectKind => {
  const cardDid = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card => card.subjectKind === subjectKind)!.uhcId;
  const repository = new VaultMemRepository();
  const section = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
  const opened = jest.fn();
  const protectAttributesNameAndValue = jest.fn(async (attributes: { name: string; value: unknown }[], vaultId: string) =>
    attributes.map(({ name, value }) => ({ name: `${vaultId}:${name}`, value: `${vaultId}:${value}` })));
  const kms = { protectAttributesNameAndValue, async unprotectConfidentialData<T>(record: ConfidentialStorageDoc) {
    opened(record.id);
    return { claims: {
      [GatewayClaim.OrganizationDid]: subjectDid,
      [SchemaOrgOrganizationClaim.SameAs]: cardDid,
      ...(subjectKind === 'animal' && { [SchemaOrgOrganizationClaim.AdditionalType]: AnimalIndividualRegistration.SubjectKind }),
    } } as T;
  } };
  const resolve = createPatientDeviceAssociationSubjectResolver({ repository, kms,
    resolveProvider: async vaultId => vaultId === scope.vaultId ? { collection, issuer: example.didWeb } : undefined,
  });
  const printed = { vaultId: scope.vaultId, subjectDid: cardDid, allowPrintedCard: true as const };
  const record = {
    id: example.resourceUuid, status: EntityLifecycleStatus.Active, sequence: 1, jwe: { ciphertext: example.resourceUuid },
    indexed: { attributes: [{ name: SchemaOrgOrganizationClaim.SameAs, value: cardDid }] },
  };
  await repository.put<ConfidentialStorageDoc>(collection, [record], section);
  await expect(resolve(printed)).resolves.toEqual({
    target: { kind: subjectKind === 'human' ? 'person' : 'animal', reference: subjectDid },
    patientReference: `Patient/${example.resourceUuid}`,
  });
  expect(protectAttributesNameAndValue).toHaveBeenCalledWith([{ name: SchemaOrgOrganizationClaim.SameAs, value: cardDid, type: 'string' }], scope.vaultId);
  await expect(resolve({ vaultId: scope.vaultId, subjectDid: cardDid })).resolves.toBeUndefined();
  await expect(resolve({ ...printed, vaultId: unrelated })).resolves.toBeUndefined();
  await expect(resolve({ ...scope, includeCardAliases: true })).resolves.toMatchObject({ cardAliases: [cardDid] });
  await repository.put<ConfidentialStorageDoc>(collection, [{ ...record, id: unrelated }], section);
  await expect(resolve(printed)).resolves.toBeUndefined();
  expect(opened.mock.calls).toEqual([[example.resourceUuid], [example.resourceUuid]]);
});
