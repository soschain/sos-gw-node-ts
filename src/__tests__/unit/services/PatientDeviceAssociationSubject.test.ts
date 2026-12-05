// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Resolve the canonical patient DID and species from the exact provider record, without opening unrelated records.
import { jest } from '@jest/globals';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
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
    kms: { async unprotectConfidentialData<T>(record: ConfidentialStorageDoc) {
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
