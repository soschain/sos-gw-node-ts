// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Local Gateway composition resolves the physical vault, shares assignments across presenters, and admits one concurrent assignment across runtimes.
import { createHmac } from 'node:crypto';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { createPatientDeviceAssociationRuntime } from '../../../bootstrap/patient-device-association-runtime';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { individualMemberAssurance, registeredIndividualControllerMethods } from '../../../services/registered-individual-member-authority';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';

it.each([
  { kind: 'animal', reference: example.subjectCardProviders.animalIndexDid },
  { kind: 'person', reference: example.subjectCardProviders.humanIndexDid },
] as const)('shares $kind associations across presenters and runtime recreation', async target => {
  const vaultRepository = new VaultMemRepository();
  const encrypted = new Map<string, unknown>();
  const hash = (value: string, scope: string) => createHmac('sha256', scope).update(value).digest('base64url');
  const logicalVaultId = example.tenantId;
  const physicalCollection = example.demoOrganizationUuids.animalCare;
  const reference = `urn:uuid:${example.wearableUuid}`;
  const presenter = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: example.sector, subjectDid: target.reference };
  const start = () => createPatientDeviceAssociationRuntime({
    storage: { kind: 'memory', repository: vaultRepository },
    resolveCollection: async vaultId => vaultId === logicalVaultId ? physicalCollection : undefined,
    clock: () => new Date(example.organizationScopedResources.slotStart),
    kms: {
      getHmacBase64Url: async (value, scope) => hash(value, scope),
      protectAttributesNameAndValue: async (values, scope) => values.map(({ name, value }) => ({
        name: hash(name, scope), value: hash(String(value), scope),
      })),
      async protectConfidentialData({ content, ...record }, scope) {
        const ciphertext = hash(JSON.stringify(content), scope);
        encrypted.set(ciphertext, content);
        return { ...record, jwe: { ciphertext } };
      },
      async unprotectConfidentialData<T>(record: ConfidentialStorageDoc): Promise<T> {
        return encrypted.get(String(record.jwe?.ciphertext)) as T;
      },
    },
    authorization: {
      resolveTenant: async () => ({ issuer: example.didWeb, vaultId: logicalVaultId }),
      async verify(bearer) {
        return {
          iss: example.didWeb, aud: example.didWeb, sub: `${example.didWeb}:${bearer}`, client_id: example.resourceUuid,
          scope: `organization/Composition.cru?${new URLSearchParams({ subject: target.reference, section: HealthcareCoreSections.MedicalDevices.attributeValue })}`,
          ...(bearer === 'personal' ? { acr: individualMemberAssurance, amr: registeredIndividualControllerMethods } :
            { acr: professionalAssurance, ledger_verified: true, vp_token: 'synthetic-professional-presentation',
              consent_ids: [example.organizationScopedResources.serviceUuid] }),
        };
      },
      verifyController: async () => target,
      verifyProfessional: async () => target,
    },
    listDevices: async () => [{ reference }],
  });
  const personal = { ...presenter, bearer: 'personal' };
  const professional = { ...presenter, bearer: 'professional' };
  const intent = { id: example.resourceUuid, deviceReference: reference };
  const commands = start();
  await expect(commands.associate(personal, { ...intent, deviceReference: `urn:uuid:${example.resourceUuid}` })).rejects.toThrow(/not available/i);
  await expect(commands.listAvailable(professional)).resolves.toEqual([{ reference }]);
  const association = await commands.associate(personal, intent);
  await expect(start().list(professional)).resolves.toEqual([association]);
  await expect(start().listAvailable(professional)).resolves.toEqual([]);
  await expect(vaultRepository.getAllSections(logicalVaultId)).resolves.toEqual([]);
  await expect(vaultRepository.getAllSections(physicalCollection)).resolves.toHaveLength(1);
  await commands.disassociate(professional, intent);
  await expect(start().list(personal)).resolves.toEqual([]);

  const firstAttempt = { ...intent, id: example.organizationScopedResources.serviceUuid };
  const secondAttempt = { ...intent, id: example.wearableUuid };
  const attempts = await Promise.allSettled([
    commands.associate(professional, firstAttempt),
    start().associate(personal, secondAttempt),
  ]);
  const accepted = attempts.filter(attempt => attempt.status === 'fulfilled');
  const denied = attempts.filter(attempt => attempt.status === 'rejected');
  expect(accepted).toHaveLength(1);
  expect(denied).toHaveLength(1);
  expect(denied[0].reason).toMatchObject({ message: 'The device is already associated.' });
  const next = accepted[0].value;
  await expect(start().list(personal)).resolves.toEqual([next]);
  await commands.disassociate(personal, { ...intent, id: next.id });
  await expect(start().list(professional)).resolves.toEqual([]);
});
