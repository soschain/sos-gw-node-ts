// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Both verified presenters act on the same provider directory, while denied requests never reach inventory or storage.
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { createPatientDeviceAssociationCommands } from '../../../services/PatientDeviceAssociationCommands';
import {
  PatientDeviceAssociationDirectory, type PatientDeviceAssociation,
} from 'sos-sdk-core-ts/patient-device-association-directory';

const deviceReference = `urn:uuid:${example.wearableUuid}`;
const subjectDid = example.subjectCardProviders.humanIndexDid;
const target = { kind: 'person', reference: subjectDid } as const;
const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care', subjectDid };
const personal = { ...route, bearer: 'synthetic-personal-token' };
const professional = { ...route, bearer: 'synthetic-professional-token' };
const command = { id: example.resourceUuid, deviceReference };

it('shows a Personal association to Professional, and a Professional disassociation to Personal', async () => {
  let stored: readonly PatientDeviceAssociation[] = [];
  const directory = new PatientDeviceAssociationDirectory({
    async read() { return stored; },
    async findActive() { return stored; },
    async transact(_reference, apply) {
      const result = apply(stored);
      stored = result.state;
      return result.result;
    },
  }, () => new Date(example.organizationScopedResources.slotStart));

  const selectDirectory = jest.fn(async () => directory);
  const listDevices = jest.fn(async () => [{ reference: command.deviceReference }]);
  const commands = createPatientDeviceAssociationCommands({
    async authorize(request) {
      if (![personal.bearer, professional.bearer].includes(request.bearer) || request.subjectDid !== subjectDid) return undefined;
      return { ...route, target, operation: request.operation, issuer: example.didWeb, vaultId: example.tenantId,
        actorDid: `${example.didWeb}:${request.bearer}`, clientId: example.organizationScopedResources.serviceUuid };
    },
    selectDirectory,
    listDevices,
  });

  await expect(commands.associate({ ...personal, subjectDid: example.subjectCardProviders.animalIndexDid }, command))
    .rejects.toThrow(/not authorized/i);
  expect(selectDirectory).not.toHaveBeenCalled();
  expect(listDevices).not.toHaveBeenCalled();
  listDevices.mockResolvedValueOnce([]);
  await expect(commands.associate(personal, command)).rejects.toThrow(/not available/i);
  expect(selectDirectory).not.toHaveBeenCalled();

  const associated = await commands.associate(personal, command);
  await expect(commands.list(professional)).resolves.toEqual([associated]);
  expect(selectDirectory).toHaveBeenCalledWith(example.tenantId);
  await commands.disassociate(professional, command);
  await expect(commands.list(personal)).resolves.toEqual([]);
});
