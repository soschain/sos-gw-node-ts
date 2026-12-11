// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Both verified presenters act on the same provider directory, while denied requests never reach inventory or storage.
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { createPatientDeviceAssociationCommands } from '../../../services/PatientDeviceAssociationCommands';
import {
  EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory, type EquipmentAssignmentRecord, type PatientDeviceAssociation,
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

it('keeps a shared clinic device reserved across interrupted commands on independent indexes', async () => {
  const clinic = example.didWeb;
  const humanIndex = example.subjectCardProviders.humanIndexDid;
  const animalIndex = example.subjectCardProviders.animalIndexDid;
  const animal = { ...professional, subjectDid: animalIndex };
  const next = { ...command, id: example.organizationScopedResources.scheduleUuid };
  const newIndex = () => {
    let state: readonly PatientDeviceAssociation[] = [];
    return new PatientDeviceAssociationDirectory({
      async read() { return state; },
      async findActive() { return state; },
      async transact(_reference, apply) {
        const change = apply(state);
        state = change.state;
        return change.result;
      },
    }, () => new Date(example.organizationScopedResources.slotStart));
  };
  const indexes = new Map<string, PatientDeviceAssociationDirectory>([[humanIndex, newIndex()], [animalIndex, newIndex()]]);
  let reserved: readonly EquipmentAssignmentRecord[] = [];
  const ownerDirectory = new EquipmentAssignmentDirectory({
    async read() { return reserved; },
    async transact(_reference, apply) { reserved = apply(reserved); },
  });
  let loseReserveResponse = true;
  let unavailableOnRelease = true;
  let retired = false;
  const options: Parameters<typeof createPatientDeviceAssociationCommands>[0] = {
    async authorize(request) {
      const indexDid = request.subjectDid;
      if (request.bearer !== professional.bearer || !indexes.has(indexDid)) return undefined;
      return { ...request, issuer: indexDid, vaultId: indexDid,
        target: { kind: indexDid === humanIndex ? 'person' : 'animal', reference: request.subjectDid },
        actorDid: clinic, clientId: example.resourceUuid, organizationEquipmentOnly: true, professionalOrganizationDid: clinic };
    },
    async selectDirectory(id) { return indexes.get(id)!; },
    async listDevices() { return [{ reference: deviceReference, ownerOrganizationDid: clinic, ownerReservationRequired: true,
      ...(retired && { retired: true }) }]; },
    async resolveEquipmentReservations(owner) {
      expect(owner).toBe(clinic);
      return {
        isReserved: ownerDirectory.isReserved.bind(ownerDirectory),
        async reserve(reference: string, assignment: EquipmentAssignmentRecord) {
          await ownerDirectory.reserve(reference, assignment);
          if (loseReserveResponse) {
            loseReserveResponse = false;
            throw new Error('Reservation reply lost');
          }
        },
        async release(reference: string, assignment: EquipmentAssignmentRecord) {
          if (unavailableOnRelease) {
            unavailableOnRelease = false;
            throw new Error('Owner unavailable');
          }
          await ownerDirectory.release(reference, assignment);
        },
      };
    },
  };
  const open = () => createPatientDeviceAssociationCommands(options);
  await expect(open().associate(professional, command)).rejects.toThrow('Reservation reply lost');
  await expect(open().list(professional)).resolves.toEqual([]);
  await expect(open().listAvailable(animal)).resolves.toEqual([]);
  await expect(open().associate(animal, next)).rejects.toMatchObject({ code: 'conflict' });
  const link = await open().associate(professional, command);
  retired = true;
  await expect(open().list(professional)).resolves.toEqual([link]);
  await expect(open().disassociate(professional, command)).rejects.toThrow('Owner unavailable');
  await expect(open().list(professional)).resolves.toEqual([]);
  await expect(open().listAvailable(animal)).resolves.toEqual([]);
  await open().disassociate(professional, command);
  await expect(open().listAvailable(animal)).resolves.toEqual([]);
  await expect(open().associate(animal, next)).rejects.toMatchObject({ code: 'forbidden' });
  retired = false;
  const animalLink = await open().associate(animal, next);
  await open().disassociate(professional, command);
  await expect(open().list(animal)).resolves.toEqual([animalLink]);
  expect(reserved).toEqual([
    { indexDid: humanIndex, associationId: command.id, released: true },
    { indexDid: animalIndex, associationId: next.id },
  ]);
});
