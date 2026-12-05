import type { Firestore } from 'firebase-admin/firestore';
import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import {
  createPatientDeviceAssociationFirestoreRecords,
  createPatientDeviceAssociationMemoryRecords,
} from '../adapters/patient-device-association-records';
import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import { createPatientDeviceAssociationAuthorization } from '../services/PatientDeviceAssociationAuthorization';
import { createPatientDeviceAssociationCommands } from '../services/PatientDeviceAssociationCommands';
import { PatientDeviceAssociationDirectory } from '../services/PatientDeviceAssociationDirectory';
import { createPatientDeviceAssociationVault } from '../services/PatientDeviceAssociationVault';

type Storage =
  | Readonly<{ kind: 'memory'; repository: VaultMemRepository }>
  | Readonly<{ kind: 'firestore'; firestore: Pick<Firestore, 'collection' | 'runTransaction'> }>;

type Options = Readonly<{
  storage: Storage;
  kms: Parameters<typeof createPatientDeviceAssociationVault>[1]['kms'];
  resolveCollection(vaultId: string): Promise<string | undefined>;
  authorization: Parameters<typeof createPatientDeviceAssociationAuthorization>[0];
  deviceIsAvailable: Parameters<typeof createPatientDeviceAssociationCommands>[0]['deviceIsAvailable'];
  clock?: () => Date;
}>;

/** Both presenters use one directory in the verified patient's provider vault. */
export function createPatientDeviceAssociationRuntime({ storage, kms, resolveCollection, authorization, deviceIsAvailable, clock }: Options) {
  const directories = new Map<string, { collection: string; directory: PatientDeviceAssociationDirectory }>();
  return createPatientDeviceAssociationCommands({
    authorize: createPatientDeviceAssociationAuthorization(authorization),
    deviceIsAvailable,
    async selectDirectory(vaultId) {
      const collection = await resolveCollection(vaultId);
      if (!collection) throw new ManagerError('The patient provider vault is unavailable.', IssueType.NoStore);
      const cached = directories.get(vaultId);
      if (cached?.collection === collection) return cached.directory;
      const records = storage.kind === 'memory'
        ? createPatientDeviceAssociationMemoryRecords(storage.repository, collection)
        : createPatientDeviceAssociationFirestoreRecords(storage.firestore, collection);
      const directory = new PatientDeviceAssociationDirectory(createPatientDeviceAssociationVault(records, { kms, vaultId }), clock);
      directories.set(vaultId, { collection, directory });
      return directory;
    },
  });
}
