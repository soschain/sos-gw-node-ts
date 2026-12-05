import type { Firestore } from 'firebase-admin/firestore';
import { IssueType } from 'fhir-data-utils-ts';
import type { VitalSignDeviceReading, VitalSignKind } from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import {
  createPatientDeviceAssociationFirestoreRecords,
  createPatientDeviceAssociationMemoryRecords,
} from '../adapters/patient-device-association-records';
import type { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import { createPatientDeviceAssociationAuthorization } from '../services/PatientDeviceAssociationAuthorization';
import { createPatientDeviceAssociationCommands } from '../services/PatientDeviceAssociationCommands';
import { PatientDeviceAssociationDirectory, type PatientDeviceAssociationTarget } from 'sos-sdk-core-ts/patient-device-association-directory';
import { createPatientDeviceVitalSigns } from 'sos-sdk-core-ts/patient-device-vital-signs';
import { createPatientDeviceAssociationVault } from '../services/PatientDeviceAssociationVault';

type Storage =
  | Readonly<{ kind: 'memory'; repository: VaultMemRepository }>
  | Readonly<{ kind: 'firestore'; firestore: Pick<Firestore, 'collection' | 'runTransaction'> }>;

type Options = Readonly<{
  storage: Storage;
  kms: Parameters<typeof createPatientDeviceAssociationVault>[1]['kms'];
  resolveCollection(vaultId: string): Promise<string | undefined>;
  resolvePatientReference(input: {
    vaultId: string;
    subjectDid: string;
    kind: PatientDeviceAssociationTarget['kind'];
  }): Promise<string | undefined>;
  authorization: Parameters<typeof createPatientDeviceAssociationAuthorization>[0];
  listDevices: Parameters<typeof createPatientDeviceAssociationCommands>[0]['listDevices'];
  clock?: () => Date;
}>;
type ProviderRoute = Parameters<Options['authorization']['resolveTenant']>[0];
type RegisteredReadingSource = ProviderRoute & Readonly<{
  issuer: string;
  reference: string;
  permittedKinds: readonly VitalSignKind[];
}>;

/** Both presenters use one directory in the verified patient's provider vault. */
export function createPatientDeviceAssociationRuntime({ storage, kms, resolveCollection, resolvePatientReference, authorization, listDevices, clock }: Options) {
  const directories = new Map<string, { collection: string; directory: PatientDeviceAssociationDirectory }>();
  async function selectDirectory(vaultId: string) {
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
  }

  return {
    ...createPatientDeviceAssociationCommands({
      authorize: createPatientDeviceAssociationAuthorization(authorization),
      listDevices,
      selectDirectory,
    }),
    /** Internal boundary. The producer supplies a source established by provider-side authentication. */
    async projectDeviceReading(source: RegisteredReadingSource, reading: VitalSignDeviceReading) {
      const { tenantId, sector, jurisdiction, reference, permittedKinds } = source;
      const provider = await authorization.resolveTenant({ tenantId, sector, jurisdiction });
      if (!provider || provider.issuer !== source.issuer) {
        throw new ManagerError('The reading source is not authorized for this provider.', IssueType.Forbidden);
      }
      const projector = createPatientDeviceVitalSigns({
        directory: await selectDirectory(provider.vaultId),
        now: clock,
        async resolvePatientReference(target) {
          const devices = await listDevices({ issuer: provider.issuer, target });
          if (!devices.some(device => device.reference === reference)) return undefined;
          return resolvePatientReference({ vaultId: provider.vaultId, subjectDid: target.reference, kind: target.kind });
        },
      });
      return projector.project({ reference, permittedKinds }, reading);
    },
  };
}
