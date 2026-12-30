import type { Firestore } from 'firebase-admin/firestore';
import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import { IncidentDeviceAuthorityFirestore } from '../adapters/incident-device-authority-firestore';
import { IncidentDeviceAuthorityMem } from '../adapters/incident-device-authority-mem';
import type { IReplayProtectionStore } from '../adapters/replay-protection-store';
import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IServerConfig } from '../config';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { FirestoreVaultRepository } from '../database/repositories/firestore/firestore.vault.repository';
import { VaultMemRepository } from '../database/repositories/vault/vault.mem.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { IncidentDeviceHttpRuntime } from '../routes/incident-device';
import type { IncidentDeviceAuthority } from '../services/IncidentDeviceAuthority';
import { IncidentDeviceIngestService, type IncidentDeviceUploadScope } from '../services/IncidentDeviceIngestService';
import { IncidentDevicePublisherDirectory } from '../services/IncidentDevicePublisherDirectory';
import { IncidentWearableLinkDirectory } from '../services/IncidentWearableLinkDirectory';
import { resolveAssignedIncidentWearableCase, type IncidentWearableCaseDependencies } from '../services/IncidentWearableCaseAuthority';
import { openIncidentWearableSharing } from '../services/IncidentWearableSharing';
import { IncidentDeviceReadService, type IncidentDeviceReadScope } from '../services/IncidentDeviceReadService';
import { IncidentDeviceVaultSource } from '../services/IncidentDeviceVaultSource';
import { getTenantVaultId } from '../utils/tenant';

export const regionalIncidentDeviceSourceId = 'regional-vault';

export type RegionalIncidentDeviceStorage = Readonly<{
  repository: Pick<IVaultRepository, 'put' | 'get' | 'getContainersInSection'>;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
}>;

/** Keeps the logical vault id for encryption and selects the tenant's registered physical collection for storage. */
export function bindIncidentDeviceTenantCollections(
  repository: RegionalIncidentDeviceStorage['repository'],
  resolveCollectionName: (vaultId: string) => Promise<string | undefined>,
): RegionalIncidentDeviceStorage['repository'] {
  async function collection(vaultId: string): Promise<string> {
    const name = await resolveCollectionName(vaultId);
    if (!name) throw new Error('The regional incident index is unavailable.');
    return name;
  }
  return {
    async get<T extends RecordBase>(vaultId: string, id: string, sectionId?: string) {
      return repository.get<T>(await collection(vaultId), id, sectionId);
    },
    async put(vaultId, records, sectionId) {
      return repository.put(await collection(vaultId), records, sectionId);
    },
    async getContainersInSection<T extends RecordBase>(vaultId: string, sectionId: string, excludeRecordTypes?: string[]) {
      return repository.getContainersInSection<T>(await collection(vaultId), sectionId, excludeRecordTypes);
    },
  };
}

export type RegionalIncidentDeviceAuthorization = Readonly<{
  authority: Pick<IncidentDeviceAuthority,
    'resolveAuthorization' | 'authorizeAndRecordDisclosure' | 'revokeGrant' | 'replaceGrant' | 'currentRevision' | 'recordAuthorizedReading'>;
}>;

export type RegionalWearableSharingTrust = Readonly<{
  resolveControllerPatient(scope: IncidentDeviceUploadScope): Promise<string | undefined>;
  resolveDisclosureSubject(scope: IncidentDeviceReadScope): Promise<string | undefined>;
  caseStorage: IncidentWearableCaseDependencies;
  replay: IReplayProtectionStore;
}>;

export function configureRegionalIncidentDeviceAuthority(options: Readonly<{
  namespace?: string;
  repository: IVaultRepository;
  kms: RegionalIncidentDeviceStorage['kms'];
  getFirestore(): Firestore;
  resolveCollectionName?: (vaultId: string) => Promise<string | undefined>;
  now?: () => number;
}> & Pick<IServerConfig, 'networkMode' | 'dbProvider'>): IncidentDeviceAuthority | undefined {
  const namespace = options.namespace?.trim();
  if (!namespace) return undefined;
  const connection = { namespace, kms: options.kms, now: options.now, getCustodianAccessToken: async () => null };
  if (options.dbProvider === 'firestore') {
    if (!(options.repository instanceof FirestoreVaultRepository) || !options.resolveCollectionName) {
      throw new Error('Hosted incident device authority requires the tenant vault repository and collection binding.');
    }
    return new IncidentDeviceAuthorityFirestore(
      options.getFirestore(), connection, options.repository, options.resolveCollectionName,
    );
  }
  if ((options.networkMode === 'test' || options.networkMode === 'local-network')
    && options.repository instanceof VaultMemRepository) {
    return new IncidentDeviceAuthorityMem(options.repository, connection, options.resolveCollectionName);
  }
  throw new Error('Hosted incident device authority requires Firestore.');
}

/** Capture and disclosure use the same protected source in every regional Gateway replica. */
export function createRegionalIncidentDeviceRuntime(
  options: RegionalIncidentDeviceStorage & RegionalIncidentDeviceAuthorization & Readonly<{
    clock?: () => Date; sharing?: RegionalWearableSharingTrust;
  }>,
): Omit<IncidentDeviceHttpRuntime, 'authenticate'> {
  const { repository, kms, clock, authority, sharing } = options;
  const links = new IncidentWearableLinkDirectory({ repository, kms, clock });
  const isCurrentCase = async (scope: IncidentDeviceReadScope, patientId: string, clientId?: string) => {
    if (!sharing) return true;
    const assigned = await resolveAssignedIncidentWearableCase({
      ...scope, patientId, ...(clientId && { presenter: { actorDid: scope.responderDid, clientId } }),
    }, sharing.caseStorage);
    return assigned?.responderDid === scope.responderDid;
  };
  const publishers = new IncidentDevicePublisherDirectory({
    repository, kms, authority, links, sourceId: regionalIncidentDeviceSourceId, isCurrentCase,
  });
  const openSource = ({ tenantId, sector }: Pick<IncidentDeviceUploadScope, 'tenantId' | 'sector'>) =>
    new IncidentDeviceVaultSource({ repository, kms, vaultId: getTenantVaultId(sector, tenantId), clock });

  const capture = new IncidentDeviceIngestService({
    clock,
    async resolveAuthorization(scope) {
      const publication = await publishers.resolve(scope);
      if (!publication) return undefined;
      const source = openSource(scope);
      return {
        ...publication,
        async record(binding, reading) {
          const prepared = await source.prepareRecord(binding, reading);
          if (!await authority.recordAuthorizedReading(publication.grant, publication.startsAt, prepared)) {
            throw new ManagerError('Incident device upload is not authorized.', IssueType.Forbidden);
          }
        },
      };
    },
  });
  return {
    capture: (scope, resource) => capture.record(scope, resource),
    link: async (scope, unit) => { await links.attach(scope, unit); },
    async share(scope, incidentId, requestId) {
      if (!sharing) throw new ManagerError('Incident assignment is unavailable.', IssueType.Exception);
      const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
      const nonce = await kms.getHmacBase64Url(JSON.stringify(['incident-sharing', scope.clientId, requestId]), vaultId);
      if (!await sharing.replay.reserveIfNotExists(nonce, 900)) {
        throw new ManagerError('This wearable sharing request was already used.', IssueType.Conflict);
      }
      const accepted = await openIncidentWearableSharing(scope, incidentId, {
        authority, links, publishers, sourceId: regionalIncidentDeviceSourceId,
        now: clock && (() => clock().getTime()),
        resolveControllerPatient: sharing.resolveControllerPatient,
        resolveAssignedCase: selection => resolveAssignedIncidentWearableCase(selection, sharing.caseStorage),
      });
      if (!accepted) throw new ManagerError('The incident device sharing request is not authorized.', IssueType.Forbidden);
    },
    withdraw: scope => publishers.withdraw(scope),
    async latest(scope, clientId) {
      const subjectDid = sharing ? await sharing.resolveDisclosureSubject(scope) : scope.subjectDid;
      if (!subjectDid) throw new ManagerError('Incident device read is not authorized.', IssueType.Forbidden);
      return new IncidentDeviceReadService({
        clock,
        async resolveAuthorization(request) {
          const grant = await authority.resolveAuthorization(request);
          if (!grant || grant.sourceId !== regionalIncidentDeviceSourceId
            || !await isCurrentCase(request, grant.access.patientId, clientId)) return undefined;
          const link = await links.resolve(request, grant.access.deviceId);
          if (!link) return undefined;
          const measuredSince = Date.parse(link.effectiveFrom) > Date.parse(grant.access.measuredSince)
            ? link.effectiveFrom : grant.access.measuredSince;
          return { ...grant, access: { ...grant.access, measuredSince } };
        },
        async authorizeAndRecordDisclosure(disclosure) {
          const current = await authority.resolveAuthorization(disclosure.request);
          return Boolean(current && current.revision === disclosure.revision
            && await isCurrentCase(disclosure.request, current.access.patientId, clientId)
            && await authority.authorizeAndRecordDisclosure(disclosure));
        },
        sources: new Map([[regionalIncidentDeviceSourceId, openSource(scope)]]),
      }).readLatest({ ...scope, subjectDid });
    },
  };
}
