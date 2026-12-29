import { IssueType } from 'fhir-data-utils-ts';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { buildVitalSignObservation, ObservationClaim, type VitalSignDeviceReading, type VitalSignKind, type VitalSignObservationStatus } from 'fhir-data-utils-ts/vital-sign-observations';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { PatientDeviceObservationWithdrawalRequest } from 'sos-sdk-core-ts/patient-device-observation-withdrawal';
import { createPatientDeviceAssociationAuthorization } from '../services/PatientDeviceAssociationAuthorization';
import { createPatientDeviceAssociationCommands } from '../services/PatientDeviceAssociationCommands';
import { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory, type PatientDeviceAssociationTarget } from 'sos-sdk-core-ts/patient-device-association-directory';
import { createPatientDeviceVitalSigns } from 'sos-sdk-core-ts/patient-device-vital-signs';
import { createEquipmentAssignmentVault, createPatientDeviceAssociationVault, equipmentAssignmentReservationSection, type PatientDeviceAssociationRecords } from '../services/PatientDeviceAssociationVault';
import { hasPatientDeviceObservations, listEmergencyDeviceObservationSources, patientDeviceObservationSection, readPatientDeviceObservations, recordPatientDeviceObservationCollection, withdrawPatientDeviceObservations } from '../services/PatientDeviceObservationVault';
import { getIndividualSectionId } from '../utils/individual-sections';
import type { DeviceObservationSender } from './patient-device-association-catalog';

type Options = Readonly<{
  recordsIn(collection: string, section?: string): PatientDeviceAssociationRecords;
  kms: Parameters<typeof createPatientDeviceAssociationVault>[1]['kms'];
  resolveCollection(vaultId: string): Promise<string | undefined>;
  resolvePatientReference(input: {
    vaultId: string;
    subjectDid: string;
    kind: PatientDeviceAssociationTarget['kind'];
  }): Promise<string | undefined>;
  authorization: Parameters<typeof createPatientDeviceAssociationAuthorization>[0];
  listDevices: Parameters<typeof createPatientDeviceAssociationCommands>[0]['listDevices'];
  localEquipmentAssignments?: Readonly<{
    resolveActiveVaultId(organizationDid: string): Promise<string | undefined>;
    indexes(deviceReference: string): readonly string[] | undefined;
    isLocalTenant?(tenantDid: string): Promise<boolean>;
  }>;
  remoteEquipmentAssignments?: Parameters<typeof createPatientDeviceAssociationCommands>[0]['resolveEquipmentReservations'];
  isObservationSender?(source: DeviceObservationSender, kinds: readonly VitalSignKind[]): boolean;
  isControllerObservationDevice?(source: Omit<DeviceObservationSender, 'senderDid'>, kinds: readonly VitalSignKind[]): boolean;
  resolveObservationController?(job: JobRequest): Promise<string | undefined>;
  clock?: () => Date;
}>;
type ProviderRoute = Parameters<Options['authorization']['resolveTenant']>[0];
type ReadingRequest = ProviderRoute & Readonly<{ subjectDid: string; deviceReference: string; bearer: string }>;
type ReadingQuery = ReadingRequest & Readonly<{ after?: string }>;
type SourceQuery = Omit<ReadingQuery, 'deviceReference'>;
type WithdrawalRequest = Omit<PatientDeviceObservationWithdrawalRequest, 'subjectReference' | 'deviceReference'>;
type RegisteredReadingSource = ProviderRoute & Readonly<{
  issuer: string;
  reference: string;
  permittedKinds: readonly VitalSignKind[];
}>;
type ImportedReading = VitalSignDeviceReading & Readonly<{ status?: VitalSignObservationStatus }>;

/** Both presenters use one directory in the verified patient's provider vault. */
export function createPatientDeviceAssociationRuntime({ recordsIn, kms, resolveCollection, resolvePatientReference, authorization, listDevices,
  localEquipmentAssignments, remoteEquipmentAssignments, isObservationSender, isControllerObservationDevice,
  resolveObservationController, clock }: Options) {
  const directories = new Map<string, { collection: string; directory: PatientDeviceAssociationDirectory;
    store: ReturnType<typeof createPatientDeviceAssociationVault> }>();

  async function selectVault(vaultId: string) {
    const collection = await resolveCollection(vaultId);
    if (!collection) throw new ManagerError('The patient provider vault is unavailable.', IssueType.NoStore);
    const cached = directories.get(vaultId);
    if (cached?.collection === collection) return cached;
    const store = createPatientDeviceAssociationVault(recordsIn(collection), { kms, vaultId });
    const vault = { collection, store, directory: new PatientDeviceAssociationDirectory(store, clock) };
    directories.set(vaultId, vault);
    return vault;
  }

  async function resolveEquipmentReservations(ownerOrganizationDid: string, allowRemoteIndexes = false) {
    if (!localEquipmentAssignments) return undefined;
    const vaultId = await localEquipmentAssignments.resolveActiveVaultId(ownerOrganizationDid);
    const collection = vaultId && await resolveCollection(vaultId);
    if (!vaultId || !collection) return undefined;
    const directory = new EquipmentAssignmentDirectory(createEquipmentAssignmentVault(
      recordsIn(collection, equipmentAssignmentReservationSection), { kms, vaultId },
    ));
    async function existingIndexAssignment(reference: string) {
      const indexes = localEquipmentAssignments?.indexes(reference);
      if (!indexes?.length) throw new ManagerError('The equipment has no configured patient indexes.', IssueType.NoStore);
      const assigned = await Promise.all(indexes.map(async did => {
        const indexVault = await localEquipmentAssignments?.resolveActiveVaultId(did);
        if (!indexVault && allowRemoteIndexes && await localEquipmentAssignments?.isLocalTenant?.(did) === false) return false;
        if (!indexVault) throw new ManagerError('A configured patient index is unavailable.', IssueType.NoStore);
        return (await selectVault(indexVault)).directory.isAssigned(reference);
      }));
      return assigned.some(Boolean);
    }
    return {
      async isReserved(reference: string) {
        return await directory.isReserved(reference) || await existingIndexAssignment(reference);
      },
      async reserve(reference: string, assignment: Parameters<EquipmentAssignmentDirectory['reserve']>[1]) {
        // An earlier assignment can already exist in the index when coordination is enabled.
        if (!await directory.isReserved(reference) && await existingIndexAssignment(reference)) {
          throw new ManagerError('The device already has an assignment in a patient index.', IssueType.Conflict);
        }
        await directory.reserve(reference, assignment);
      },
      async release(reference: string, assignment: Parameters<EquipmentAssignmentDirectory['release']>[1]) {
        try {
          await directory.release(reference, assignment);
        } catch (error) {
          // An assignment begun before coordination can close without an owner reservation.
          if (!(error instanceof ManagerError) || error.code !== IssueType.NotFound) throw error;
        }
      },
    };
  }

  async function recordReadings(
    source: RegisteredReadingSource,
    readings: readonly ImportedReading[],
    expectedSubjectDid?: string,
    reportedPatientReference?: string,
    controllerCapture = false,
  ) {
    const { tenantId, sector, jurisdiction, reference, permittedKinds } = source;
    const provider = await authorization.resolveTenant({ tenantId, sector, jurisdiction });
    if (!provider || provider.issuer !== source.issuer) {
      throw new ManagerError('The reading source is not authorized for this provider.', IssueType.Forbidden);
    }
    const { collection, directory } = await selectVault(provider.vaultId);
    const registeredOwners = new Map<string, string | undefined>();
    const projector = createPatientDeviceVitalSigns({
      directory,
      now: clock,
      async resolvePatientReference(target) {
        if (expectedSubjectDid !== undefined && target.reference !== expectedSubjectDid) {
          throw new ManagerError('The device assignment does not match the collection subject.', IssueType.Forbidden);
        }
        const devices = await listDevices({ issuer: provider.issuer, target });
        const device = devices.find(choice => choice.reference === reference);
        if (!device || (controllerCapture && (device.ownerOrganizationDid || device.retired))) return undefined;
        registeredOwners.set(target.reference, device.ownerOrganizationDid);
        const patientReference = await resolvePatientReference({ vaultId: provider.vaultId, subjectDid: target.reference, kind: target.kind });
        if (reportedPatientReference !== undefined && patientReference !== reportedPatientReference) {
          throw new ManagerError('The attached Observation subject differs from the assigned patient.', IssueType.Forbidden);
        }
        return patientReference;
      },
    });
    const projections: Awaited<ReturnType<typeof projector.project>>[] = [];
    for (const reading of readings) {
      const projected = await projector.project({ reference, permittedKinds }, reading);
      const { status } = reading;
      if (status && status !== 'preliminary') {
        const claims = projected.observation.primary.claims;
        projected.observation = buildVitalSignObservation({
          ...reading, status, subjectReference: claims[ObservationClaim.Subject], deviceReference: claims[ObservationClaim.Device],
        });
      }
      projections.push(projected);
    }
    const section = getIndividualSectionId(expectedSubjectDid ?? projections[0].association.target.reference, patientDeviceObservationSection);
    const captures = projections.map(({ association, observation }) => {
      // Earlier assignments have no ownership snapshot. Use the provider's
      // existing registration for those captures until classified explicitly.
      const owner = 'ownerOrganizationDid' in association ? association.ownerOrganizationDid : registeredOwners.get(association.target.reference);
      if (controllerCapture && typeof owner === 'string') {
        throw new ManagerError('Controller upload requires a personal device assignment.', IssueType.Forbidden);
      }
      return { observation, ownerOrganizationDid: typeof owner === 'string' ? owner : undefined };
    });
    await recordPatientDeviceObservationCollection(recordsIn(collection, section), { vaultId: provider.vaultId, kms }, captures);
    return projections;
  }

  const authorize = createPatientDeviceAssociationAuthorization(authorization);
  async function observationIndex({ vaultId, target }: { vaultId: string; target: PatientDeviceAssociationTarget }) {
    const { collection, directory } = await selectVault(vaultId);
    const subject = await resolvePatientReference({ vaultId, subjectDid: target.reference, kind: target.kind });
    if (!subject) throw new ManagerError('The patient is unavailable.', IssueType.Forbidden);
    const section = getIndividualSectionId(target.reference, patientDeviceObservationSection);
    return { vaultId, subject, directory, records: recordsIn(collection, section) };
  }
  async function requireObservationAuthority(request: ReadingRequest, operation: 'read-observations' | 'withdraw-observations') {
    const presenter = await authorize({ ...request, operation });
    if (!presenter) throw new ManagerError('The device observation request is not authorized.', IssueType.Forbidden);
    const ownerOrganizationDid = presenter.organizationEquipmentOnly ? presenter.professionalOrganizationDid ?? undefined : undefined;
    if (presenter.organizationEquipmentOnly && (!ownerOrganizationDid || operation !== 'read-observations')) {
      throw new ManagerError('The clinical equipment reading request is not authorized.', IssueType.Forbidden);
    }
    const device = !presenter.emergencyRead && (!ownerOrganizationDid || operation === 'read-observations')
      ? (await listDevices(presenter)).find(choice => choice.reference === request.deviceReference) : undefined;
    if (!presenter.emergencyRead && !ownerOrganizationDid && (!device || device.ownerOrganizationDid !== undefined)) {
      throw new ManagerError('The device does not have a current patient-controlled reading authority.', IssueType.Forbidden);
    }
    const index = await observationIndex(presenter);
    const observationDefinitionUrl = operation === 'read-observations' && device?.observationDefinitionUrl
      && device.ownerOrganizationDid === ownerOrganizationDid
      && (await index.directory.listActive(presenter.target)).some(assignment =>
        assignment.deviceReference === device.reference && (assignment.ownerOrganizationDid ?? undefined) === ownerOrganizationDid)
      ? device.observationDefinitionUrl : undefined;
    return { ...index, actorDid: presenter.actorDid, emergencyRead: presenter.emergencyRead, ownerOrganizationDid, observationDefinitionUrl };
  }
  return {
    resolveOwnerEquipmentReservations: (ownerDid: string) => resolveEquipmentReservations(ownerDid, true),
    ...createPatientDeviceAssociationCommands({
      authorize,
      listDevices,
      selectDirectory: async vaultId => (await selectVault(vaultId)).directory,
      async resolveEquipmentReservations(ownerDid, index) {
        // An unavailable local owner must not be replaced by a different authority.
        if (remoteEquipmentAssignments && await localEquipmentAssignments?.isLocalTenant?.(ownerDid) === false) {
          return remoteEquipmentAssignments(ownerDid, index);
        }
        return resolveEquipmentReservations(ownerDid, Boolean(remoteEquipmentAssignments));
      },
    }),
    async listDeviceObservations({ after, ...request }: ReadingQuery) {
      const { vaultId, subject, records, emergencyRead, ownerOrganizationDid, observationDefinitionUrl } = await requireObservationAuthority(request, 'read-observations');
      const device = `Device/${request.deviceReference.slice('urn:uuid:'.length)}`;
      const page = await readPatientDeviceObservations(records, { vaultId, kms }, subject, device, after, { emergencyRead, ownerOrganizationDid });
      return { ...page, ...(observationDefinitionUrl && { observationDefinitionUrl }) };
    },
    async listMonitoringNotices({ after, ...request }: SourceQuery) {
      const presenter = await authorize({ ...request, operation: 'list-monitoring-notices' });
      if (!presenter) throw new ManagerError('Controller authority is required for monitoring notices.', IssueType.Forbidden);
      const { store } = await selectVault(presenter.vaultId);
      return store.findMonitoringNotices(presenter.target.reference, after);
    },
    async listObservationSources({ after, ...request }: SourceQuery) {
      const presenter = await authorize({ ...request, operation: 'list-observation-sources' });
      if (!presenter || (presenter.organizationEquipmentOnly && !presenter.professionalOrganizationDid)) {
        throw new ManagerError('The device observation source request is not authorized.', IssueType.Forbidden);
      }
      const owner = presenter.organizationEquipmentOnly ? presenter.professionalOrganizationDid ?? undefined : undefined;
      const { vaultId, subject, directory, records } = await observationIndex(presenter);
      if (presenter.emergencyRead) return listEmergencyDeviceObservationSources(records, { vaultId, kms }, subject, after);
      const catalogue = await listDevices(presenter);
      const declared = new Set(catalogue.filter(device => device.observationCodes?.length && device.ownerOrganizationDid === owner)
        .map(device => device.reference));
      const activeSources = new Set(declared.size ? (await directory.listActive(presenter.target))
        .filter(link => declared.has(link.deviceReference) && (link.ownerOrganizationDid ?? undefined) === owner)
        .map(link => link.deviceReference) : []);
      // Query existing owner-specific indexes. An organization's page and cursor must never reveal other owners' observations.
      const references = catalogue.filter(device => owner || !device.ownerOrganizationDid)
        .map(device => device.reference.slice('urn:uuid:'.length)).filter(id => !after || id > after).sort();
      const pageSize = 100;
      const concurrency = 16;
      const devices: { reference: string }[] = [];
      for (let start = 0; start < references.length && devices.length <= pageSize; start += concurrency) {
        const matches = await Promise.all(references.slice(start, start + concurrency).map(async id => {
          const reference = `urn:uuid:${id}`;
          return activeSources.has(reference) || await hasPatientDeviceObservations(records, { vaultId, kms }, subject, `Device/${id}`, owner)
            ? { reference } : undefined;
        }));
        devices.push(...matches.filter(device => device !== undefined));
      }
      const page = devices.slice(0, pageSize);
      return { devices: page, next: devices.length > pageSize ? page.at(-1)?.reference.slice('urn:uuid:'.length) : undefined };
    },
    async withdrawDeviceObservations(request: ReadingRequest, correction: WithdrawalRequest) {
      const { vaultId, subject, actorDid, records } = await requireObservationAuthority(request, 'withdraw-observations');
      return withdrawPatientDeviceObservations(records, { vaultId, kms }, subject, actorDid, {
        ...correction, subjectReference: request.subjectDid, deviceReference: request.deviceReference,
      }, clock);
    },
    /** Internal boundary. The producer supplies a source established by provider-side authentication. */
    async recordDeviceReading(source: RegisteredReadingSource, reading: VitalSignDeviceReading) {
      const [projection] = await recordReadings(source, [reading]);
      return projection;
    },
    /** Import one authenticated device's readings for the declared patient. Validate every assignment before any write. */
    async recordDeviceReadingCollection(source: RegisteredReadingSource & Readonly<{ senderDid: string }>, subjectDid: string,
      readings: readonly ImportedReading[], reportedPatientReference?: string, authenticatedJob?: JobRequest) {
      if (!subjectDid || !readings.length || new Set(readings.map(reading => reading.entryId)).size !== readings.length) {
        throw new ManagerError('A device reading collection requires one patient and distinct reading identifiers.', IssueType.Invalid);
      }
      const kinds = readings.map(({ kind }) => kind);
      const registeredSender = isObservationSender?.(source, kinds) === true;
      if (!registeredSender && !(authenticatedJob && isControllerObservationDevice?.(source, kinds)
        && await resolveObservationController?.(authenticatedJob) === subjectDid)) {
        throw new ManagerError('The authenticated sender or observation types are outside the device registration.', IssueType.Forbidden);
      }
      return recordReadings(source, readings, subjectDid, reportedPatientReference, !registeredSender);
    },
  };
}
