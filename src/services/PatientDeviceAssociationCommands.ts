import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { createPatientDeviceAssociationAuthorization } from './PatientDeviceAssociationAuthorization';
import type { EquipmentAssignmentDirectory, PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';

type Authorize = ReturnType<typeof createPatientDeviceAssociationAuthorization>;
type AuthorizationRequest = Parameters<Authorize>[0];
type AssociationOperation = Extract<AuthorizationRequest['operation'], 'list' | 'associate' | 'disassociate'>;
type PresenterRequest = Omit<AuthorizationRequest, 'operation'>;
type Presenter = NonNullable<Awaited<ReturnType<Authorize>>>;
type DeviceIntent = Readonly<{ id: string; deviceReference: string }>;
export type PatientDeviceChoice = Readonly<{
  reference: string;
  name?: string;
  type?: string;
  observationCodes?: readonly string[];
  observationDefinitionUrl?: string;
  ownerOrganizationDid?: string;
  ownerReservationRequired?: true;
  retired?: true;
}>;
type EquipmentReservations = Pick<EquipmentAssignmentDirectory, 'isReserved' | 'reserve' | 'release'>;
type Options = Readonly<{
  authorize: Authorize;
  selectDirectory(vaultId: string): Promise<PatientDeviceAssociationDirectory>;
  listDevices(provider: Pick<Presenter, 'issuer' | 'target'>): Promise<readonly PatientDeviceChoice[]>;
  resolveEquipmentReservations?(ownerOrganizationDid: string, index: Pick<Presenter, 'issuer' | 'vaultId'>): Promise<EquipmentReservations | undefined>;
}>;

/** The controller and workforce adapters share these commands and the patient provider's directory. */
export function createPatientDeviceAssociationCommands(options: Options) {
  async function requirePresenter(request: PresenterRequest, operation: AssociationOperation): Promise<Presenter> {
    const presenter = await options.authorize({ ...request, operation });
    if (!presenter || presenter.operation !== operation || presenter.target.reference !== request.subjectDid) {
      throw new ManagerError('The device operation is not authorized for this patient.', IssueType.Forbidden);
    }
    return presenter;
  }

  async function authorizedInventory(presenter: Presenter) {
    const devices = await options.listDevices(presenter);
    if (presenter.organizationEquipmentOnly) {
      return devices.filter(device => device.ownerOrganizationDid && device.ownerOrganizationDid === presenter.professionalOrganizationDid);
    }
    return devices.filter(device => device.ownerOrganizationDid === undefined
      || device.ownerOrganizationDid === presenter.professionalOrganizationDid);
  }

  async function requireInventoryDevice(presenter: Presenter, reference: string, operation: 'associate' | 'disassociate') {
    const devices = await authorizedInventory(presenter);
    const device = devices.find(device => device.reference === reference && (operation === 'disassociate' || !device.retired));
    if (!device) {
      throw new ManagerError('The device is not available to the presenter.', IssueType.Forbidden);
    }
    return device;
  }

  async function equipmentReservations(device: PatientDeviceChoice, presenter: Presenter) {
    if (!device.ownerReservationRequired && !presenter.remoteWorkforce) return undefined;
    const authority = device.ownerOrganizationDid && await options.resolveEquipmentReservations?.(device.ownerOrganizationDid, {
      issuer: presenter.issuer, vaultId: presenter.vaultId,
    });
    if (!authority) throw new ManagerError('The equipment reservation authority is unavailable.', IssueType.NoStore);
    return authority;
  }

  return {
    async list(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'list');
      const directory = await options.selectDirectory(presenter.vaultId);
      const active = await directory.listActive(presenter.target);
      if (!presenter.organizationEquipmentOnly) return active;
      const references = new Set((await authorizedInventory(presenter)).map(device => device.reference));
      return active.filter(link => references.has(link.deviceReference)
        && (link.ownerOrganizationDid === undefined || link.ownerOrganizationDid === presenter.professionalOrganizationDid));
    },
    async listAvailable(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'associate');
      const directory = await options.selectDirectory(presenter.vaultId);
      const devices = (await authorizedInventory(presenter)).filter(device => !device.retired);
      const assigned = await Promise.all(devices.map(async device => {
        if (await directory.isAssigned(device.reference)) return true;
        return (await equipmentReservations(device, presenter))?.isReserved(device.reference);
      }));
      return devices.filter((_, index) => !assigned[index]);
    },
    async associate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'associate');
      const { id, deviceReference } = intent;
      const device = await requireInventoryDevice(presenter, deviceReference, 'associate');
      const directory = await options.selectDirectory(presenter.vaultId);
      const assignment = { id, deviceReference, target: presenter.target, ownerOrganizationDid: device.ownerOrganizationDid ?? null };
      const authority = await equipmentReservations(device, presenter);
      await authority?.reserve(deviceReference, { indexDid: presenter.issuer, associationId: id });
      return directory.associate(assignment);
    },
    async disassociate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'disassociate');
      const device = await requireInventoryDevice(presenter, intent.deviceReference, 'disassociate');
      const directory = await options.selectDirectory(presenter.vaultId);
      const authority = await equipmentReservations(device, presenter);
      const closed = await directory.disassociateOwned({ id: intent.id, deviceReference: intent.deviceReference, target: presenter.target,
        ownerOrganizationDid: device.ownerOrganizationDid ?? null });
      await authority?.release(closed.deviceReference, { indexDid: presenter.issuer, associationId: closed.id });
      return closed;
    },
  };
}
