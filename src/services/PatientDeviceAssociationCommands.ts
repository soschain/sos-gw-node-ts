import { IssueType } from 'fhir-data-utils-ts';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { createPatientDeviceAssociationAuthorization } from './PatientDeviceAssociationAuthorization';
import type { PatientDeviceAssociationDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';

type Authorize = ReturnType<typeof createPatientDeviceAssociationAuthorization>;
type AuthorizationRequest = Parameters<Authorize>[0];
type AssociationOperation = Exclude<AuthorizationRequest['operation'], 'read-observations' | 'withdraw-observations'>;
type PresenterRequest = Omit<AuthorizationRequest, 'operation'>;
type Presenter = NonNullable<Awaited<ReturnType<Authorize>>>;
type DeviceIntent = Readonly<{ id: string; deviceReference: string }>;
export type PatientDeviceChoice = Readonly<{ reference: string; name?: string; type?: string; ownerOrganizationDid?: string }>;
type Options = Readonly<{
  authorize: Authorize;
  selectDirectory(vaultId: string): Promise<PatientDeviceAssociationDirectory>;
  listDevices(provider: Pick<Presenter, 'issuer' | 'target'>): Promise<readonly PatientDeviceChoice[]>;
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

  async function availableInventory(presenter: Presenter) {
    const devices = await options.listDevices(presenter);
    if (presenter.organizationEquipmentOnly) {
      return devices.filter(device => device.ownerOrganizationDid && device.ownerOrganizationDid === presenter.professionalOrganizationDid);
    }
    return devices.filter(device => device.ownerOrganizationDid === undefined
      || device.ownerOrganizationDid === presenter.professionalOrganizationDid);
  }

  async function requireInventoryDevice(presenter: Presenter, reference: string) {
    const devices = await availableInventory(presenter);
    const device = devices.find(device => device.reference === reference);
    if (!device) {
      throw new ManagerError('The device is not available to the presenter.', IssueType.Forbidden);
    }
    return device;
  }

  return {
    async list(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'list');
      const directory = await options.selectDirectory(presenter.vaultId);
      const active = await directory.listActive(presenter.target);
      if (!presenter.organizationEquipmentOnly) return active;
      const references = new Set((await availableInventory(presenter)).map(device => device.reference));
      return active.filter(link => references.has(link.deviceReference)
        && (link.ownerOrganizationDid === undefined || link.ownerOrganizationDid === presenter.professionalOrganizationDid));
    },
    async listAvailable(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'associate');
      const directory = await options.selectDirectory(presenter.vaultId);
      const devices = await availableInventory(presenter);
      const assigned = await Promise.all(devices.map(device => directory.isAssigned(device.reference)));
      return devices.filter((_, index) => !assigned[index]);
    },
    async associate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'associate');
      const { id, deviceReference } = intent;
      const device = await requireInventoryDevice(presenter, deviceReference);
      const directory = await options.selectDirectory(presenter.vaultId);
      const assignment = { id, deviceReference, target: presenter.target, ownerOrganizationDid: device.ownerOrganizationDid ?? null };
      return directory.associate(assignment);
    },
    async disassociate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'disassociate');
      const device = await requireInventoryDevice(presenter, intent.deviceReference);
      const directory = await options.selectDirectory(presenter.vaultId);
      return directory.disassociateOwned({ id: intent.id, deviceReference: intent.deviceReference, target: presenter.target,
        ownerOrganizationDid: device.ownerOrganizationDid ?? null });
    },
  };
}
