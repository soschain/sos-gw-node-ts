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
export type PatientDeviceChoice = Readonly<{ reference: string; name?: string; type?: string }>;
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

  return {
    async list(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'list');
      const directory = await options.selectDirectory(presenter.vaultId);
      return directory.listActive(presenter.target);
    },
    async listAvailable(request: PresenterRequest) {
      const presenter = await requirePresenter(request, 'associate');
      const directory = await options.selectDirectory(presenter.vaultId);
      const devices = await options.listDevices(presenter);
      const assigned = await Promise.all(devices.map(device => directory.isAssigned(device.reference)));
      return devices.filter((_, index) => !assigned[index]);
    },
    async associate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'associate');
      const { id, deviceReference } = intent;
      const devices = await options.listDevices(presenter);
      if (!devices.some(device => device.reference === deviceReference)) {
        throw new ManagerError('The device is not available for association.', IssueType.Forbidden);
      }
      const directory = await options.selectDirectory(presenter.vaultId);
      return directory.associate({ id, deviceReference, target: presenter.target });
    },
    async disassociate(request: PresenterRequest, intent: DeviceIntent) {
      const presenter = await requirePresenter(request, 'disassociate');
      const directory = await options.selectDirectory(presenter.vaultId);
      return directory.disassociate({ id: intent.id, deviceReference: intent.deviceReference, target: presenter.target });
    },
  };
}
