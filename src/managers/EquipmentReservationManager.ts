import { randomUUID } from 'node:crypto';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { isPatientDeviceAssociationId, isPatientDeviceReference, type EquipmentAssignmentDirectory } from 'sos-sdk-core-ts/patient-device-association-directory';
import type { TenantBackendRequest, TenantPresentationVerificationManager } from './TenantPresentationVerificationManager';

export type EquipmentReservationOperation = 'status' | 'reserve' | 'release';

/** Coordinate organization equipment on its owner's Gateway without storing patient identifiers. */
export class EquipmentReservationManager {
  constructor(private readonly options: Readonly<{
    authenticate: TenantPresentationVerificationManager['authenticateBackendRequest'];
    allowsReservation(ownerDid: string, indexDid: string, reference: string, operation: EquipmentReservationOperation): boolean;
    resolveDirectory(ownerDid: string): Promise<Pick<EquipmentAssignmentDirectory, 'isReserved' | 'reserve' | 'release'> | undefined>;
    signResult(vaultId: string, payload: Record<string, unknown>): Promise<string>;
  }>) {}

  async execute(input: TenantBackendRequest): Promise<string> {
    const { now, vaultId, recipient, requester, nonce, requestHash } = await this.options.authenticate(input);
    const { operation, deviceReference, associationId } = input.body;
    if ((operation !== 'status' && operation !== 'reserve' && operation !== 'release') || !isPatientDeviceReference(deviceReference)
      || Object.keys(input.body).some(key => !['nonce', 'tenant_did', 'operation', 'deviceReference', 'associationId'].includes(key))
      || (operation === 'status' ? Object.hasOwn(input.body, 'associationId') : !isPatientDeviceAssociationId(associationId))) {
      throw new ManagerError('Invalid equipment reservation request.', IssueType.Invalid);
    }
    if (!this.options.allowsReservation(recipient, requester, deviceReference, operation)) {
      throw new ManagerError('The patient index is not authorized for this equipment.', IssueType.Forbidden);
    }
    const directory = await this.options.resolveDirectory(recipient);
    if (!directory) throw new ManagerError('The equipment reservation store is unavailable.', IssueType.NoStore);
    let reserved: boolean | undefined;
    if (operation === 'status') {
      reserved = await directory.isReserved(deviceReference);
    } else {
      const assignment = { indexDid: requester, associationId: associationId as string };
      if (operation === 'reserve') await directory.reserve(deviceReference, assignment);
      else await directory.release(deviceReference, assignment);
    }
    return this.options.signResult(vaultId, { iss: recipient, aud: requester, iat: now, exp: now + 60, jti: randomUUID(),
      nonce, request_hash: requestHash, operation, deviceReference, ...(reserved === undefined ? { associationId } : { reserved }) });
  }
}
