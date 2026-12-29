// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Concurrent confirmations of one sponsored Offer preserve the same activation code and exactly three seats.
import { describe, expect, it, jest } from '@jest/globals';
import type { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { getEnvSectionId } from '../../../utils/section-env';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import {
  allocateSponsoredProfessionalSeats,
  issueActivationCodeFromPool,
  reserveTechnicalControllerSeat,
} from '../../../utils/license-issuance';

/**
 * Flow contract: the two initial professional seats are reservations, not the
 * first two free employee licences.
 *
 * Step 1 reserves the verified representative seat.
 * Step 2 reserves a contact-free technical-controller seat.
 * Step 3 later `_issue` binds that exact second seat to the controller and
 * does not consume a third seat.
 */
describe('initial professional seat reservations', () => {
  it('keeps both initial seats unavailable and reuses the second for controller binding', async () => {
    const documents = new Map<string, ConfidentialStorageDoc>([
      ['representative-seat', {
        id: 'representative-seat',
        status: 'issued',
        sequence: 1,
        content: {
          id: 'representative-seat', tenantId: 'tenant-1', orderId: 'initial-order',
          userClass: 'employee', userCategory: 'default', type: 'mobile', status: 'issued',
          plan: 'default', renewalCycle: '12m', reactivationEnabled: false,
          issuedToEmail: 'representative@example.test', issuedToRole: 'ISCO-08|1120',
        },
      } as ConfidentialStorageDoc],
      ['controller-seat', {
        id: 'controller-seat',
        status: 'available',
        sequence: 0,
        content: {
          id: 'controller-seat', tenantId: 'tenant-1', orderId: 'initial-order',
          userClass: 'employee', userCategory: 'default', type: 'mobile', status: 'available',
          plan: 'default', renewalCycle: '12m', reactivationEnabled: false,
        },
      } as ConfidentialStorageDoc],
    ]);
    const repository = {
      getContainersInSection: jest.fn(async () => Array.from(documents.values())),
      put: jest.fn(async (_vault: string, updates: ConfidentialStorageDoc[]) => {
        updates.forEach((document) => documents.set(document.id, structuredClone(document)));
        return true;
      }),
    } as any;

    // Step 1-2. The second seat becomes an issued, contact-free reservation.
    await reserveTechnicalControllerSeat({
      vaultRepository: repository,
      tenantVaultId: 'sector_tenant-1',
      representativeLicenseId: 'representative-seat',
    });
    expect(Array.from(documents.values()).filter((document) => document.status === 'available')).toHaveLength(0);
    expect(documents.get('controller-seat')?.content).toMatchObject({
      status: 'issued',
      issuedToRole: 'RESPRSN',
    });
    expect((documents.get('controller-seat')?.content as any).issuedToEmail).toBeUndefined();

    // Step 3. The service-controller binding consumes that reservation rather
    // than adding or borrowing an employee licence.
    const result = await issueActivationCodeFromPool({
      vaultRepository: repository,
      tenantVaultId: 'sector_tenant-1',
      userClass: 'employee',
      type: 'mobile',
      email: 'controller@example.test',
      role: 'RESPRSN',
    });
    expect(result.licenseId).toBe('controller-seat');
    expect(documents.size).toBe(2);
    expect(documents.get('controller-seat')?.content).toMatchObject({
      status: 'issued',
      issuedToEmail: 'controller@example.test',
      issuedToRole: 'RESPRSN',
    });
  });

  it('returns the committed representative code for concurrent confirmations of the same sponsored Offer', async () => {
    const vaultRepository = new VaultMemRepository();
    const tenantVaultId = REPOSITORY_SAFE_EXAMPLES.tenantId;
    const orderId = REPOSITORY_SAFE_EXAMPLES.resourceUuid;
    const createSeat = (id: string): ConfidentialStorageDoc => {
      const license: DeviceLicense = {
        id, orderId, tenantId: tenantVaultId, status: 'available', userClass: 'employee',
        userCategory: 'default', type: 'mobile', plan: 'default', renewalCycle: '12m',
        reactivationEnabled: false, exp: Math.floor(Date.now() / 1000) + 3600,
      };
      return { id, status: license.status, sequence: 0, content: license };
    };
    const confirm = () => allocateSponsoredProfessionalSeats({
      vaultRepository, tenantVaultId, orderId, ownerOrganizationId: REPOSITORY_SAFE_EXAMPLES.organizationBusinessNumber,
      email: REPOSITORY_SAFE_EXAMPLES.individualEmail, role: 'RESPRSN',
      seats: [createSeat('representative-seat'), createSeat('technical-controller-seat'), createSeat('employee-seat')],
    });
    const [first, concurrent] = await Promise.all([confirm(), confirm()]);
    expect(first).toBeTruthy();
    expect(concurrent).toBe(first);
    const seats = await vaultRepository.getContainersInSection<ConfidentialStorageDoc>(tenantVaultId, getEnvSectionId('device-licenses'));
    expect(seats).toHaveLength(3);
    expect(seats.filter(seat => seat.status === 'issued')).toHaveLength(2);
    expect(seats.find(seat => seat.id === 'representative-seat')?.content).toMatchObject({ activationCode: first });
    expect(seats.find(seat => seat.id === 'technical-controller-seat')?.content).toMatchObject({ issuedToRole: 'RESPRSN' });
    expect(seats.find(seat => seat.id === 'employee-seat')?.status).toBe('available');
  });

  it('does not take or replace a historical professional second seat', async () => {
    const documents = [
      {
        id: 'representative-seat', status: 'active', sequence: 1,
        content: {
          id: 'representative-seat', tenantId: 'tenant-1', orderId: 'historical-order',
          userClass: 'employee', userCategory: 'default', type: 'mobile', status: 'active',
          plan: 'default', renewalCycle: '12m', reactivationEnabled: false,
          issuedToEmail: 'representative@example.test', issuedToRole: 'ISCO-08|1120',
        },
      },
      {
        id: 'professional-seat', status: 'active', sequence: 1,
        content: {
          id: 'professional-seat', tenantId: 'tenant-1', orderId: 'historical-order',
          userClass: 'employee', userCategory: 'default', type: 'mobile', status: 'active',
          plan: 'default', renewalCycle: '12m', reactivationEnabled: false,
          issuedToEmail: 'professional@example.test', issuedToRole: 'ISCO-08|2211',
        },
      },
    ] as ConfidentialStorageDoc[];
    const repository = {
      getContainersInSection: jest.fn(async () => documents),
      put: jest.fn(),
    } as any;

    await expect(reserveTechnicalControllerSeat({
      vaultRepository: repository,
      tenantVaultId: 'sector_tenant-1',
      representativeLicenseId: 'representative-seat',
    })).rejects.toThrow('No available initial seat remains');
    expect(repository.put).not.toHaveBeenCalled();
    expect(documents).toHaveLength(2);

    await expect(issueActivationCodeFromPool({
      vaultRepository: repository,
      tenantVaultId: 'sector_tenant-1',
      userClass: 'employee',
      type: 'mobile',
      email: 'technical-controller@example.test',
      role: 'RESPRSN',
    })).rejects.toThrow("No reusable or available license found for userClass='employee'");
    expect(repository.put).not.toHaveBeenCalled();
    expect(documents).toHaveLength(2);
  });
});
