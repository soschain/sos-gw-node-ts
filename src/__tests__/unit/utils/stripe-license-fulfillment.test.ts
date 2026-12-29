// Flow contract: confirming one verified sandbox Offer grants its seats and receipt once.
// Concurrent confirmations and retries after a storage interruption preserve allocated seats.
import { describe, expect, it, jest } from '@jest/globals';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { persistStripeLicenseFulfillment } from '../../../utils/stripe-license-fulfillment';

describe('Stripe sandbox licence fulfillment', () => {
  it.each(['employee', 'individual'])('grants %s seats only once across concurrent confirmations and retries', async (kind) => {
    const repository = new VaultMemRepository();
    const input = {
      repository,
      offerId: 'offer-001',
      licenseVault: 'license-vault',
      licenseSection: 'seats',
      receiptVault: 'receipt-vault',
      receiptSection: 'communications',
      licenseDocs: [
        { id: 'random-1', content: { id: 'random-1', userClass: kind } },
        { id: 'random-2', content: { id: 'random-2', userClass: kind } },
      ],
    };
    const persist = (message: string) => persistStripeLicenseFulfillment(
      input, async id => ({ id, content: { message } }),
    );

    const receipts = await Promise.all([persist('first'), persist('other')]);
    expect(receipts[0]).toEqual(receipts[1]);
    expect(await repository.getContainersListInSection('license-vault', 'seats')).toHaveLength(2);
    expect(await repository.getContainersListInSection('receipt-vault', 'communications')).toHaveLength(1);
    const [seatId] = await repository.getContainersListInSection('license-vault', 'seats');
    await repository.put('license-vault', [{ id: seatId, content: { status: 'assigned' } }], 'seats');
    await expect(persist('retry')).resolves.toEqual(receipts[0]);
    await expect(repository.get('license-vault', seatId, 'seats')).resolves.toMatchObject({
      content: { status: 'assigned' },
    });
  });

  it('resumes when seats committed but receipt persistence failed', async () => {
    const repository = new VaultMemRepository();
    const input = {
      repository,
      offerId: 'offer-002',
      licenseVault: 'license-vault',
      licenseSection: 'seats',
      receiptVault: 'receipt-vault',
      receiptSection: 'communications',
      licenseDocs: [{ id: 'random', content: { id: 'random' } }],
    };
    const createReceipt = jest.fn(async (id: string) => ({ id, content: { message: 'confirmed' } }));
    const transact = repository.transactVaultDocuments.bind(repository);
    const outage = jest.spyOn(repository, 'transactVaultDocuments').mockImplementation(
      (vault, addresses, apply) => vault === 'receipt-vault'
        ? Promise.reject(new Error('Receipt storage unavailable'))
        : transact(vault, addresses, apply),
    );
    await expect(persistStripeLicenseFulfillment(input, createReceipt)).rejects.toThrow('Receipt storage unavailable');
    expect(await repository.getContainersListInSection('license-vault', 'seats')).toHaveLength(1);
    outage.mockRestore();
    await expect(persistStripeLicenseFulfillment(input, createReceipt)).resolves.toMatchObject({
      content: { message: 'confirmed' },
    });
    expect(await repository.getContainersListInSection('license-vault', 'seats')).toHaveLength(1);
  });
});
