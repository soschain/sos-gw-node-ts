// Flow contract: vault records retain separate sections; a bounded transaction commits a slot and its appointment together, competing offers cannot both acquire the slot, and failed or out-of-scope writes leave all sections intact. An ordered query returns only matching rows after its document ID cursor.
// src/__tests__/unit/database/repositories/vault/VaultMemRepository.test.ts
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.

import { VaultMemRepository } from '../../../../../database/repositories/vault/vault.mem.repository';
import { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import { getEnvSectionId } from '../../../../../utils/section-env';

describe('VaultMemRepository', () => {
  let repository: VaultMemRepository;

  beforeEach(() => {
    // We instantiate the actual class we want to test.
    repository = new VaultMemRepository();
  });

  it('orders matching pages independently of insertion order and an absent cursor', async () => {
    const collection = 'document-vault';
    const sectionId = 'invoice-index';
    const attribute = { name: 'protected-scope', value: 'selected-owner' };
    const row = (id: string, scope: typeof attribute = attribute) => ({ id, indexed: { attributes: [scope] } });
    await repository.put(collection, [row('0003'), row('0001'), row('0002', { ...attribute, value: 'other-owner' })], sectionId);
    const query = { sectionId, where: [attribute] };
    const first = await repository.query(collection, query, { hydrate: false, page: { limit: 1 } });
    expect(first.map(({ id }) => id)).toEqual(['0001']);
    await repository.delete(collection, '0001', sectionId);
    const next = await repository.query(collection, query, { hydrate: false, page: { limit: 1, after: '0001' } });
    expect(next.map(({ id }) => id)).toEqual(['0003']);
  });

  it('commits only one of two concurrent attempts to reserve the same slot across sections', async () => {
    type ReservationRecord = RecordBase & { appointmentId: string };
    const collection = 'test-vault';
    const slot = { sectionId: 'slots', documentId: 'slot-one' };
    const appointment = (id: string) => ({ sectionId: 'appointments', documentId: id });
    const reserve = (appointmentId: string) => repository.transactVaultDocuments<ReservationRecord, boolean>(
      collection, [slot, appointment(appointmentId)], async transaction => {
        if (transaction.read(slot)) return false;
        transaction.write(slot, { id: slot.documentId, appointmentId });
        transaction.write(appointment(appointmentId), { id: appointmentId, appointmentId });
        return true;
      });

    const results = await Promise.all([reserve('first-appointment'), reserve('second-appointment')]);
    expect(results.filter(Boolean)).toHaveLength(1);
    const winner = results[0] ? 'first-appointment' : 'second-appointment';
    expect(await repository.get(collection, slot.documentId, slot.sectionId)).toEqual({ id: slot.documentId, appointmentId: winner });
    expect(await repository.listContainersInSection(collection, 'appointments')).toEqual([{ id: winner, appointmentId: winner }]);
  });

  it('rolls back buffered writes when the operation fails or writes outside the declared set', async () => {
    const collection = 'test-vault';
    const slot = { sectionId: 'slots', documentId: 'slot-one' };
    const appointment = { sectionId: 'appointments', documentId: 'appointment-one' };
    const original = { id: slot.documentId, state: 'free' };
    await repository.put(collection, [original], slot.sectionId);
    await expect(repository.transactVaultDocuments<RecordBase & { state?: string }, void>(collection, [slot, appointment], async transaction => {
      transaction.write(slot, { ...original, state: 'busy' });
      transaction.write(appointment, { id: appointment.documentId });
      throw new Error('transaction-aborted');
    })).rejects.toThrow('transaction-aborted');
    expect(await repository.get(collection, slot.documentId, slot.sectionId)).toEqual(original);
    expect(await repository.get(collection, appointment.documentId, appointment.sectionId)).toBeUndefined();

    await expect(repository.transactVaultDocuments(collection, [slot], async transaction => {
      transaction.write(slot, { id: slot.documentId });
      transaction.write(appointment, { id: appointment.documentId });
    })).rejects.toThrow('outside the declared');
    expect(await repository.get(collection, slot.documentId, slot.sectionId)).toEqual(original);
  });

  it('should create a new vault and confirm it exists', async () => {
    // Act
    const result = await repository.createNewVault({ id: 'test-vault' });
    const vaultConfig = await repository.getVaultConfig('test-vault');
    const registeredAsTenant = await repository.vaultExists('test-vault');

    // Assert
    expect(result).toBe(true);
    expect(vaultConfig).toBeDefined();
    // `vaultExists` checks tenant registration inside the host's `tenants` section, not physical vault creation.
    expect(registeredAsTenant).toBe(false);
  });

  it('should return false if creating a vault that already exists', async () => {
    // Arrange
    await repository.createNewVault({ id: 'test-vault' });

    // Act
    const result = await repository.createNewVault({ id: 'test-vault' });

    // Assert
    expect(result).toBe(false);
  });

  describe('put and get operations', () => {
    type TestDoc = RecordBase & { data: string };
    const testDoc: TestDoc = { id: 'doc-1', data: 'some-value' };
    const vaultId = 'my-vault';

    beforeEach(async () => {
      await repository.createNewVault({ id: vaultId });
    });

    it('should put a document into the default section and get it back', async () => {
      // Act
      await repository.put(vaultId, [testDoc]);
      const retrievedDoc = await repository.get(vaultId, 'doc-1');

      // Assert
      expect(retrievedDoc).toBeDefined();
      expect(retrievedDoc).toEqual(testDoc);
    });

    it('should correctly add a document to a specific section and allow it to be retrieved', async () => {
      // Arrange
      const sectionId = getEnvSectionId('tenants');

      // Act: This is the exact operation that fails in the integration test.
      await repository.put(vaultId, [testDoc], sectionId);
      const tenants = await repository.getContainersInSection(vaultId, sectionId);

      // Assert: This will fail with the buggy implementation.
      expect(tenants).toHaveLength(1);
      expect(tenants[0]).toEqual(testDoc);
    });

    it('should update an existing document when put is called again with the same id', async () => {
      // Arrange
      const updatedDoc: TestDoc = { id: 'doc-1', data: 'new-value' };
      await repository.put(vaultId, [testDoc]); // Put initial version

      // Act
      await repository.put(vaultId, [updatedDoc]);
      const retrievedDoc = await repository.get(vaultId, 'doc-1');

      // Assert
      expect(retrievedDoc).toEqual(updatedDoc);
    });

    it('getContainersInSection should return an empty array for a non-existent section', async () => {
        // Act
        const results = await repository.getContainersInSection(vaultId, 'non-existent-section');

        // Assert
        expect(results).toEqual([]);
    });

    it('should add multiple documents to the same section across multiple calls', async () => {
      // Arrange
      const docA: TestDoc = { id: 'doc-a', data: 'value-a' };
      const docB: TestDoc = { id: 'doc-b', data: 'value-b' };
      const sectionId = 'multiple-puts';
      
      // Act
      await repository.put(vaultId, [docA], sectionId);
      await repository.put(vaultId, [docB], sectionId); // This call was overwriting the section
      
      // Assert
      const retrievedDocs = await repository.getContainersInSection(vaultId, sectionId);
      expect(retrievedDocs).toHaveLength(2);
      expect(retrievedDocs).toContainEqual(docA);
      expect(retrievedDocs).toContainEqual(docB);
    });
  });
});
