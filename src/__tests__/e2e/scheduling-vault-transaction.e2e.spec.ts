// Flow contract: 1. Start a transaction against a native database and declare a shared Slot and one Appointment. 2. Run two eligible reservations from separate repository instances. 3. Read back the single winning reservation and its Appointment. 4. Abort a time change and read back the original records. 5. Move the appointment to another slot, release the original one and read back the same appointment identifier. Authorization invariant: this persistence test passes exact addresses in one synthetic tenant vault. Persistence invariant: Slot and Appointment are committed or rolled back together across sections.
import { randomUUID } from 'node:crypto';
import { deleteApp, initializeApp, type App } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import { Pool } from 'pg';
import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import { FirestoreVaultRepository } from '../../database/repositories/firestore/firestore.vault.repository';
import { PostgresVaultRepository } from '../../database/repositories/postgres/postgres.vault.repository';
import { ensurePostgresVaultSchema } from '../../database/repositories/postgres/postgres.schema';
import type { IVaultRepository } from '../../database/repositories/vault/vault.repository';

type ReservationRecord = RecordBase & { appointmentId?: string; slotId?: string };

const slot = { sectionId: 'slots', documentId: 'one-slot' };
const appointment = (documentId: string) => ({ sectionId: 'appointments', documentId });

describe.each(['Firestore', 'PostgreSQL'])('%s scheduling vault transaction', (backend) => {
  let repos: [IVaultRepository, IVaultRepository];
  let app: App | undefined;
  let pool: Pool | undefined;

  beforeAll(async () => {
    if (backend === 'Firestore') {
      if (!process.env.FIRESTORE_EMULATOR_HOST?.startsWith('127.0.0.1:')) {
        throw new Error('A loopback Firestore emulator is required.');
      }
      app = initializeApp({ projectId: 'demo-gw-scheduling-vault' }, 'scheduling-vault');
      const db = getFirestore(app);
      repos = [new FirestoreVaultRepository(db, 'host'), new FirestoreVaultRepository(db, 'host')];
    } else {
      const connectionString = process.env.GW_SCHEDULING_TEST_POSTGRES_URL;
      if (!connectionString || new URL(connectionString).hostname !== '127.0.0.1') {
        throw new Error('A loopback PostgreSQL test database is required.');
      }
      pool = new Pool({ connectionString });
      const schema = 'scheduling_vault_test';
      await ensurePostgresVaultSchema(pool, schema);
      repos = [new PostgresVaultRepository(pool, 'host', schema), new PostgresVaultRepository(pool, 'host', schema)];
    }
  });

  afterAll(async () => {
    if (app) await deleteApp(app);
    if (pool) await pool.end();
  });

  it('reserves once, rolls back a failed move and commits a move on the same appointment', async () => {
    const collection = `test-${randomUUID()}`;
    const reserve = (repository: IVaultRepository, appointmentId: string) =>
      repository.transactVaultDocuments<ReservationRecord, boolean>(collection, [slot, appointment(appointmentId)], async tx => {
        if (tx.read(slot)?.appointmentId) return false;
        tx.write(slot, { id: slot.documentId, appointmentId });
        tx.write(appointment(appointmentId), { id: appointmentId, slotId: slot.documentId });
        return true;
      });

    const results = await Promise.all([reserve(repos[0], 'first-appointment'), reserve(repos[1], 'second-appointment')]);
    expect(results.filter(Boolean)).toHaveLength(1);
    const winner = results[0] ? 'first-appointment' : 'second-appointment';
    const winnerAppointment = appointment(winner);
    await expect(repos[1].get(collection, slot.documentId, slot.sectionId)).resolves.toEqual({ id: slot.documentId, appointmentId: winner });
    await expect(repos[1].listContainersInSection(collection, 'appointments')).resolves.toEqual([{ id: winner, slotId: slot.documentId }]);

    const newSlot = { sectionId: slot.sectionId, documentId: 'later-slot' };
    const move = (abort: boolean) => repos[0].transactVaultDocuments<ReservationRecord, void>(
      collection, [slot, newSlot, winnerAppointment], async tx => {
        expect(tx.read(slot)?.appointmentId).toBe(winner);
        expect(tx.read(winnerAppointment)?.slotId).toBe(slot.documentId);
        expect(tx.read(newSlot)).toBeUndefined();
        tx.write(slot, { id: slot.documentId });
        tx.write(newSlot, { id: newSlot.documentId, appointmentId: winner });
        tx.write(winnerAppointment, { id: winner, slotId: newSlot.documentId });
        if (abort) throw new Error('change-aborted');
      });

    await expect(move(true)).rejects.toThrow('change-aborted');
    await expect(repos[1].get(collection, slot.documentId, slot.sectionId)).resolves.toEqual({ id: slot.documentId, appointmentId: winner });
    await expect(repos[1].get(collection, newSlot.documentId, newSlot.sectionId)).resolves.toBeUndefined();
    await expect(repos[1].get(collection, winner, winnerAppointment.sectionId)).resolves.toEqual({ id: winner, slotId: slot.documentId });

    await move(false);
    await expect(repos[1].get(collection, slot.documentId, slot.sectionId)).resolves.toEqual({ id: slot.documentId });
    await expect(repos[1].get(collection, newSlot.documentId, newSlot.sectionId)).resolves.toEqual({ id: newSlot.documentId, appointmentId: winner });
    await expect(repos[1].listContainersInSection(collection, 'appointments')).resolves.toEqual([{ id: winner, slotId: newSlot.documentId }]);
    await expect(reserve(repos[1], 'next-appointment')).resolves.toBe(true);
  });
});
