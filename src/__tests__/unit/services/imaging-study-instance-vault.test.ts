// Flow contract: the confidential blob adapter receives only sealed bytes, and a fresh reader can retrieve and authenticate the original instance.
import { randomBytes, randomUUID } from 'node:crypto';
import { StorageMemAdapter } from '../../../database/storage/mem.storage.adapter';
import { StorageAdapterConfidentialBlobStore } from '../../../database/storage/storage-adapter-confidential-blob.store';
import { ImagingStudyInstanceVault } from '../../../services/ImagingStudyInstanceVault';

describe('ImagingStudy instance vault', () => {
  it('persists only an opaque blob and restores its bytes from a reconstructed service', async () => {
    const blobs = new StorageAdapterConfidentialBlobStore(new StorageMemAdapter(), 'memory');
    const context = { vaultId: randomUUID(), studyId: randomUUID(), instanceId: randomUUID() };
    const studyKey = randomBytes(32);
    const bytes = randomBytes(1024);
    const reference = await new ImagingStudyInstanceVault(blobs).store(studyKey, context, bytes);
    expect(typeof reference).toBe('string');
    const stored = await blobs.get(reference);
    expect(stored.contentType).toBe('application/octet-stream');
    expect(Buffer.from(stored.dataBytes)).not.toEqual(bytes);
    const fresh = new ImagingStudyInstanceVault(blobs);
    await expect(fresh.read(studyKey, context, reference)).resolves.toEqual(bytes);
    await expect(fresh.read(studyKey, { ...context, studyId: randomUUID() }, reference)).rejects.toThrow();
  });

  it('rejects altered blobs provided by the storage adapter', async () => {
    const blobs = new StorageAdapterConfidentialBlobStore(new StorageMemAdapter(), 'memory');
    const context = { vaultId: randomUUID(), studyId: randomUUID(), instanceId: randomUUID() };
    const studyKey = randomBytes(32);
    const reference = await new ImagingStudyInstanceVault(blobs).store(studyKey, context, randomBytes(1024));
    const { dataBytes } = await blobs.get(reference);
    dataBytes[dataBytes.length - 1] ^= 1;
    await expect(new ImagingStudyInstanceVault(blobs).read(studyKey, context, reference)).rejects.toThrow();
  });
});
