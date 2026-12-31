// Flow contract: Firestore stores canonical protected documents inline until a configured size boundary requires blob externalization. A wearable sample in the tenant vault is conditional on the current revision of the original root authority document. Ordered queries keep their cursor after a delete. Expiry removes only opted-in, expired inline records in the declared section, with each group deleted once under concurrent cleanup.
import { createHmac } from 'node:crypto';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import { RulesTestEnvironment, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { buildExampleConfidentialStorageDoc, buildExampleConfidentialJwe } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { FirestoreVaultRepository } from '../../../database/repositories/firestore/firestore.vault.repository';
import { IncidentDeviceAuthorityFirestore } from '../../../adapters/incident-device-authority-firestore';
import { mockKmsService } from '../../mocks/kms.mock';
import { getEnvSectionId } from '../../../utils/section-env';
import type { IConfidentialBlobStore } from '../../../database/storage/IConfidentialBlobStore';
import {
  CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV,
  FIRESTORE_CONFIDENTIAL_DOC_INLINE_MAX_BYTES_ENV,
} from '../../../database/repositories/vault/confidential-storage-persistence';

const SMALL_INLINE_THRESHOLD_BYTES = '64';
const SMALL_FIRESTORE_DOC_THRESHOLD_BYTES = '256';
const LARGE_CIPHERTEXT = 'x'.repeat(512);
const LARGE_INDEXED_VALUE = 'z'.repeat(512);

class InMemoryConfidentialBlobStore implements IConfidentialBlobStore {
  readonly provider = 'mem';
  private readonly blobs = new Map<string, Uint8Array>();

  async put(dataBytes: Uint8Array, contentType: string) {
    const blobRef = `blob-${this.blobs.size + 1}`;
    this.blobs.set(blobRef, dataBytes);
    return { blobRef, locator: `mem://${blobRef}`, contentType };
  }

  async get(blobRef: string) {
    const dataBytes = this.blobs.get(blobRef);
    if (!dataBytes) {
      throw new Error(`Missing test blob '${blobRef}'.`);
    }
    return { dataBytes, contentType: 'application/jose+json' };
  }
}

describe('FirestoreVaultRepository (Integration)', () => {
  let repository: FirestoreVaultRepository;
  let testEnv: RulesTestEnvironment;
  let blobStore: InMemoryConfidentialBlobStore;
  const vaultId = 'my-confidential-vault';
  const hostCollectionName = 'host';
  const testConfidentialDoc = buildExampleConfidentialStorageDoc();

  beforeAll(async () => {
    // Set the emulator host, which the FirestoreVaultRepository constructor will pick up.
    process.env.FIRESTORE_EMULATOR_HOST = 'localhost:8080';
    testEnv = await initializeTestEnvironment({
      projectId: 'firestore-vault-test-2',
    });
    if (!getApps().length) {
      initializeApp({ projectId: 'firestore-vault-test-2' });
    }
  });

  beforeEach(async () => {
    delete process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV];
    delete process.env[FIRESTORE_CONFIDENTIAL_DOC_INLINE_MAX_BYTES_ENV];
    await testEnv.clearFirestore();
    blobStore = new InMemoryConfidentialBlobStore();
    repository = new FirestoreVaultRepository(getFirestore(), hostCollectionName, blobStore);
    await repository.createNewVault({ id: vaultId } as any);
  });

  afterAll(async () => {
    await testEnv.cleanup();
    // Unset the emulator host to avoid affecting other tests
    delete process.env.FIRESTORE_EMULATOR_HOST;
  });

  it('removes bounded expired inline groups once and preserves other sections, live rows and blobs', async () => {
    const section = 'expiring-jobs';
    const now = Math.floor(Date.now() / 1000);
    const grouped = (id: string, group: string, expiry: number) => ({
      id, retentionGroup: group, retentionExpiresAtSeconds: expiry,
    });
    const expired = [
      grouped('job-a', 'group-a', now - 120),
      grouped('job-a-part', 'group-a', now - 120),
      grouped('job-b', 'group-b', now - 60),
    ];
    const kept = [
      { id: 'ordinary' },
      grouped('next', 'group-next', now + 3600),
      { ...grouped('blob-backed', 'group-a', now - 120), blob: { blobRef: 'external-fixture' } },
    ];
    expect(await repository.put(vaultId, [...expired, ...kept], section)).toBe(true);
    expect(await repository.put(vaultId, [expired[0]], 'another-section')).toBe(true);
    expect(await repository.put('another-vault', [expired[0]], section)).toBe(true);

    await expect(repository.purgeExpiredDocumentGroups(vaultId, section, now, 1)).resolves.toBe(2);
    const removed = await Promise.all([
      repository.purgeExpiredDocumentGroups(vaultId, section, now + 7200, 2),
      repository.purgeExpiredDocumentGroups(vaultId, section, now + 7200, 2),
    ]);
    expect(removed.sort()).toEqual([0, 1]);
    const physical = await getFirestore().collection(vaultId).doc(section).collection('documents').get();
    expect(physical.docs.map(doc => doc.id).sort()).toEqual(kept.map(doc => doc.id).sort());
    await expect(repository.get(vaultId, expired[0].id, 'another-section')).resolves.toEqual(expired[0]);
    await expect(repository.get('another-vault', expired[0].id, section)).resolves.toEqual(expired[0]);
    await expect(repository.purgeExpiredDocumentGroups(vaultId, section, now, 101)).rejects.toThrow(TypeError);
  });

  it('fences the tenant sample against withdrawal at the original Firestore grant address', async () => {
    const firestore = getFirestore();
    const namespace = 'incident-firestore-fixture';
    const now = Date.parse('2026-12-03T08:00:05Z');
    const measuredSince = '2026-12-03T08:00:00Z';
    const authority = new IncidentDeviceAuthorityFirestore(firestore, {
      namespace, now: () => now, getCustodianAccessToken: async () => null,
      kms: { ...mockKmsService, getHmacBase64Url: async (value, tenant) =>
        createHmac('sha256', tenant).update(value).digest('base64url') },
    }, repository, async () => vaultId);
    const scope = {
      tenantId: 'synthetic-tenant', jurisdiction: 'CA-BC', sector: 'health-care', incidentId: 'synthetic-incident',
      responderDid: 'did:web:example.invalid:responder', subjectDid: 'did:web:example.invalid:individual:subject',
    };
    const revision = await authority.replaceGrant(scope, null, {
      sourceId: 'regional-vault', patientId: 'fixture-patient', deviceId: 'fixture-device',
      measuredSince, validUntil: '2026-12-03T08:10:00Z',
    });
    const grant = await authority.resolveAuthorization(scope);
    expect(grant).toMatchObject({ revision });
    const rootGrant = firestore.collection(`${namespace}-grants`).doc(grant!.grantId);
    expect((await rootGrant.get()).data()).toMatchObject({ versionId: revision, status: 'active' });

    const sectionId = 'fixture-incident-readings';
    const reading = (id: string) => ({
      address: { sectionId, documentId: id },
      document: { ...testConfidentialDoc, id },
      measuredAt: now,
    });
    const prior = reading('capture-before-stop');
    await expect(authority.recordAuthorizedReading(grant!, measuredSince, prior)).resolves.toBe(true);
    await expect(repository.get(vaultId, prior.document.id, sectionId)).resolves.toEqual(prior.document);

    const withdrawn = await authority.revokeGrant(scope, grant!.revision);
    expect(withdrawn).toBeTruthy();
    expect((await rootGrant.get()).data()).toMatchObject({ versionId: withdrawn, status: 'inactive' });
    const delayed = reading('capture-after-stop');
    await expect(authority.recordAuthorizedReading(grant!, measuredSince, delayed)).resolves.toBe(false);
    await expect(repository.get(vaultId, delayed.document.id, sectionId)).resolves.toBeUndefined();
  });

  describe('put and get operations', () => {
    it('should put a ConfidentialStorageDoc into a specific section and get it back by id', async () => {
      const sectionId = getEnvSectionId('employees');

      await repository.put(vaultId, [testConfidentialDoc], sectionId);
      const retrievedDoc = await repository.get(vaultId, testConfidentialDoc.id, sectionId);

      expect(retrievedDoc).toBeDefined();
      expect(retrievedDoc).toEqual(testConfidentialDoc);

      const persistedSnapshot = await getFirestore()
        .collection(vaultId)
        .doc(sectionId)
        .collection('documents')
        .doc(testConfidentialDoc.id)
        .get();
      const persistedPayload = persistedSnapshot.data();
      expect(persistedPayload?.jwe).toBeDefined();
      expect(persistedPayload?.blob).toBeUndefined();
    });

    it('should update an existing document when put is called again with the same id', async () => {
        const updatedDoc = buildExampleConfidentialStorageDoc({
          sequence: 1,
          jwe: {
            ...buildExampleConfidentialJwe(),
            ciphertext: 'updated-ciphertext',
          },
        });
        await repository.put(vaultId, [testConfidentialDoc]);

        await repository.put(vaultId, [updatedDoc]);
        const retrievedDoc = await repository.get(vaultId, testConfidentialDoc.id);

        expect(retrievedDoc).toEqual(updatedDoc);
    });

    it('should externalize oversized JWE payloads when the global inline threshold is lowered', async () => {
      process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV] = SMALL_INLINE_THRESHOLD_BYTES;
      const sectionId = getEnvSectionId('employees');
      const largeDoc = buildExampleConfidentialStorageDoc({
        jwe: {
          ...buildExampleConfidentialJwe(),
          ciphertext: LARGE_CIPHERTEXT,
        },
      });

      await repository.put(vaultId, [largeDoc], sectionId);

      const persistedSnapshot = await getFirestore()
        .collection(vaultId)
        .doc(sectionId)
        .collection('documents')
        .doc(largeDoc.id)
        .get();
      const persistedPayload = persistedSnapshot.data();
      expect(persistedPayload?.jwe).toBeUndefined();
      expect(persistedPayload?.blob).toMatchObject({
        provider: 'mem',
        contentType: 'application/jose+json',
      });
    });

    it('should externalize when the Firestore document guardrail is exceeded even if the JWE is small', async () => {
      process.env[FIRESTORE_CONFIDENTIAL_DOC_INLINE_MAX_BYTES_ENV] = SMALL_FIRESTORE_DOC_THRESHOLD_BYTES;
      const sectionId = getEnvSectionId('employees');
      const largeIndexedDoc = buildExampleConfidentialStorageDoc({
        indexed: {
          attributes: [
            { name: 'hmac_for_large_field', value: LARGE_INDEXED_VALUE },
          ],
        },
      });

      await repository.put(vaultId, [largeIndexedDoc], sectionId);

      const persistedSnapshot = await getFirestore()
        .collection(vaultId)
        .doc(sectionId)
        .collection('documents')
        .doc(largeIndexedDoc.id)
        .get();
      const persistedPayload = persistedSnapshot.data();
      expect(persistedPayload?.jwe).toBeUndefined();
      expect(persistedPayload?.blob).toMatchObject({
        provider: 'mem',
        contentType: 'application/jose+json',
      });
    });
  });

  describe('query operations', () => {
    it('pages matching protected rows by document ID without hydrating originals', async () => {
      process.env[CONFIDENTIAL_JWE_INLINE_MAX_BYTES_ENV] = SMALL_INLINE_THRESHOLD_BYTES;
      const section = 'invoice_documents';
      const scope = { name: 'protected_scope', value: 'buyer_scope' };
      const invoice = { name: 'protected_kind', value: 'invoice' };
      const row = (id: string, matchesScope: boolean, matchesKind = true) => buildExampleConfidentialStorageDoc({
        id,
        jwe: { ...buildExampleConfidentialJwe(), ciphertext: LARGE_CIPHERTEXT },
        indexed: { attributes: [
          matchesScope ? { ...scope, type: 'opaque', unique: false } : { ...scope, value: 'other_scope' },
          matchesKind ? invoice : { ...invoice, value: 'different_kind' },
        ] },
      });
      const rows = [row('0000', true), row('0100', true), row('0200', true), row('0300', true, false),
        ...Array.from({ length: 70 }, (_, i) => row(String(i + 1).padStart(4, '0'), false))];
      expect(await repository.put(vaultId, rows, section)).toBe(true);
      expect(await repository.put(vaultId, [row('0050', true)], 'other_section')).toBe(true);
      expect(await repository.put('other_vault', [row('0050', true)], section)).toBe(true);

      const query = { sectionId: section, where: [scope, invoice] };
      const firstPage = { hydrate: false, page: { limit: 2 } };
      const first = await repository.query(vaultId, query, firstPage);
      expect(first.map(({ id }) => id)).toEqual(['0000', '0100']);
      expect(first[0]).toHaveProperty('blob');
      expect(first[0]).not.toHaveProperty('jwe');
      const hydrated = await repository.query(vaultId, query, { page: { limit: 1 } });
      expect(hydrated[0]).toHaveProperty('jwe.ciphertext', LARGE_CIPHERTEXT);
      expect(await repository.delete(vaultId, '0100', section)).toBe(true);
      const followingPage = { hydrate: false, page: { limit: 2, after: '0100' } };
      expect((await repository.query(vaultId, query, followingPage)).map(({ id }) => id)).toEqual(['0200']);
      const finalPage = { hydrate: false, page: { limit: 2, after: '0200' } };
      expect(await repository.query(vaultId, query, finalPage)).toEqual([]);
      await expect(repository.query(vaultId, query, { page: { limit: 0 } })).rejects.toThrow(/Vault page limit/);
      await expect(repository.query(vaultId, query, { page: { limit: 1, after: 'other_vault/0100' } })).rejects.toThrow(/document ID cursor/);
    });


    it('should find a document by a unique indexed attribute using the query method', async () => {
      const sectionId = getEnvSectionId('employees');
      await repository.put(vaultId, [testConfidentialDoc], sectionId);
      const queryObj = {
        section: sectionId,
        equals: {
          'indexed.attributes': {
            name: 'hmac_for_email',
            value: 'hmac_for_test@example.com',
            unique: true,
          },
        },
      };

      const results = await repository.query(vaultId, queryObj);

      expect(results).toHaveLength(1);
      expect(results[0]).toEqual(testConfidentialDoc);
    });

    it('should return an empty array if no document matches the query', async () => {
      const sectionId = getEnvSectionId('employees');
      await repository.put(vaultId, [testConfidentialDoc], sectionId);
      const queryObj = {
        section: sectionId,
        equals: {
          'indexed.attributes': {
            name: 'hmac_for_email',
            value: 'wrong_value',
          },
        },
      };
      
      const results = await repository.query(vaultId, queryObj);

      expect(results).toHaveLength(0);
    });

    it('should find multiple documents by a non-unique indexed attribute using the query method', async () => {
      const sectionId = getEnvSectionId('employees');
      const anotherAdminDoc = buildExampleConfidentialStorageDoc({
        id: 'doc-2',
        indexed: {
          attributes: [
            { name: 'hmac_for_role', value: 'hmac_for_admin' }, // Same role
            { name: 'hmac_for_email', value: 'hmac_for_another@example.com', unique: true }
          ],
        },
      });
      await repository.put(vaultId, [testConfidentialDoc, anotherAdminDoc], sectionId);

      const queryObj = {
        section: sectionId,
        equals: {
          'indexed.attributes': {
            name: 'hmac_for_role',
            value: 'hmac_for_admin',
          },
        },
      };

      const results = await repository.query(vaultId, queryObj);

      expect(results).toHaveLength(2);
      expect(results).toEqual(expect.arrayContaining([testConfidentialDoc, anotherAdminDoc]));
    });
  });
});
