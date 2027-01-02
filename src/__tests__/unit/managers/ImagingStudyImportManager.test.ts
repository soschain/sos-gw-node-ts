// Flow contract: a study starts incomplete, accepts each declared instance exactly once, survives service reconstruction, and exposes only the completed study and authorized original bytes.
import { randomBytes } from 'node:crypto';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { ImagingStudyClaim } from 'fhir-data-utils-ts/claims';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { StorageMemAdapter } from '../../../database/storage/mem.storage.adapter';
import { StorageAdapterConfidentialBlobStore } from '../../../database/storage/storage-adapter-confidential-blob.store';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../../gdc-backend-utils-node/adapters/node/crypto';
import { ImagingStudyImportManager } from '../../../managers/ImagingStudyImportManager';
import { TenantsCacheManager } from '../../../managers/TenantsCacheManager';
import { ImagingStudyInstanceVault } from '../../../services/ImagingStudyInstanceVault';
import { InMemoryEnvelopeAdapter } from '../../../services/kms-envelope-adapter';
import { KmsService } from '../../../services/KmsService';
import { InMemoryWrappedKeyRepository } from '../../../services/wrapped-key-repository';

const subjectDid = `did:web:${safe.domain}:subject`;
const alternateSubjectDid = `did:web:${safe.domain}:another-subject`;
const studyUid = '2.25.2026';
const seriesUid = '2.25.202601';
const first = { studyUid, seriesUid, instanceUid: '2.25.20260101' };
const second = { studyUid, seriesUid, instanceUid: '2.25.20260102' };
const scope = { collection: safe.tenantId, vaultId: safe.tenantId, subjectDid };

function dicomBytes(identity: typeof first, number: number, pixels = randomBytes(256)) {
  // Explicit VR little endian Part 10 envelope, with only the elements used by this test.
  function element(group: number, tag: number, vr: string, value: Buffer) {
    const header = Buffer.alloc(vr === 'OB' ? 12 : 8);
    header.writeUInt16LE(group);
    header.writeUInt16LE(tag, 2);
    header.write(vr, 4, 'ascii');
    if (vr === 'OB') header.writeUInt32LE(value.length, 8);
    else header.writeUInt16LE(value.length, 6);
    return Buffer.concat([header, value]);
  }
  const text = (value: string) => Buffer.from(value.padEnd(value.length + value.length % 2, '\0'));
  return Buffer.concat([
    Buffer.alloc(128), Buffer.from('DICM'),
    element(0x0002, 0x0010, 'UI', text('1.2.840.10008.1.2.1')),
    element(0x0008, 0x0016, 'UI', text('1.2.840.10008.5.1.4.1.1.4')),
    element(0x0008, 0x0018, 'UI', text(identity.instanceUid)),
    element(0x0008, 0x0020, 'DA', text('20260102')),
    element(0x0008, 0x0060, 'CS', Buffer.from('MR')),
    element(0x0020, 0x000d, 'UI', text(identity.studyUid)),
    element(0x0020, 0x000e, 'UI', text(identity.seriesUid)),
    element(0x0020, 0x0013, 'IS', Buffer.from(`${number} `)),
    element(0x7fe0, 0x0010, 'OB', pixels),
  ]);
}

describe('ImagingStudy import', () => {
  let kms: KmsService;

  afterEach(() => kms?.destroy());

  it('resumes a partial import and registers only after verified receipt of every declared DICOM instance', async () => {
    const repository = new VaultMemRepository();
    const tenants = new TenantsCacheManager(repository, () => kms, safe.tenantId);
    kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants, {
      wrappedKeyRepository: new InMemoryWrappedKeyRepository(), envelopeAdapter: new InMemoryEnvelopeAdapter(),
    });
    await kms.init();
    await kms.provisionKeys(scope.vaultId);
    const blobs = new StorageAdapterConfidentialBlobStore(new StorageMemAdapter(), 'memory');
    const options = { repository, kms, instances: new ImagingStudyInstanceVault(blobs) };
    const service = new ImagingStudyImportManager(options);
    const firstBytes = dicomBytes(first, 2);
    const replacement = dicomBytes(first, 2);
    const secondBytes = dicomBytes(second, 1);
    const resource = {
      resourceType: ResourceTypesFhirR4.ImagingStudy,
      meta: { claims: { [ImagingStudyClaim.Identifier]: `urn:dicom:uid|urn:oid:${studyUid}` } },
    };
    const manifest = [first, second];
    const { id } = await service.start(scope, resource, manifest);
    await expect(service.register(scope, [{ id, studyUid }])).rejects.toThrow();
    await expect(service.readInstance(scope, id, first.instanceUid)).rejects.toThrow();
    await expect(service.storeDicom(scope, studyUid, firstBytes)).resolves.toEqual({
      instanceUid: first.instanceUid, sopClassUid: '1.2.840.10008.5.1.4.1.1.4',
    });
    await expect(service.register(scope, [{ id, studyUid }])).rejects.toThrow(/missing instances/u);

    const restarted = new ImagingStudyImportManager(options);
    await expect(restarted.start(scope, resource, manifest)).resolves.toMatchObject({
      id, received: [first.instanceUid], complete: false,
    });
    await restarted.storeInstance(scope, id, first, firstBytes);
    await expect(restarted.storeInstance(scope, id, first, replacement)).rejects.toThrow();
    await expect(restarted.storeInstance(scope, id, second, firstBytes)).rejects.toThrow();
    await expect(restarted.storeInstance(scope, id, { ...second, seriesUid: first.instanceUid }, secondBytes)).rejects.toThrow();
    await restarted.storeInstance(scope, id, second, secondBytes);
    await expect(restarted.register(scope, [{ id, studyUid: `${studyUid}.9` }])).rejects.toThrow();
    const [result] = await restarted.register(scope, [{ id, studyUid }]);
    expect(result.meta.claims).toMatchObject({
      [ImagingStudyClaim.Subject]: subjectDid,
      [ImagingStudyClaim.NumberOfSeries]: 1,
      [ImagingStudyClaim.NumberOfInstances]: 2,
      [ImagingStudyClaim.Started]: '2026-01-02',
      [ImagingStudyClaim.Modality]: 'http://dicom.nema.org/resources/ontology/DCM|MR',
    });
    await expect(restarted.register(scope, [{ id, studyUid }])).resolves.toEqual([result]);
    await expect(restarted.readStudy(scope, id)).resolves.toMatchObject({
      resource: result, manifest: [{ ...first, instanceNumber: 2 }, { ...second, instanceNumber: 1 }],
      fhirR4: {
        id: Buffer.from(id, 'base64url').toString('hex'),
        subject: { type: 'Patient', identifier: { system: 'urn:ietf:rfc:3986', value: subjectDid } },
        series: [{ uid: seriesUid, instance: [{ uid: first.instanceUid }, { uid: second.instanceUid }] }],
      },
    });
    await expect(restarted.list(scope)).resolves.toMatchObject({ resources: [result] });
    await expect(restarted.readInstance(scope, id, second.instanceUid)).resolves.toEqual(secondBytes);
    await expect(restarted.readDicom(scope, studyUid, seriesUid, second.instanceUid)).resolves.toEqual(secondBytes);
    await expect(restarted.readDicom(scope, studyUid, `${seriesUid}.9`, second.instanceUid)).rejects.toThrow();
    await expect(restarted.readInstance({ ...scope, subjectDid: alternateSubjectDid }, id, second.instanceUid)).rejects.toThrow();
  });
});
