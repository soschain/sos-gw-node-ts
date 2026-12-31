// Flow contract: each DICOM instance is independently sealed with the study key and can be opened only in its original vault, study and instance context.
import { randomBytes, randomUUID } from 'node:crypto';
import { sealImagingStudyInstance, openImagingStudyInstance } from '../../../services/imaging-study-instance-protection';

describe('ImagingStudy instance protection', () => {
  const context = { vaultId: randomUUID(), studyId: randomUUID(), instanceId: randomUUID() };
  const studyKey = randomBytes(32);
  const bytes = randomBytes(1024);

  it('uses a new nonce for each encryption and restores the exact original bytes', () => {
    const first = sealImagingStudyInstance(studyKey, context, bytes);
    const second = sealImagingStudyInstance(studyKey, context, bytes);
    expect(first.subarray(1, 13)).not.toEqual(second.subarray(1, 13));
    expect(openImagingStudyInstance(studyKey, context, first)).toEqual(bytes);
    expect(openImagingStudyInstance(studyKey, context, second)).toEqual(bytes);
  });

  it.each(['vaultId', 'studyId', 'instanceId'] as const)('rejects ciphertext moved to a different %s', field => {
    const sealed = sealImagingStudyInstance(studyKey, context, bytes);
    expect(() => openImagingStudyInstance(studyKey, { ...context, [field]: randomUUID() }, sealed)).toThrow();
  });

  it('rejects the wrong study key, altered bytes, and incomplete envelopes', () => {
    const sealed = sealImagingStudyInstance(studyKey, context, bytes);
    const altered = Buffer.from(sealed);
    altered[altered.length - 1] ^= 1;
    expect(() => openImagingStudyInstance(randomBytes(32), context, sealed)).toThrow();
    expect(() => openImagingStudyInstance(studyKey, context, altered)).toThrow();
    expect(() => openImagingStudyInstance(studyKey, context, sealed.subarray(0, 12))).toThrow();
  });
});
