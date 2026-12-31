import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export type ImagingInstanceContext = Readonly<{ vaultId: string; studyId: string; instanceId: string }>;

const envelopeVersion = 1;
const nonceBytes = 12;
const tagBytes = 16;
const headerBytes = 1 + nonceBytes + tagBytes;

function associatedData({ vaultId, studyId, instanceId }: ImagingInstanceContext): Buffer {
  return Buffer.from(JSON.stringify(['ImagingStudy', envelopeVersion, vaultId, studyId, instanceId]));
}

/** Encrypts one original DICOM instance with the key of its study. */
export function sealImagingStudyInstance(
  studyKey: Uint8Array, context: ImagingInstanceContext, bytes: Uint8Array,
): Buffer {
  if (bytes.length === 0) throw new Error('The DICOM instance is empty.');
  const nonce = randomBytes(nonceBytes);
  const cipher = createCipheriv('aes-256-gcm', studyKey, nonce, { authTagLength: tagBytes });
  cipher.setAAD(associatedData(context));
  const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return Buffer.concat([Buffer.of(envelopeVersion), nonce, cipher.getAuthTag(), ciphertext]);
}

/** Authenticates the complete instance before releasing its original bytes. */
export function openImagingStudyInstance(
  studyKey: Uint8Array, context: ImagingInstanceContext, envelope: Uint8Array,
): Buffer {
  if (envelope.length <= headerBytes || envelope[0] !== envelopeVersion) {
    throw new Error('The DICOM instance envelope is invalid.');
  }
  const nonce = envelope.subarray(1, 1 + nonceBytes);
  const tag = envelope.subarray(1 + nonceBytes, headerBytes);
  const decipher = createDecipheriv('aes-256-gcm', studyKey, nonce, { authTagLength: tagBytes });
  decipher.setAAD(associatedData(context));
  decipher.setAuthTag(tag);
  const bytes = decipher.update(envelope.subarray(headerBytes));
  try {
    return Buffer.concat([bytes, decipher.final()]);
  } finally {
    bytes.fill(0);
  }
}
