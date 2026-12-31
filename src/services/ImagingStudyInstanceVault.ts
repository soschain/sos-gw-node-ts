import type { ConfidentialBlobStore } from 'sos-sdk-core-ts/confidential-storage-persistence';
import {
  openImagingStudyInstance,
  sealImagingStudyInstance,
  type ImagingInstanceContext,
} from './imaging-study-instance-protection';

const sealedInstanceMediaType = 'application/octet-stream';

/** Keeps original DICOM bytes and study keys outside the storage adapter boundary. */
export class ImagingStudyInstanceVault {
  constructor(private readonly blobs: ConfidentialBlobStore) {}

  async store(studyKey: Uint8Array, context: ImagingInstanceContext, bytes: Uint8Array): Promise<string> {
    const sealed = sealImagingStudyInstance(studyKey, context, bytes);
    const { blobRef } = await this.blobs.put(sealed, sealedInstanceMediaType);
    if (!blobRef) throw new Error('The confidential store returned no DICOM instance reference.');
    return blobRef;
  }

  async read(studyKey: Uint8Array, context: ImagingInstanceContext, blobRef: string): Promise<Buffer> {
    const { dataBytes } = await this.blobs.get(blobRef);
    return openImagingStudyInstance(studyKey, context, dataBytes);
  }

  async discard(blobRef: string): Promise<void> {
    await this.blobs.delete?.(blobRef);
  }
}
