import { types } from 'node:util';
import { status } from '@grpc/grpc-js';
import type { GatewayError } from '@hyperledger/fabric-gateway';
import { readSubjectIdentifierLedgerPayload } from 'sos-data-utils-ts/subject-identity';
import { ManageAsset } from './manageAsset';

export const SUBJECT_IDENTIFIER_ASSET_ID_PATTERN = /^urn:multibase:z[1-9A-HJ-NP-Za-km-z]+$/;

export type SubjectIdentifierIndexProviderPayload = Readonly<{ indexProviderDid: string }>;

/** Fabric gateway wrapper for the global `subjectidentifier-sc` contract. */
export class ManageAssetSubjectIdentifier extends ManageAsset {
  constructor(options: { chaincodeName?: string; channelName: string }) {
    super('subjectIdentifier', {
      chaincodeName: options.chaincodeName || 'subjectidentifier-sc',
      channelName: options.channelName,
    });
  }

  /** Resolves an opaque lookup key to the provider used for the protected index request. */
  public async resolveIndexProvider(
    mspId: string,
    assetId: string,
  ): Promise<SubjectIdentifierIndexProviderPayload | undefined> {
    if (!SUBJECT_IDENTIFIER_ASSET_ID_PATTERN.test(assetId)) {
      throw new TypeError('Subject identifier asset id must be an urn:multibase value');
    }
    const missingAssetMessage = `SubjectIdentifier ${assetId} does not exist`;
    const record = await this.read(mspId, assetId).catch((error: unknown) => {
      const failure = types.isNativeError(error) ? error as Partial<GatewayError> : undefined;
      if (
        Array.isArray(failure?.details)
        && failure.details.length > 0
        && failure.details.every(({ message }) =>
          (failure.code === status.ABORTED
            && (message === missingAssetMessage || message.endsWith(`: ${missingAssetMessage}`)))
          || (failure.code === status.UNKNOWN && message === `chaincode response 500, ${missingAssetMessage}`))
      ) {
        return undefined;
      }
      throw error;
    });
    if (record === undefined) return undefined;
    if (!record || typeof record !== 'object' || !('assetId' in record) || record.assetId !== assetId) {
      throw new TypeError('Subject identifier ledger record does not match the requested asset');
    }
    const { indexProviderDid } = record as Record<string, unknown>;
    if (typeof indexProviderDid !== 'string') {
      throw new TypeError('Subject identifier ledger record must contain an index provider DID');
    }
    return { indexProviderDid: readSubjectIdentifierLedgerPayload({ indexProviderDid }) };
  }

  public async upsertSubjectIdentifier(
    mspId: string,
    assetId: string,
    payload: SubjectIdentifierIndexProviderPayload,
  ): Promise<object> {
    return this.submit(mspId, 'UpsertSubjectIdentifier', assetId, JSON.stringify(payload));
  }

  /** Removes the current lookup using only the opaque asset and provider ids. */
  public async deleteSubjectIdentifier(
    mspId: string,
    assetId: string,
    indexProviderDid: string,
  ): Promise<object> {
    return this.submit(mspId, 'DeleteSubjectIdentifier', assetId, indexProviderDid);
  }
}
