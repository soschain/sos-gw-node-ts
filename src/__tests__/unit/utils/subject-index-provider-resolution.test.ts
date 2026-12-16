// Flow contract: Fabric receives only the opaque subject alias, and resolution returns only a verified routing DID or a confirmed absence.
import { runInNewContext } from 'node:vm';
import { describe, expect, it, jest } from '@jest/globals';
import { status } from '@grpc/grpc-js';
import { buildSubjectIdentifierAssetId } from 'sos-data-utils-ts/subject-identity';
import { ManageAssetSubjectIdentifier } from '../../../blockchain/fabric/v3/manageAssetSubjectIdentifier';

const assetId = buildSubjectIdentifierAssetId({
  codingSystem: 'urn:example:health-id',
  jurisdiction: 'CA-BC',
  codeValue: 'synthetic-index-123',
});
const providerDid = 'did:web:index.example.org';

function fabricFailure(code: number, ...messages: string[]): Error {
  return Object.assign(new Error('evaluate failed'), {
    code,
    details: messages.map(message => ({ address: 'peer.example.org:7051', mspId: 'Org1MSP', message })),
  });
}

describe('Subject index provider resolution', () => {
  const absence = `SubjectIdentifier ${assetId} does not exist`;

  it('returns only the provider DID from the requested asset', async () => {
    const manager = new ManageAssetSubjectIdentifier({ channelName: 'global' });
    const read = jest.spyOn(manager, 'read').mockResolvedValue({
      assetId,
      indexProviderDid: providerDid,
      createdAt: 1234,
      updatedAt: 1234,
    });

    await expect(manager.resolveIndexProvider('Org1MSP', assetId)).resolves.toEqual({ indexProviderDid: providerDid });
    expect(read).toHaveBeenCalledWith('Org1MSP', assetId);
  });

  it.each([
    fabricFailure(status.ABORTED, `error in simulation: transaction returned with failure: ${absence}`),
    fabricFailure(status.UNKNOWN, `chaincode response 500, ${absence}`),
    Object.assign(runInNewContext("new Error('evaluate failed')"), {
      code: status.UNKNOWN,
      details: [{ address: 'peer.example.org:7051', mspId: 'Org1MSP', message: `chaincode response 500, ${absence}` }],
    }),
  ])('reports a chaincode-confirmed missing asset as absent', async failure => {
    const manager = new ManageAssetSubjectIdentifier({ channelName: 'global' });
    jest.spyOn(manager, 'read').mockRejectedValue(failure);

    await expect(manager.resolveIndexProvider('Org1MSP', assetId)).resolves.toBeUndefined();
  });

  it.each([
    fabricFailure(status.UNAVAILABLE),
    fabricFailure(status.NOT_FOUND, 'channel does not exist'),
    fabricFailure(status.PERMISSION_DENIED, absence),
    fabricFailure(status.ABORTED, absence, 'upstream timeout'),
  ])('propagates infrastructure or inconsistent peer failures', async failure => {
    const manager = new ManageAssetSubjectIdentifier({ channelName: 'global' });
    jest.spyOn(manager, 'read').mockRejectedValue(failure);

    await expect(manager.resolveIndexProvider('Org1MSP', assetId)).rejects.toBe(failure);
  });

  it.each([
    { assetId: 'urn:multibase:zOther', indexProviderDid: providerDid },
    { assetId, indexProviderDid: 'https://index.example.org' },
    { assetId },
  ])('rejects malformed or mismatched ledger records', async record => {
    const manager = new ManageAssetSubjectIdentifier({ channelName: 'global' });
    jest.spyOn(manager, 'read').mockResolvedValue(record);

    await expect(manager.resolveIndexProvider('Org1MSP', assetId)).rejects.toThrow();
  });

  it('rejects a raw identifier before calling Fabric', async () => {
    const manager = new ManageAssetSubjectIdentifier({ channelName: 'global' });
    const read = jest.spyOn(manager, 'read');

    await expect(manager.resolveIndexProvider('Org1MSP', 'health-id|1234')).rejects.toThrow();
    expect(read).not.toHaveBeenCalled();
  });
});
