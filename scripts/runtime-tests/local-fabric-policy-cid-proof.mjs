// Flow contract: submit two isolated synthetic PDF version fingerprints through SOS's
// real Fabric adapter, read both committed records and obtain their transaction IDs
// from Fabric history. Only the fingerprint and artifact type enter the ledger.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { buildSha3_384EvidenceContentIdFromDigest } from 'antifraud-data-utils-ts/identity-assurance';
import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { BlockchainAdapterFabric } from '../../build/adapters/BlockchainAdapterFabric.js';
import { ManageAssetArtifact } from '../../build/blockchain/fabric/v3/manageAssetArtifact.js';
import { resolveClinicalDataChannel } from '../../build/utils/ledger.js';
import { buildProjectedPdfArtifact } from '../../build/utils/projected-document-reference.js';

assert.equal(process.env.NETWORK_MODE, 'local-network');
const peer = new URL('https://' + process.env.HLF_CONNECTION_PEER);
assert.ok(['localhost', '127.0.0.1', 'peer0-host1'].includes(peer.hostname), 'Select the prepared local Fabric peer.');
const channel = resolveClinicalDataChannel(REPOSITORY_SAFE_EXAMPLES.sector, REPOSITORY_SAFE_EXAMPLES.countryIso2);
assert.equal(channel, process.env.HLF_DATA_CHANNEL_NAME);
const mspId = process.env.LEDGER_MSP_ID || process.env.LEDGER_FABRIC_MSP_ID || process.env.HLF_MSP_ID_ORG1;
assert.ok(mspId, 'Select the enrolled local Fabric identity.');

const fixture = randomUUID();
const ledger = new ManageAssetArtifact({ channelName: channel });
const adapter = new BlockchainAdapterFabric();
const transactions = [];

for (const revision of [1, 2]) {
  const bytes = Buffer.from(`%PDF-1.4\n% synthetic policy ${fixture} revision ${revision}\n%%EOF`);
  const cid = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest());
  const receipt = await adapter.registerArtifactBundle({ ...buildProjectedPdfArtifact(cid), channel });
  assert.equal(receipt.accepted, 1);

  const artifact = await ledger.read(mspId, cid);
  assert.equal(artifact.artifactId, cid);
  assert.equal(artifact.cid, cid);
  assert.equal(artifact.artifactType, ResourceTypesFhirR4.DocumentReference);
  assert.equal(JSON.stringify(artifact).includes(bytes.toString('base64')), false);
  assert.equal(JSON.stringify(artifact).includes(fixture), false);
  const history = await ledger.history(mspId, cid);
  assert.equal(history.length, 1);
  assert.equal(history[0].isDelete, false);
  assert.deepEqual(history[0].value, artifact);
  assert.match(history[0].txId, /^[a-f0-9]{64}$/u);
  transactions.push({ cid, transactionId: history[0].txId });
}

assert.notEqual(transactions[0].cid, transactions[1].cid);
assert.notEqual(transactions[0].transactionId, transactions[1].transactionId);
console.log(JSON.stringify(transactions));
