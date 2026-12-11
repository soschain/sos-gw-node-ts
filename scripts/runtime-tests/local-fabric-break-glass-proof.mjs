// Flow contract: issue patient-bound emergency grants against the owned local Fabric peer and read back all three audit artifacts and their committed transactions.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { BlockchainAdapterFabric } from '../../build/adapters/BlockchainAdapterFabric.js';
import { ManageAssetArtifact } from '../../build/blockchain/fabric/v3/manageAssetArtifact.js';
import { VaultMemRepository } from '../../build/database/repositories/vault/vault.mem.repository.js';
import { BreakGlassService, hasCurrentBreakGlassConsent } from '../../build/security/break-glass.js';
import { getTenantVaultId } from '../../build/utils/tenant.js';
import { canonicalize } from '../../build/utils/json-canon.js';

assert.equal(process.env.NETWORK_MODE, 'local-network');
const peer = new URL('https://' + process.env.HLF_CONNECTION_PEER);
assert.ok(['localhost', '127.0.0.1', 'peer0-host1'].includes(peer.hostname), 'Select the owned local Fabric peer.');
const channel = process.env.HLF_DATA_CHANNEL_NAME;
assert.ok(channel);
assert.equal(process.env.LEDGER_DATA_CHANNEL_DEFAULT, channel);
const msp = process.env.LEDGER_MSP_ID;
assert.ok(msp);

const artifactLedger = new ManageAssetArtifact({ channelName: channel });
const adapter = new BlockchainAdapterFabric();
const receipt = [];
for (const fixture of [
  { subjectKind: 'human', sector: 'health-care', role: HealthcareActorRoles.Paramedic, reasonCode: 'life-threatening' },
  { subjectKind: 'animal', sector: 'animal-care', role: HealthcareActorRoles.Veterinarian, reasonCode: 'animal-emergency' },
]) {
  const subjectDid = buildIndividualDidWeb({ providerDidWeb: example.didWeb,
    secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
    secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
      privateIdValueIndividual: randomUUID() }),
  });
  const scope = `organization/Composition.rs?${new URLSearchParams({ subject: subjectDid, section: '*' })}`;
  const incidentId = randomUUID();
  const actorDid = `${example.didWeb}:responder:${randomUUID()}`;
  const vault = new VaultMemRepository();
  const vaultId = getTenantVaultId(fixture.sector, example.tenantId);
  let acknowledged;
  const authorizer = new BreakGlassService(adapter, vault, {
    async notify(notice) {
      assert.equal(notice.subjectDid, subjectDid);
      assert.equal(notice.incidentId, incidentId);
      assert.equal(acknowledged, undefined);
      acknowledged = randomUUID();
      return { notificationId: acknowledged };
    },
  }, undefined, {
    async resolveHostedPatient(input) {
      return input.vaultId === vaultId && input.subjectDid === subjectDid ? fixture.subjectKind : undefined;
    },
  });
  const grant = await authorizer.authorize({
    tenantId: example.tenantId, routeSector: fixture.sector, jurisdiction: 'CA-BC', subjectDid, actorDid,
    actorOrganizationDid: example.didWeb + ':organization', requestingClientId: example.resourceUuid,
    professionalRole: fixture.role, tokenAudience: example.didWeb, requestedScope: scope,
    professionalCredentialVerified: true, ledgerVerified: true, requestedLifetimeSeconds: 300,
    request: { incidentId, subjectKind: fixture.subjectKind, reasonCode: fixture.reasonCode,
      justification: 'Read measurements required for emergency treatment.' },
  });
  assert.ok(acknowledged);
  assert.equal(await hasCurrentBreakGlassConsent(vault, { actorDid, subjectDid, incidentId, scope,
    consentId: grant.emergencyConsentId, sector: fixture.sector, tenantId: example.tenantId, vaultId }), true);
  const consentAsset = `break-glass-consent:${grant.emergencyConsentId}`;
  const notificationHash = createHash('sha256').update(acknowledged).digest('hex');
  const auditTransactions = {};
  for (const [id, kind] of [
    [consentAsset, 'BreakGlassEmergencyConsent'],
    [`${consentAsset}:notification:${notificationHash.slice(0, 24)}`, 'BreakGlassControllerNotification'],
    [grant.auditAssetId, 'BreakGlassTokenAuthorization'],
  ]) {
    const artifact = await artifactLedger.read(msp, id);
    assert.equal(artifact.artifactId, id);
    assert.equal(artifact.artifactType, kind);
    assert.equal(artifact.meta.attributes.emergencyConsentId, grant.emergencyConsentId);
    assert.equal(artifact.hashAlg, 'sha256');
    assert.equal(artifact.hash, createHash('sha256').update(canonicalize({type:kind, ...artifact.meta.attributes})).digest('hex'));
    if (kind === 'BreakGlassControllerNotification') assert.equal(artifact.meta.attributes.notificationIdHash, notificationHash);
    const record = JSON.stringify(artifact);
    for (const sensitive of [subjectDid, actorDid, incidentId, acknowledged]) assert.ok(!record.includes(sensitive));
    const history = await artifactLedger.history(msp, id);
    assert.equal(history.length, 1);
    assert.equal(history[0].isDelete, false);
    assert.deepEqual(history[0].value, artifact);
    assert.match(history[0].txId, /^[a-f0-9]{64}$/u);
    auditTransactions[kind] = history[0].txId;
  }
  receipt.push({ subjectKind: fixture.subjectKind, auditTransactions });
}

console.log(JSON.stringify(receipt));
