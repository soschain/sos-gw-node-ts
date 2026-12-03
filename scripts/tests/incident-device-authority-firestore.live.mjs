// Flow contract: a tenant-encrypted grant is shared by independently opened
// adapters. Replacement and withdrawal fence off an in-flight read and its audit.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { Firestore } from '@google-cloud/firestore';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';

const root = resolve(process.env.GW_INCIDENT_DEVICE_BUILD_ROOT || 'build');
const buildImport = name => import(pathToFileURL(resolve(root, name)).href);
const [{ IncidentDeviceAuthorityFirestore }, { KmsService }, { VaultMemRepository }, { TenantsCacheManager },
  { AdapterCryptoSdkNode }, { getTenantVaultId }] = await Promise.all([
  buildImport('adapters/incident-device-authority-firestore.js'),
  buildImport('services/KmsService.js'),
  buildImport('database/repositories/vault/vault.mem.repository.js'),
  buildImport('managers/TenantsCacheManager.js'),
  buildImport('gdc-backend-utils-node/adapters/node/crypto.js'),
  buildImport('utils/tenant.js'),
]);

test('fences disclosures against durable grant revisions and encrypts the records', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^(?:127\.0\.0\.1|localhost):[1-9][0-9]+$/u);
  const projectId = process.env.INCIDENT_DEVICE_EMULATOR_PROJECT;
  assert.match(projectId ?? '', /^demo-[a-z0-9-]+$/u);
  const first = new Firestore({ projectId });
  const second = new Firestore({ projectId });
  const namespace = `incident-device-test-${randomBytes(8).toString('hex')}`;
  const scope = { tenantId: safe.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
    incidentId: 'synthetic-incident', responderDid: 'did:web:example.invalid:responder',
    subjectDid: 'did:web:example.invalid:individual:subject' };
  const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
  const vault = new VaultMemRepository();
  const tenants = new TenantsCacheManager(vault, () => kms, safe.tenantId);
  const kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants);
  t.after(async () => {
    await Promise.all(['grants', 'audits'].map(name => first.recursiveDelete(first.collection(`${namespace}-${name}`))));
    await Promise.all([first.terminate(), second.terminate()]);
    kms.destroy();
    vault.clear();
  });
  await kms.init();
  await kms.provisionKeys(vaultId);
  let tokenCalls = 0;
  const getCustodianAccessToken = async () => { tokenCalls++; return 'synthetic-ephemeral-bearer'; };
  const a = new IncidentDeviceAuthorityFirestore(first, { namespace, kms, getCustodianAccessToken });
  const b = new IncidentDeviceAuthorityFirestore(second, { namespace, kms, getCustodianAccessToken });
  const instant = Date.now();
  const grant = { sourceId: 'synthetic-vendor', patientId: 'synthetic-patient', deviceId: 'synthetic-device',
    measuredSince: new Date(instant - 1_000).toISOString(), validUntil: new Date(instant + 60_000).toISOString() };

  assert.equal(await a.resolveAuthorization(scope), undefined);
  assert.equal(tokenCalls, 0);
  await assert.rejects(a.replaceGrant(scope, null, { ...grant, patientId: undefined }), /Invalid incident device grant/u);
  const initial = await a.replaceGrant(scope, null, grant);
  assert.ok(initial);
  const saved = await first.collection(`${namespace}-grants`).get();
  assert.equal(saved.size, 1);
  const storedGrant = saved.docs[0].data();
  assert.equal(storedGrant.content, undefined);
  assert.equal(storedGrant.jwe !== undefined, true);
  assert.equal(JSON.stringify(storedGrant).includes(grant.patientId), false);
  assert.equal(await b.replaceGrant(scope, null, grant), undefined);
  const loaded = await b.resolveAuthorization(scope);
  assert.equal(loaded.revision, initial);
  assert.equal(loaded.access.deviceId, grant.deviceId);
  assert.equal(loaded.access.accessToken, 'synthetic-ephemeral-bearer');
  const audit = { request: scope, grantId: loaded.grantId, revision: initial,
    sourceId: grant.sourceId, observationId: 'synthetic-observation' };
  assert.equal(await b.authorizeAndRecordDisclosure(audit), true);

  const replacements = await Promise.all([a, b].map(store =>
    store.replaceGrant(scope, initial, { ...grant, deviceId: 'replacement-device' })));
  assert.equal(replacements.filter(Boolean).length, 1);
  const replacement = replacements.find(Boolean);
  assert.equal(await a.authorizeAndRecordDisclosure(audit), false);
  assert.equal(await b.revokeGrant(scope, initial), undefined);
  assert.ok(await b.revokeGrant(scope, replacement));
  assert.equal(await a.resolveAuthorization(scope), undefined);
  assert.equal(await a.authorizeAndRecordDisclosure({ ...audit, revision: replacement }), false);
  assert.equal(await a.resolveAuthorization({ ...scope, responderDid: 'did:web:example.invalid:foreign' }), undefined);
  assert.equal(tokenCalls, 1);

  const audits = await second.collection(`${namespace}-audits`).get();
  const grants = await first.collection(`${namespace}-grants`).get();
  assert.equal(audits.size, 1);
  assert.equal(grants.size, 1);
  const encryptedAudit = audits.docs[0].data();
  assert.equal(encryptedAudit.content, undefined);
  assert.equal(encryptedAudit.jwe !== undefined, true);
  const retained = JSON.stringify([encryptedAudit, grants.docs[0].data()]);
  for (const privateValue of [scope.subjectDid, scope.responderDid, scope.incidentId, grant.patientId,
    grant.deviceId, grant.sourceId, audit.observationId, loaded.access.accessToken]) {
    assert.equal(retained.includes(privateValue), false);
  }
  assert.equal((await kms.unprotectConfidentialData(encryptedAudit, vaultId)).observationId, audit.observationId);
});
