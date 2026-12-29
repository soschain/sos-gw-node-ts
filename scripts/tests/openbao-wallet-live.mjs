// Flow contract: 1. Import a synthetic existing issuer key into a dedicated SOS Transit mount.
// 2. Only its scoped token can sign, and the independent verifier accepts the existing public key.
// 3. Other tenants, product mounts, environments and private key administration are denied.
// 4. Restart and unseal the same persistent instance, then verify with the original public key.
// 5. Redeem a professional Gateway wallet offer and verify its credential against that same key.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID, verify } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { setTimeout as pause } from 'node:timers/promises';
import { REPOSITORY_SAFE_EXAMPLES as e } from 'sos-data-utils-ts/repository-privacy';
import { createOpenBaoWalletSigner } from '../../src/services/openbao-wallet-signer.ts';

const image = 'openbao/openbao:2.7.0@sha256:71156a1c6623a5fa3f5e61b0c6a8ead0faf0df29a778339188443551995d1315';
const instance = `sos-openbao-lab-${randomUUID()}`;
const artifacts = resolve('artifacts/verification');
mkdirSync(artifacts, { recursive: true });
const scratch = mkdtempSync(resolve(artifacts, 'openbao-wallet-live-'));
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const expires = () => AbortSignal.timeout(30_000);
let stage = 'prepare local TLS';
let started = false;

try {
  writeFileSync(resolve(scratch, 'cert.conf'), `[req]
distinguished_name = name
x509_extensions = extensions
prompt = no
[name]
CN = 127.0.0.1
[extensions]
subjectAltName = IP:127.0.0.1
`);
  execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
    '-config', resolve(scratch, 'cert.conf'), '-out', resolve(scratch, 'tls.crt'),
    '-keyout', resolve(scratch, 'tls.key')], { stdio: 'ignore' });
  setDefaultCACertificates([...getCACertificates('default'), readFileSync(resolve(scratch, 'tls.crt'), 'utf8')]);
  writeFileSync(resolve(scratch, 'bao.hcl'), `disable_mlock = true
api_addr = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/lab/data"
  node_id = "local-sos-signer"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/lab/tls.crt"
  tls_key_file = "/lab/tls.key"
}
`);
  mkdirSync(resolve(scratch, 'data'));
  stage = 'start and unseal disposable OpenBao';
  docker('run', '-d', '--name', instance, '--user', '0', '-p', '127.0.0.1::8200',
    '-v', scratch + ':/lab', '--entrypoint', 'bao', image, 'server', '-config=/lab/bao.hcl');
  started = true;
  let origin = 'https://' + docker('port', instance, '8200/tcp');
  const request = (path, token, body, method = body === undefined ? 'GET' : 'POST') =>
    fetch(origin + '/v1/' + path, {
      method, redirect: 'error', signal: expires(),
      headers: { 'content-type': 'application/json', ...(token ? { 'x-vault-token': token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const success = async (path, token, body, method) => {
    const response = await request(path, token, body, method);
    if (!response.ok) {
      const errors = (await response.json().catch(() => ({}))).errors;
      assert.fail(`${path} returned HTTP ${response.status}: ${(errors ?? []).join(', ')}`);
    }
    if (response.status === 204) return undefined;
    return response.json();
  };
  const ready = async () => {
    for (let attempt = 0; attempt < 40; attempt++) {
      const response = await request('sys/seal-status').catch(() => undefined);
      if (response?.ok) return response.json();
      await pause(250);
    }
    throw new Error('Local OpenBao listener did not start.');
  };
  await ready();
  stage = 'initialize persistent OpenBao';
  const { root_token: rootToken, keys_base64: [unsealKey] } = await success('sys/init', undefined, {
    secret_shares: 1, secret_threshold: 1,
  }, 'PUT');
  const unseal = async () => {
    assert.equal((await success('sys/unseal', undefined, { key: unsealKey })).sealed, false);
    for (let attempt = 0; attempt < 80; attempt++) {
      const response = await request('sys/health');
      await response.body?.cancel();
      if (response.status === 200) return;
      await pause(250);
    }
    throw new Error('Unsealed OpenBao node did not become active.');
  };
  stage = 'unseal persistent OpenBao';
  await unseal();
  stage = 'provision distinct mounts and import the existing key';
  const [testMount, productionMount, antifraudTestMount, antifraudProductionMount] =
    ['sos-test-network', 'sos-network', 'antifraud-test-network', 'antifraud-network'];
  for (const mount of [testMount, productionMount, antifraudTestMount, antifraudProductionMount]) {
    await success(`sys/mounts/${mount}`, rootToken, { type: 'transit' });
    await success(`${mount}/config/keys`, rootToken, { disable_upsert: true });
  }
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const keyName = 'issuer-credential';
  const encodedPrivate = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  writeFileSync(resolve(scratch, 'synthetic-import.key'), encodedPrivate, { mode: 0o600 });
  execFileSync('docker', ['exec', '-i', '-e', 'BAO_ADDR=https://127.0.0.1:8200', '-e',
    'BAO_CACERT=/lab/tls.crt', instance, 'sh', '-c',
    'read -r BAO_TOKEN; export BAO_TOKEN; exec bao transit import "$1" @/lab/synthetic-import.key type=mldsa-65',
    'sh', `${testMount}/keys/${keyName}`],
  { input: rootToken + '\n', stdio: ['pipe', 'pipe', 'pipe'] });
  for (const mount of [productionMount, antifraudTestMount, antifraudProductionMount]) {
    await success(`${mount}/keys/${keyName}`, rootToken, { type: 'mldsa-65' });
  }
  await success(`${testMount}/keys/other-issuer`, rootToken, { type: 'mldsa-65' });
  await success('sys/policies/acl/sos-issuer', rootToken, {
    policy: `path "${testMount}/sign/${keyName}" { capabilities = ["update"] }`,
  }, 'PUT');
  const { auth: { client_token: token } } = await success('auth/token/create', rootToken, {
    policies: ['sos-issuer'], no_default_policy: true, ttl: '30m',
  });
  stage = 'verify the issuer and authorization boundaries';
  const tenant = {
    tenantVaultId: e.tenantId, tenantDid: 'did:example:' + e.tenantId, credentialSigningAlgorithm: 'ML-DSA-65',
  };
  const config = {
    origin, mount: testMount, keyName, keyVersion: 1, keyId: e.resourceUuid,
    ...tenant, publicJwk: publicKey.export({ format: 'jwk' }),
  };
  let signer = createOpenBaoWalletSigner(config, async () => token);
  const payload = Buffer.from(JSON.stringify({ iss: tenant.tenantDid })).toString('base64url');
  const issue = async () => {
    const [header, body, signature] = (await signer.sign(tenant, payload, { typ: 'dc+sd-jwt' })).split('.');
    assert.equal(body, payload);
    assert.equal(JSON.parse(Buffer.from(header, 'base64url')).kid, config.keyId);
    assert.ok(verify(null, Buffer.from(header + '.' + body), publicKey, Buffer.from(signature, 'base64url')));
  };
  await issue();
  await assert.rejects(signer.sign({ ...tenant, tenantVaultId: tenant.tenantVaultId + '-other' }, payload, {}));
  const forbidden = [
    [`${testMount}/sign/other-issuer`, { input: payload }],
    ...[productionMount, antifraudTestMount, antifraudProductionMount].map(mount =>
      [`${mount}/sign/${keyName}`, { input: payload }]),
    [`${testMount}/keys/${keyName}`],
    [`${testMount}/export/signing-key/${keyName}/1`],
  ];
  for (const [path, data] of forbidden) {
    const response = await request(path, token, data);
    assert.equal(response.status, 403, path);
    await response.body?.cancel();
  }
  stage = 'restart and verify the original key again';
  docker('restart', instance);
  origin = 'https://' + docker('port', instance, '8200/tcp');
  signer = createOpenBaoWalletSigner({ ...config, origin }, async () => token);
  assert.equal((await ready()).sealed, true);
  await assert.rejects(signer.sign(tenant, payload, {}));
  await unseal();
  await issue();
  stage = 'redeem a Gateway wallet credential with the recovered signer';
  const configFile = resolve(scratch, 'route-lab.json');
  writeFileSync(configFile, JSON.stringify({ config: { ...config, origin }, token }), { mode: 0o600 });
  execFileSync(process.execPath, ['--experimental-vm-modules', 'node_modules/jest/bin/jest.js', '--runInBand',
    'src/__tests__/integration/professional-wallet-issuance.api.test.ts'], {
    env: { ...process.env, NETWORK_MODE: 'test', SOS_OPENBAO_WALLET_ROUTE_LAB: configFile,
      NODE_EXTRA_CA_CERTS: resolve(scratch, 'tls.crt') },
    stdio: ['ignore', 'inherit', 'inherit'],
    timeout: 120_000,
  });
  console.log('PASS OpenBao import continuity, scoped signing, four mount isolation, persistent restart and Gateway wallet issuance');
} catch (error) {
  console.error(`OpenBao wallet gate failed during: ${stage}.`);
  if (started && (stage === 'start and unseal disposable OpenBao' || stage.startsWith('restart'))) {
    console.error(docker('logs', instance).split('\n').slice(-8).join('\n'));
  }
  console.error(error instanceof assert.AssertionError || !error?.stderr ? error.message : error.stderr.toString().split('\n')[0]);
  process.exitCode = 1;
} finally {
  if (started) docker('rm', '-f', instance);
  rmSync(scratch, { recursive: true, force: true });
}
