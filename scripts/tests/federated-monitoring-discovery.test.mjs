// Flow contract: resolve four Gateway origins through scoped ICAs and verify expected products and services through the manufacturer's published tenant catalogue.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { VitalSignCode } from 'fhir-data-utils-ts/vital-sign-observations';
import { buildGatewayDataspaceCatalogArtifactPath, buildGatewayDataspaceOfferingCatalogPath } from 'sos-data-utils-ts/gateway-dataspace-routing';
import { runFederatedMonitoringDiscovery } from '../check-federated-monitoring-discovery.mjs';

const root = 'https://root.example/.well-known/dcat3/catalog.json';
const roles = ['human-index', 'animal-index', 'clinic', 'manufacturer'];
const participants = roles.map((role, i) => ({
  role,
  jurisdiction: i === 1 ? 'CA' : 'ES',
  sector: i === 1 ? 'animal-care' : 'health-care',
  tenantDid: `did:web:${role}.example:tenant:cds-${i === 1 ? 'CA:v1:animal-care' : 'ES:v1:health-care'}`,
  tenantDidUrl: `https://${role}.example/tenant/cds-${i === 1 ? 'CA/v1/animal-care' : 'ES/v1/health-care'}/did.json`,
  memberDiscoveryUrl: `https://ica-${i === 1 ? 'ca' : 'es'}.example/ica/cds-${i === 1 ? 'CA/v1/animal-care' : 'ES/v1/health-care'}/network/members/_discover`,
}));

function fixture({ omitScope = false, wrongMemberSource = false, catalogueUrl = root, members = participants } = {}) {
  const origin = new URL(catalogueUrl).origin;
  const datasets = [...new Set(members.map(({ jurisdiction, sector }) => `${jurisdiction}/${sector}`))]
    .filter(scope => !omitScope || scope !== 'CA/animal-care')
    .map(scope => {
      const [spatial, theme] = scope.split('/');
      return { spatial, theme, id: `${origin}/catalog/icas/${scope}.json` };
    });
  const replies = new Map([[catalogueUrl, { 'dcat:dataset': datasets }]]);
  for (const dataset of datasets) {
    const endpoints = new Set(members.filter(({ jurisdiction, sector }) => jurisdiction === dataset.spatial && sector === dataset.theme)
      .map(({ memberDiscoveryUrl }) => memberDiscoveryUrl));
    replies.set(dataset.id, { 'dcat:service': [...endpoints].map(endpoint => ({ 'dcat:endpointURL': endpoint })) });
  }
  for (const participant of members) {
    replies.set(participant.tenantDidUrl, { id: participant.tenantDid });
    const discovery = replies.get(participant.memberDiscoveryUrl) ?? { data: [] };
    discovery.data.push({ id: participant.tenantDid, did: { document: { id: participant.tenantDid }, meta: {
      sourceUrl: wrongMemberSource && participant.role === 'manufacturer' ? participant.memberDiscoveryUrl : participant.tenantDidUrl,
    } } });
    replies.set(participant.memberDiscoveryUrl, discovery);
  }
  const requested = [];
  return { requested, replies, fetch: async (url, options) => {
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.authorization, undefined);
    requested.push(String(url));
    const reply = replies.get(String(url));
    return reply ? Response.json(reply) : new Response(null, { status: 404 });
  } };
}

test('checks four participant origins using two ICA scopes', async () => {
  const network = fixture();
  const results = await runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants }, network.fetch);
  assert.deepEqual(results.map(result => result.role), roles);
  assert.equal(network.requested.length, 9);
});

function seedManufacturer(replies, manufacturer, manufacturerOfferings) {
  const route = { tenantId: 'tenant', jurisdiction: manufacturer.jurisdiction, sector: manufacturer.sector, version: 'v1' };
  const catalogUrl = new URL(buildGatewayDataspaceCatalogArtifactPath(route), manufacturer.tenantDidUrl).href;
  const offeringUrl = new URL(buildGatewayDataspaceOfferingCatalogPath(route), manufacturer.tenantDidUrl).href;
  const service = { '@type': 'dcat:DataService', 'dcterms:publisher': { '@id': manufacturer.tenantDid }, 'dcat:endpointURL': offeringUrl };
  const offerings = manufacturerOfferings.map(offering => ({ ...offering,
    category: 'monitoring', sector: manufacturer.sector, name: offering.id, description: 'Fixture monitoring',
    publisher: { id: manufacturer.tenantDid, name: 'Example manufacturer' }, demo: false, offers: [],
  }));
  replies.set(catalogUrl, { 'dcat:service': [service] });
  replies.set(offeringUrl, offerings);
  return { catalogUrl, offeringUrl, service, offerings };
}

test('discovers expected products and services through the verified manufacturer tenant', async () => {
  const network = fixture();
  const manufacturer = participants.find(({ role }) => role === 'manufacturer');
  const manufacturerOfferings = [
    { id: 'fixture-monitor', type: 'Product' },
    { id: 'fixture-monitoring', type: 'Service' },
  ];
  const { catalogUrl, offeringUrl, service, offerings } = seedManufacturer(network.replies, manufacturer, manufacturerOfferings);
  const topology = { rootCatalogUrl: root, participants, manufacturerOfferings };
  const results = await runFederatedMonitoringDiscovery(topology, network.fetch);
  assert.deepEqual(results.find(({ role }) => role === 'manufacturer').publishedOfferings, { url: offeringUrl, entries: manufacturerOfferings });
  assert.ok(network.requested.indexOf(manufacturer.tenantDidUrl) < network.requested.indexOf(catalogUrl));
  assert.ok(network.requested.indexOf(catalogUrl) < network.requested.indexOf(offeringUrl));

  network.replies.set(offeringUrl, [offerings[0], { ...offerings[1], publisher: { ...offerings[1].publisher, id: participants[0].tenantDid } }]);
  await assert.rejects(runFederatedMonitoringDiscovery(topology, network.fetch), /manufacturer.*Service.*fixture-monitoring/);

  network.replies.set(catalogUrl, { 'dcat:service': [{ ...service, 'dcat:endpointURL': offeringUrl.replace('manufacturer.example', 'other.example') }] });
  await assert.rejects(runFederatedMonitoringDiscovery(topology, network.fetch), /manufacturer.*offering catalogue/);
  assert.ok(!network.requested.some(url => url.includes('other.example')));
});

test('verifies the published observation capabilities for one product version', async () => {
  const network = fixture();
  const manufacturer = participants.find(({ role }) => role === 'manufacturer');
  const descriptor = { modelNumber: 'fixture-monitor', version: '2.0', observationCodes: [VitalSignCode.temperature, VitalSignCode.heartRate] };
  const service = { id: 'fixture-monitoring', type: 'Service' };
  const { offeringUrl, offerings } = seedManufacturer(network.replies, manufacturer, [service]);
  const descriptionUrl = new URL('/monitoring/version-2.json', manufacturer.tenantDidUrl).href;
  offerings[0].url = descriptionUrl;
  const bundle = JSON.parse(await readFile(new URL('../../docs/examples/monitoring-capabilities.fhir.json', import.meta.url), 'utf8'));
  const { entry: entries } = bundle;
  network.replies.set(descriptionUrl, bundle);
  const topology = { rootCatalogUrl: root, participants, manufacturerOfferings: [{ ...service, capabilities: descriptor }] };
  const results = await runFederatedMonitoringDiscovery(topology, network.fetch);
  assert.deepEqual(results.find(({ role }) => role === 'manufacturer').publishedOfferings.entries,
    [{ ...service, capabilities: { ...descriptor, url: descriptionUrl } }]);
  assert.ok(network.requested.indexOf(offeringUrl) < network.requested.indexOf(descriptionUrl));

  network.replies.set(descriptionUrl, { ...bundle, entry: [
    { resource: { ...entries[0].resource, version: ['1.0'] } }, ...entries.slice(1),
  ] });
  await assert.rejects(runFederatedMonitoringDiscovery(topology, network.fetch), /fixture-monitoring.*model.*version/);
  network.replies.set(descriptionUrl, { ...bundle, entry: entries.slice(0, 2) });
  await assert.rejects(runFederatedMonitoringDiscovery(topology, network.fetch), /fixture-monitoring.*observation codes/);
  offerings[0].url = descriptionUrl.replace('manufacturer.example', 'other.example');
  await assert.rejects(runFederatedMonitoringDiscovery(topology, network.fetch), /fixture-monitoring.*origin/);
  assert.ok(!network.requested.some(url => url.includes('other.example')));
});

test('discovers the ICA that lists each tenant when two ICAs serve the same scope', async () => {
  const secondaryIca = 'https://secondary-ica.example/members';
  const members = participants.map(participant => participant.role === 'clinic'
    ? { ...participant, memberDiscoveryUrl: secondaryIca } : participant);
  const network = fixture({ members });
  const topology = members.map(({ memberDiscoveryUrl, ...participant }) => participant);

  const results = await runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: topology }, network.fetch);
  assert.deepEqual(results.map(result => result.icaOrigin), [
    'https://ica-es.example', 'https://ica-ca.example', 'https://secondary-ica.example', 'https://ica-es.example',
  ]);
  const clinic = members.find(participant => participant.role === 'clinic');
  network.replies.get(participants[0].memberDiscoveryUrl).data.push(
    { id: clinic.tenantDid, did: { document: { id: clinic.tenantDid }, meta: { sourceUrl: clinic.tenantDidUrl } } },
  );
  await assert.rejects(
    runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: topology }, network.fetch),
    /clinic.*more than one ICA/,
  );
});

test('rejects one Gateway reused for two participants before making requests', async () => {
  const network = fixture();
  const duplicate = participants.map((participant, i) => i === 3 ? { ...participant,
    tenantDid: participant.tenantDid.replace('manufacturer.example:tenant', 'human-index.example:other'),
    tenantDidUrl: participant.tenantDidUrl.replace('manufacturer.example/tenant', 'human-index.example/other'),
  } : participant);
  await assert.rejects(runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: duplicate }, network.fetch), /four distinct Gateway origins/);
  assert.deepEqual(network.requested, []);
});

test('resolves each tenant from its DID and refuses a substituted host or jurisdiction', async () => {
  const network = fixture();
  const topology = participants.map(({ tenantDidUrl, ...participant }) => participant);
  const results = await runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: topology }, network.fetch);
  assert.equal(results[0].gatewayOrigin, 'https://human-index.example');
  assert.equal(results[0].tenantDidDocumentUrl, participants[0].tenantDidUrl);
  const substituted = participants.map(participant => participant.role === 'manufacturer'
    ? { ...participant, tenantDidUrl: participant.tenantDidUrl.replace('manufacturer.example', 'another.example') } : participant);
  const wrongScope = participants.map(participant => participant.role === 'manufacturer'
    ? { ...participant, jurisdiction: 'CA' } : participant);
  for (const invalid of [substituted, wrongScope]) {
    const check = fixture({ members: invalid });
    await assert.rejects(runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: invalid }, check.fetch), /manufacturer.*DID/);
    assert.deepEqual(check.requested, []);
  }
});

test('accepts the published tenant compatibility URL and independently resolves the canonical DID', async () => {
  const network = fixture();
  const canonical = participants[0].tenantDidUrl;
  const published = canonical.replace(/\/did\.json$/, '/.well-known/did.json');
  const member = network.replies.get(participants[0].memberDiscoveryUrl).data[0];
  member.did.meta.sourceUrl = published;
  const topology = participants.map(participant => participant.role === 'human-index'
    ? { ...participant, tenantDidUrl: published } : participant);
  const results = await runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: topology }, network.fetch);
  assert.equal(results[0].tenantDidDocumentUrl, canonical);
  assert.ok(network.requested.includes(canonical));
  assert.ok(!network.requested.includes(published));
});

test('rejects a missing Root CA scope and an ICA member reported at the wrong host', async () => {
  await assert.rejects(runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants }, fixture({ omitScope: true }).fetch), /CA\/animal-care/);
  await assert.rejects(runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants }, fixture({ wrongMemberSource: true }).fetch), /manufacturer.*ICA member/);
});

test('requires the Root CA scope to advertise the configured ICA discovery endpoint', async () => {
  const network = fixture();
  const changed = participants.map(participant => participant.role === 'animal-index'
    ? { ...participant, memberDiscoveryUrl: participants[0].memberDiscoveryUrl } : participant);
  await assert.rejects(runFederatedMonitoringDiscovery({ rootCatalogUrl: root, participants: changed }, network.fetch), /CA\/animal-care.*ICA endpoint/);
});

test('reports whether the Root CA omitted the linked dataset or published it without ICA endpoints', async () => {
  const scopeUrl = 'https://root.example/catalog/icas/ES/health-care.json';
  const topology = participants.map(({ memberDiscoveryUrl, ...participant }) => participant);
  const config = { rootCatalogUrl: root, participants: topology };

  const missing = fixture();
  missing.replies.delete(scopeUrl);
  await assert.rejects(runFederatedMonitoringDiscovery(config, missing.fetch), {
    message: `Root CA dataset for ES/health-care is unavailable. Discovery returned HTTP 404 at ${scopeUrl}.`,
  });
  assert.deepEqual(missing.requested, [root, scopeUrl]);

  const empty = fixture();
  empty.replies.set(scopeUrl, { 'dcat:service': [] });
  await assert.rejects(runFederatedMonitoringDiscovery(config, empty.fetch), {
    message: 'Root CA dataset for ES/health-care did not advertise any ICA member discovery endpoints.',
  });
  assert.deepEqual(empty.requested, [root, scopeUrl]);
});

test('runs the documented topology against four HTTP Gateway origins and discovers the correct ICA in each scope', async t => {
  let replies;
  async function openOrigin() {
    const server = createServer((request, response) => {
      const address = `http://${request.headers.host}${request.url}`;
      const payload = replies.get(address);
      response.writeHead(payload ? 200 : 404, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(payload ?? {}));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    return `http://127.0.0.1:${server.address().port}`;
  }
  const catalogueUrl = `${await openOrigin()}/.well-known/dcat3/catalog.json`;
  const icaEs = await openOrigin();
  const icaCa = await openOrigin();
  const clinicIca = await openOrigin();
  const example = JSON.parse(await readFile(new URL('../../docs/examples/monitoring-federation.topology.json', import.meta.url), 'utf8'));
  const members = await Promise.all(example.participants.map(async participant => {
    const gateway = await openOrigin();
    const ica = participant.role === 'clinic' ? clinicIca : participant.jurisdiction === 'ES' ? icaEs : icaCa;
    const [, , exampleAuthority, tenant, jurisdiction, version, sector] = participant.tenantDid.split(':');
    const authority = encodeURIComponent(new URL(gateway).host);
    return { ...participant, tenantDid: participant.tenantDid.replace(`:${exampleAuthority}:`, `:${authority}:`),
      tenantDidUrl: `${gateway}/${tenant}/${jurisdiction}/${version}/${sector}/did.json`,
      memberDiscoveryUrl: `${ica}/ica/${jurisdiction}/${version}/${sector}/network/members/_discover` };
  }));
  ({ replies } = fixture({ catalogueUrl, members }));
  const { manufacturerOfferings } = example;
  const { offeringUrl } = seedManufacturer(replies, members.find(({ role }) => role === 'manufacturer'), manufacturerOfferings);
  await mkdir('test-results', { recursive: true });
  const directory = await mkdtemp(join('test-results', 'discovery-contract-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const manifest = join(directory, 'topology.json');
  const topology = members.map(({ memberDiscoveryUrl, tenantDidUrl, ...participant }) => participant);
  await writeFile(manifest, JSON.stringify({ rootCatalogUrl: catalogueUrl, participants: topology, manufacturerOfferings }));
  const { stdout } = await promisify(execFile)('npm', ['run', '--silent', 'test:multi-host:discovery', '--', manifest]);
  const results = JSON.parse(stdout).participants;
  assert.deepEqual(results.map(({ role }) => role), roles);
  assert.deepEqual(results.map(({ icaOrigin }) => icaOrigin), [icaEs, icaCa, clinicIca, icaCa]);
  assert.deepEqual(results.map(({ scope }) => scope), ['ES/health-care', 'CA/animal-care', 'ES/health-care', 'CA/health-care']);
  assert.deepEqual(results.map(({ tenantDidDocumentUrl }) => tenantDidDocumentUrl), members.map(({ tenantDidUrl }) => tenantDidUrl));
  assert.deepEqual(results.find(({ role }) => role === 'manufacturer').publishedOfferings, { url: offeringUrl, entries: manufacturerOfferings });
});
