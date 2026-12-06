import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const roles = ['human-index', 'animal-index', 'clinic', 'manufacturer'];

function publicUrl(value, label) {
  if (typeof value !== 'string' || !URL.canParse(value)) throw new Error(`${label} requires an absolute URL.`);
  const url = new URL(value);
  const loopback = url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((!loopback && url.protocol !== 'https:') || url.username || url.password || url.search || url.hash) {
    throw new Error(`${label} requires a public HTTPS or local loopback URL without credentials, query or fragment.`);
  }
  return url;
}

export async function runFederatedMonitoringDiscovery(config, fetchImpl = fetch) {
  const root = publicUrl(config.rootCatalogUrl, 'Root CA catalogue');
  const participants = config.participants;
  if (!Array.isArray(participants) || participants.length !== roles.length
    || !roles.every(role => participants.filter(participant => participant?.role === role).length === 1)) {
    throw new Error(`Configure exactly one participant for each role: ${roles.join(', ')}.`);
  }
  const routes = participants.map(participant => {
    const { role, tenantDid, jurisdiction, sector } = participant;
    if (typeof tenantDid !== 'string' || !tenantDid.startsWith('did:web:') || !/^[A-Z]{2}(?:-[A-Z0-9]+)?$/u.test(jurisdiction)
      || !/^[a-z][a-z0-9-]+$/u.test(sector)) throw new Error(`${role} requires a tenant DID, jurisdiction and sector.`);
    return {
      ...participant,
      tenant: publicUrl(participant.tenantDidUrl, `${role} tenant DID`),
      pinnedIca: participant.memberDiscoveryUrl === undefined
        ? undefined : publicUrl(participant.memberDiscoveryUrl, `${role} ICA discovery`),
    };
  });
  if (new Set(routes.map(({ tenant }) => tenant.origin)).size !== roles.length
    || new Set(routes.map(({ tenantDid }) => tenantDid)).size !== roles.length) {
    throw new Error('Use four distinct Gateway origins and four distinct participant tenant DIDs.');
  }

  const fetched = new Map();
  async function get(url) {
    const address = url.href;
    if (!fetched.has(address)) fetched.set(address, (async () => {
      const response = await fetchImpl(url, {
        headers: { accept: 'application/json, application/did+json, application/ld+json' },
        redirect: 'error', signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) throw new Error(`Discovery returned HTTP ${response.status} at ${address}.`);
      return response.json();
    })());
    return fetched.get(address);
  }

  const catalogue = await get(root);
  const datasets = Array.isArray(catalogue['dcat:dataset']) ? catalogue['dcat:dataset'] : [];
  const results = [];
  for (const { role, jurisdiction, sector, tenantDid, tenant, pinnedIca } of routes) {
    const scope = `${jurisdiction}/${sector}`;
    const matches = datasets.filter(dataset => dataset?.spatial === jurisdiction && dataset.theme === sector);
    if (matches.length === 0) throw new Error(`Root CA must publish a catalogue dataset for ${scope}.`);
    const scopedDatasets = await Promise.all(matches.map(({ id }) => {
      const scopeUrl = publicUrl(id, `Root CA ${scope} dataset`);
      if (scopeUrl.origin !== root.origin) throw new Error(`Root CA ${scope} dataset must share its catalogue origin.`);
      return get(scopeUrl);
    }));
    const services = scopedDatasets.flatMap(dataset => Array.isArray(dataset['dcat:service']) ? dataset['dcat:service'] : []);
    const endpointUrls = new Set(services
      .map(service => service?.['dcat:endpointURL'])
      .filter(endpoint => endpoint !== undefined)
      .map(endpoint => publicUrl(endpoint, `Root CA ${scope} ICA discovery`).href));
    if (pinnedIca && !endpointUrls.has(pinnedIca.href)) {
      throw new Error(`Root CA ${scope} dataset did not advertise the configured ICA endpoint.`);
    }
    const endpoints = pinnedIca ? [pinnedIca] : [...endpointUrls].map(endpoint => new URL(endpoint));
    const listed = await Promise.all(endpoints.map(async ica => {
      const memberDiscovery = await get(ica);
      if (!Array.isArray(memberDiscovery.data)) throw new Error(`Invalid ICA member listing at ${ica.href}.`);
      return { ica, candidates: memberDiscovery.data.filter(member => member?.id === tenantDid) };
    }));
    const bindings = listed.filter(({ candidates }) => candidates.length > 0);
    if (bindings.length > 1) throw new Error(`${role} is listed by more than one ICA in ${scope}. Pin the expected authority.`);
    const binding = bindings[0];
    if (!binding || binding.candidates.length !== 1 || binding.candidates[0].did?.document?.id !== tenantDid
      || binding.candidates[0].did?.meta?.sourceUrl !== tenant.href || (await get(tenant)).id !== tenantDid) {
      throw new Error(`${role} does not have an exact ICA member binding to the configured Gateway DID document.`);
    }
    results.push({ role, tenantDid, gatewayOrigin: tenant.origin, scope, icaOrigin: binding.ica.origin,
      memberDiscoveryUrl: binding.ica.href });
  }
  return results;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  try {
    if (process.argv.length !== 3) throw new Error('Usage: npm run test:multi-host:discovery -- <topology.json>');
    const config = JSON.parse(await readFile(process.argv[2], 'utf8'));
    const participants = await runFederatedMonitoringDiscovery(config);
    console.log(JSON.stringify({ check: 'root-ca-ica-gateway-discovery', participants }, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  }
}
