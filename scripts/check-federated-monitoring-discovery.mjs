import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildAuthorityDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { publicOfferingResourceKey, readPublicOfferingCatalog } from 'antifraud-data-utils-ts/public-offering-catalog';
import { buildGatewayDataspaceCatalogArtifactPath, buildGatewayDataspaceOfferingCatalogPath } from 'sos-data-utils-ts/gateway-dataspace-routing';
import { createHostedDidWeb } from 'sos-data-utils-ts/hosted-did';

const roles = ['human-index', 'animal-index', 'clinic', 'manufacturer'];
const loopbackHosts = new Set(['localhost', '127.0.0.1', '[::1]']);

function publicUrl(value, label) {
  if (typeof value !== 'string' || !URL.canParse(value)) throw new Error(`${label} requires an absolute URL.`);
  const url = new URL(value);
  const loopback = url.protocol === 'http:' && loopbackHosts.has(url.hostname);
  if ((!loopback && url.protocol !== 'https:') || url.username || url.password || url.search || url.hash) {
    throw new Error(`${label} requires a public HTTPS or local loopback URL without credentials, query or fragment.`);
  }
  return url;
}

function resolveParticipantTenant({ role, tenantDid, tenantDidUrl, jurisdiction, sector }) {
  const match = typeof tenantDid === 'string' && /^did:web:([^:]+):([A-Za-z0-9][A-Za-z0-9.-]*):cds-[^:]+:v1:[^:]+$/u.exec(tenantDid);
  if (!match) throw new Error(`${role} requires a hosted v1 tenant DID.`);
  const [, didAuthority, tenantId] = match;
  const authority = publicUrl(`https://${decodeURIComponent(didAuthority)}`, `${role} tenant DID authority`);
  const configured = tenantDidUrl === undefined ? undefined : publicUrl(tenantDidUrl, `${role} tenant DID URL`);
  if (loopbackHosts.has(authority.hostname) && (!configured || configured.protocol === 'http:')) authority.protocol = 'http:';
  const canonicalDid = createHostedDidWeb(buildAuthorityDidWeb({ authority: authority.origin }), tenantId, { jurisdiction, sector, version: 'v1' });
  if (tenantDid !== canonicalDid) throw new Error(`${role} tenant DID does not match its host, jurisdiction and sector.`);
  const path = `/${tenantId}/cds-${jurisdiction}/v1/${sector}`;
  const canonical = new URL(`${path}/did.json`, authority);
  const aliases = [canonical.href, new URL(`${path}/.well-known/did.json`, authority).href];
  if (configured && !aliases.includes(configured.href)) throw new Error(`${role} tenant DID URL does not resolve its tenant DID.`);
  return { canonical, publishedUrls: configured ? [configured.href] : aliases, tenantId };
}

async function verifyManufacturerOfferings(route, expected, get) {
  const { tenantId, tenantDid, jurisdiction, sector, canonical } = route;
  const tenantRoute = { tenantId, jurisdiction, sector, version: 'v1' };
  const catalog = await get(new URL(buildGatewayDataspaceCatalogArtifactPath(tenantRoute), canonical));
  const offeringUrl = new URL(buildGatewayDataspaceOfferingCatalogPath(tenantRoute), canonical);
  const services = Array.isArray(catalog?.['dcat:service']) ? catalog['dcat:service'] : [];
  if (!services.some(service => service?.['@type'] === 'dcat:DataService'
    && service['dcterms:publisher']?.['@id'] === tenantDid && service['dcat:endpointURL'] === offeringUrl.href)) {
    throw new Error('The manufacturer tenant did not advertise its own offering catalogue.');
  }
  const offerings = readPublicOfferingCatalog(await get(offeringUrl));
  const published = new Set(offerings.filter(item => item.publisher.id === tenantDid && item.sector === sector)
    .map(publicOfferingResourceKey));
  for (const { id, type } of expected) {
    if (!published.has(publicOfferingResourceKey({ id, type }))) {
      throw new Error(`The manufacturer tenant has no published ${type} with ID ${id} in ${jurisdiction}/${sector}.`);
    }
  }
  return { url: offeringUrl.href, entries: expected.map(({ id, type }) => ({ id, type })) };
}

export async function runFederatedMonitoringDiscovery(config, fetchImpl = fetch) {
  const root = publicUrl(config.rootCatalogUrl, 'Root CA catalogue');
  const { participants, manufacturerOfferings } = config;
  if (!Array.isArray(participants) || participants.length !== roles.length
    || !roles.every(role => participants.filter(participant => participant?.role === role).length === 1)) {
    throw new Error(`Configure exactly one participant for each role: ${roles.join(', ')}.`);
  }
  if (manufacturerOfferings !== undefined && (!Array.isArray(manufacturerOfferings) || !manufacturerOfferings.length
    || manufacturerOfferings.some(offering => !offering || typeof offering.id !== 'string' || !offering.id.trim()
      || (offering.type !== 'Product' && offering.type !== 'Service'))
    || new Set(manufacturerOfferings.map(publicOfferingResourceKey)).size !== manufacturerOfferings.length)) {
    throw new Error('manufacturerOfferings requires distinct Product or Service identifiers.');
  }
  const routes = participants.map(participant => {
    const { role, tenantDid, jurisdiction, sector } = participant;
    if (typeof tenantDid !== 'string' || !tenantDid.startsWith('did:web:') || !/^[A-Z]{2}(?:-[A-Z0-9]+)?$/u.test(jurisdiction)
      || !/^[a-z][a-z0-9-]+$/u.test(sector)) throw new Error(`${role} requires a tenant DID, jurisdiction and sector.`);
    return {
      ...participant,
      ...resolveParticipantTenant(participant),
      pinnedIca: participant.memberDiscoveryUrl === undefined
        ? undefined : publicUrl(participant.memberDiscoveryUrl, `${role} ICA discovery`),
    };
  });
  if (new Set(routes.map(({ canonical }) => canonical.origin)).size !== roles.length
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
  for (const route of routes) {
    const { role, jurisdiction, sector, tenantDid, canonical, publishedUrls, pinnedIca } = route;
    const scope = `${jurisdiction}/${sector}`;
    const matches = datasets.filter(dataset => dataset?.spatial === jurisdiction && dataset.theme === sector);
    if (matches.length === 0) throw new Error(`Root CA must publish a catalogue dataset for ${scope}.`);
    const scopedDatasets = await Promise.all(matches.map(async ({ id }) => {
      const scopeUrl = publicUrl(id, `Root CA ${scope} dataset`);
      if (scopeUrl.origin !== root.origin) throw new Error(`Root CA ${scope} dataset must share its catalogue origin.`);
      try {
        return await get(scopeUrl);
      } catch (error) {
        throw new Error(`Root CA dataset for ${scope} is unavailable. ${error.message}`, { cause: error });
      }
    }));
    const services = scopedDatasets.flatMap(dataset => Array.isArray(dataset['dcat:service']) ? dataset['dcat:service'] : []);
    const endpointUrls = new Set(services
      .map(service => service?.['dcat:endpointURL'])
      .filter(endpoint => endpoint !== undefined)
      .map(endpoint => publicUrl(endpoint, `Root CA ${scope} ICA discovery`).href));
    if (endpointUrls.size === 0) {
      throw new Error(`Root CA dataset for ${scope} did not advertise any ICA member discovery endpoints.`);
    }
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
      || !publishedUrls.includes(binding.candidates[0].did?.meta?.sourceUrl) || (await get(canonical)).id !== tenantDid) {
      throw new Error(`${role} does not have an exact ICA member binding to the configured Gateway DID document.`);
    }
    const publishedOfferings = role === 'manufacturer' && manufacturerOfferings
      ? await verifyManufacturerOfferings(route, manufacturerOfferings, get) : undefined;
    results.push({ role, tenantDid, tenantDidDocumentUrl: canonical.href, gatewayOrigin: canonical.origin, scope, icaOrigin: binding.ica.origin,
      memberDiscoveryUrl: binding.ica.href, ...(publishedOfferings && { publishedOfferings }) });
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
