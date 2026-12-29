import {buildInstitutionalPublicationEvent, readInstitutionalPublication,
  type InstitutionalPublicationDelivery} from 'antifraud-data-utils-ts/institutional-publication';
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints';
import type { IServerConfig } from '../config';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';

export type PublicationReceiver = Readonly<{serviceDid: string; endpoint: string; jurisdiction: string; sector: string}>;
export type AuthorizePublicationReceiver = (receiver: PublicationReceiver) => Promise<boolean>;
export const publicationReceiverExtension = 'urn:antifraud:subscription:receiver-service:v1';

type Environment = Readonly<Record<string, string | undefined>>;
type Network = IServerConfig['networkMode'];
type AuthorityBinding = Omit<PublicationReceiver,'jurisdiction'|'sector'>;
type Scope = Pick<PublicationReceiver,'jurisdiction'|'sector'>;
type Delivery = Omit<InstitutionalPublicationDelivery,'issuer'|'network'>;
type HostSigning = Pick<IKmsService,'getPublicVerificationKey'|'createDetachedJwsForBytes'>;

function createIcaPublicationLookup(environment: Environment, network: Network, transport: typeof fetch) {
  const configured = environment.PUBLICATION_ICA_SERVICE_LOOKUP_URL?.trim();
  const token = environment.PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN?.trim();
  if (!configured && !token) return undefined;
  const url = URL.parse(configured || '');
  if (!token || /\s/u.test(token) || url?.protocol !== 'https:' || url.username || url.password
    || url.search || url.hash || network === 'test') throw new Error('Invalid ICA publication service configuration');
  return async ({serviceDid,endpoint,jurisdiction,sector}: PublicationReceiver, capability: string) => {
    const query = {network, serviceDid, jurisdiction, sector, capability};
    const response = await transport(url, {method:'POST', redirect:'error', signal:AbortSignal.timeout(5000),
      headers:{authorization:`Bearer ${token}`, 'content-type':'application/json'}, body:JSON.stringify(query)});
    if (response.status === 404) return undefined;
    if (response.status !== 200) throw new Error('ICA publication service verification unavailable');
    const approval = await response.json();
    if (!approval || typeof approval !== 'object' || Array.isArray(approval)) return undefined;
    const verified = Object.entries(query).every(([field, value]) => approval[field] === value)
      && approval.endpoint === endpoint && approval.origin === URL.parse(endpoint)?.origin
      && typeof approval.credentialReference === 'string' && /^(?:urn|did):[^\s]{1,500}$/u.test(approval.credentialReference)
      && Array.isArray(approval.signingKeys) && approval.signingKeys.length > 0 && approval.signingKeys.length <= 16
      && approval.signingKeys.every((key: unknown) => {
        if (!key || typeof key !== 'object') return false;
        const {id,thumbprint} = key as Record<string, unknown>;
        return typeof id === 'string' && id.startsWith(serviceDid + '#')
          && typeof thumbprint === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(thumbprint);
      })
      && typeof approval.verifiedUntil === 'string' && Date.now() < Date.parse(approval.verifiedUntil);
    return verified ? approval.signingKeys as readonly {id:string; thumbprint:string; publicJwk?:unknown}[] : undefined;
  };
}

export function createIcaPublicationReceiver(
  environment: Environment,
  network: Network,
  transport: typeof fetch = fetch,
): AuthorizePublicationReceiver | undefined {
  const lookup = createIcaPublicationLookup(environment, network, transport);
  if (!lookup) return network === 'test' ? undefined : async () => false;
  return async receiver => Boolean(await lookup(receiver, 'urn:antifraud:service:publication-event-receiver:v1'));
}

export type SignedPublicationEvent = Readonly<{body:string; proof:string; keyThumbprint:string}>;
export interface PublicationSourceSigner {
  sign(document: unknown, delivery: Delivery): Promise<SignedPublicationEvent | undefined>;
  isAuthorized(scope: Scope, keyThumbprint: string): Promise<boolean>;
}

/** The source uses its own configured host identity and current ICA-bound communication signing key. */
export function createIcaPublicationSourceSigner(
  environment: Environment,
  network: Network,
  source: AuthorityBinding,
  kms: HostSigning,
  transport: typeof fetch = fetch,
): PublicationSourceSigner | undefined {
  if (network === 'test') return undefined;
  const lookup = createIcaPublicationLookup(environment, network, transport);
  if (!lookup || !kms.createDetachedJwsForBytes) return undefined;
  const signBytes = kms.createDetachedJwsForBytes.bind(kms);
  const hostVault = 'host';
  const purpose = 'comm_sig';
  async function resolveSigningKey({jurisdiction,sector}: Scope) {
    const approved = await lookup!({...source,jurisdiction,sector}, 'urn:antifraud:service:publication-source:v1');
    if (!approved) return undefined;
    const key = await kms.getPublicVerificationKey(hostVault,undefined,purpose);
    if (!key || typeof key.kid !== 'string' || !key.kid || !('alg' in key)) return undefined;
    const {kid,alg} = key;
    const thumbprint = computeRfc7638JwkThumbprint(key);
    const matching = approved.filter(entry => entry.thumbprint === thumbprint && matchesApprovedJwk(entry.publicJwk,kid,alg,thumbprint));
    return matching.length === 1 ? {kid,thumbprint} : undefined;
  }
  return {
    async sign(document, delivery) {
      const publication = readInstitutionalPublication(document);
      const event = buildInstitutionalPublicationEvent(document,{...delivery,issuer:source.serviceDid,network});
      const key = await resolveSigningKey(publication);
      if (!key) return undefined;
      const body = JSON.stringify(event);
      const proof = await signBytes(Buffer.from(body),key.kid,hostVault,purpose);
      return {body,proof,keyThumbprint:key.thumbprint};
    },
    async isAuthorized(scope, keyThumbprint) {
      return (await resolveSigningKey(scope))?.thumbprint === keyThumbprint;
    },
  };
}

function matchesApprovedJwk(input:unknown,kid:string,algorithm:string | undefined,thumbprint:string):boolean {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return false;
  const key = input as Record<string,unknown>;
  const publicMembers = new Set(['alg','crv','e','key_ops','kid','kty','n','pub','use','x','y']);
  if (Object.keys(key).some(field => !publicMembers.has(field)) || key.kid !== kid
    || (key.alg !== undefined && key.alg !== algorithm) || (key.use !== undefined && key.use !== 'sig')) return false;
  try { return computeRfc7638JwkThumbprint(key) === thumbprint; }
  catch { return false; }
}
