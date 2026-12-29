import type { IServerConfig } from '../config';

export type PublicationReceiver = Readonly<{serviceDid: string; endpoint: string; jurisdiction: string; sector: string}>;
export type AuthorizePublicationReceiver = (receiver: PublicationReceiver) => Promise<boolean>;
export const publicationReceiverExtension = 'urn:antifraud:subscription:receiver-service:v1';
const capability = 'urn:antifraud:service:publication-event-receiver:v1';

export function createIcaPublicationReceiver(
  environment: Readonly<Record<string, string | undefined>>,
  network: IServerConfig['networkMode'],
  transport: typeof fetch = fetch,
): AuthorizePublicationReceiver | undefined {
  const configured = environment.PUBLICATION_ICA_SERVICE_LOOKUP_URL?.trim();
  const token = environment.PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN?.trim();
  if (!configured && !token) return network === 'test' ? undefined : async () => false;
  const url = URL.parse(configured || '');
  if (!token || /\s/u.test(token) || url?.protocol !== 'https:' || url.username || url.password
    || url.search || url.hash || network === 'test') throw new Error('Invalid ICA publication receiver configuration');
  return async ({ serviceDid, endpoint, jurisdiction, sector }) => {
    const query = {network, serviceDid, jurisdiction, sector, capability};
    const response = await transport(url, {method:'POST', redirect:'error', signal:AbortSignal.timeout(5000),
      headers:{authorization:`Bearer ${token}`, 'content-type':'application/json'}, body:JSON.stringify(query)});
    if (response.status === 404) return false;
    if (response.status !== 200) throw new Error('ICA publication receiver verification unavailable');
    const approval = await response.json();
    if (!approval || typeof approval !== 'object' || Array.isArray(approval)) return false;
    return Object.entries(query).every(([field, value]) => approval[field] === value)
      && approval.endpoint === endpoint && approval.origin === URL.parse(endpoint)?.origin
      && typeof approval.credentialReference === 'string' && /^(?:urn|did):[^\s]{1,500}$/u.test(approval.credentialReference)
      && Array.isArray(approval.signingKeys) && approval.signingKeys.length > 0 && approval.signingKeys.length <= 16
      && approval.signingKeys.every((key: unknown) => {
        if (!key || typeof key !== 'object') return false;
        const {id,thumbprint} = key as Record<string, unknown>;
        return typeof id === 'string' && id.startsWith(serviceDid + '#')
          && typeof thumbprint === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(thumbprint);
      })
      && Number.isFinite(Date.parse(approval.verifiedUntil)) && Date.now() < Date.parse(approval.verifiedUntil);
  };
}
