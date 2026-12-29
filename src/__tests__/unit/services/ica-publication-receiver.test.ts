// Flow contract: the Gateway asks its configured ICA for the exact receiver and verifies the scope, expiry, credential reference and signing-key binding before approving the endpoint.
import { expect, it, jest } from '@jest/globals';
import {createIcaPublicationReceiver} from '../../../services/IcaPublicationReceiver';

const receiver = {serviceDid:'did:web:portal.example.invalid:receiver', endpoint:'https://portal.example.invalid/events',
  jurisdiction:'CA-BC', sector:'health-care'};
const config = {
  PUBLICATION_ICA_SERVICE_LOOKUP_URL:'https://ica.example.invalid/publication-services/resolve',
  PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN:'synthetic-ica-access-token',
};
const query = {network:'test-network', serviceDid:receiver.serviceDid, jurisdiction:receiver.jurisdiction,
  sector:receiver.sector, capability:'urn:antifraud:service:publication-event-receiver:v1'};
const approval = {...query, endpoint:receiver.endpoint, origin:'https://portal.example.invalid',
  credentialReference:'urn:example:admitted-receiver', verifiedUntil:'2099-01-01T00:00:00.000Z',
  signingKeys:[{id:`${receiver.serviceDid}#signing`,thumbprint:'A'.repeat(43)}]};

it('accepts the exact approved endpoint through the pinned ICA transport', async () => {
  const transport = jest.fn<typeof fetch>(async () => Response.json(approval));
  const resolve = createIcaPublicationReceiver(config, 'test-network', transport)!;
  await expect(resolve(receiver)).resolves.toBe(true);
  expect(transport).toHaveBeenCalledWith(new URL(config.PUBLICATION_ICA_SERVICE_LOOKUP_URL), expect.objectContaining({
    redirect:'error', method:'POST', body:JSON.stringify(query),
    headers:{authorization:`Bearer ${config.PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN}`, 'content-type':'application/json'},
  }));
});

it('denies an expired or altered approval and reports an upstream outage separately', async () => {
  const transport = jest.fn<typeof fetch>();
  const resolve = createIcaPublicationReceiver(config, 'test-network', transport)!;
  for (const wrong of [{network:'local-network'}, {endpoint:receiver.endpoint + '/other'}, {signingKeys:[]},
    {verifiedUntil:'2020-01-01T00:00:00.000Z'}]) {
    transport.mockResolvedValueOnce(Response.json({...approval,...wrong}));
    await expect(resolve(receiver)).resolves.toBe(false);
  }
  transport.mockResolvedValueOnce(new Response(null, {status:404}));
  await expect(resolve(receiver)).resolves.toBe(false);
  transport.mockResolvedValueOnce(new Response(null, {status:503}));
  await expect(resolve(receiver)).rejects.toThrow('verification unavailable');
});

it('requires ICA for deployed receivers when configuration is absent', async () => {
  const transport = jest.fn<typeof fetch>();
  const resolve = createIcaPublicationReceiver({}, 'test-network', transport);
  expect(resolve).toBeDefined();
  await expect(resolve!(receiver)).resolves.toBe(false);
  expect(transport).not.toHaveBeenCalled();
  expect(createIcaPublicationReceiver({}, 'test', transport)).toBeUndefined();
});
