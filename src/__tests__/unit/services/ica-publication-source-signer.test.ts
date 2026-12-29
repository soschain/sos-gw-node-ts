// Flow contract: only the current ICA-bound host key can sign an immutable public revision for one admitted receiver and subscription.
import {generateKeyPairSync, sign} from 'node:crypto';
import {expect, it, jest} from '@jest/globals';
import {buildInstitutionalPublication, verifyInstitutionalPublicationEvent} from 'antifraud-data-utils-ts/institutional-publication';
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints';
import * as gateway from '../../../services/IcaPublicationReceiver';

const now = new Date().toISOString();
const config = {
  PUBLICATION_ICA_SERVICE_LOOKUP_URL:'https://ica.example.invalid/publication-services/resolve',
  PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN:'synthetic-ica-token',
};
const source = {serviceDid:'did:web:gateway.example.invalid',endpoint:'https://gateway.example.invalid/api/public-notifications/search'};
const event = {id:'public-event-one', audience:'did:web:portal.example.invalid:bff', subscription:'subscription-one', issuedAt:now};
const notice = {id:'notice-one',version:'1798500000',action:'publish',publisher:'did:web:publisher.example.invalid',
  organization:'urn:org:bn:synthetic-centre',jurisdiction:'CA-BC',sector:'health-care',
  topic:'ca-bc_health-care_public_blood-donation_whole-blood_o-rh-negative',
  audience:{type:'public'},title:'Public notice',text:'Original Markdown',actor:'PractitionerRole/publisher-one',
  publishedAt:now,changedAt:now,
} as const;

function fixture() {
  const {publicKey, privateKey} = generateKeyPairSync('ec',{namedCurve:'P-256'});
  const publicJwk = {...publicKey.export({format:'jwk'}), kid:'synthetic-host-key',alg:'ES256',use:'sig'};
  const query = {network:'test-network',serviceDid:source.serviceDid,jurisdiction:notice.jurisdiction,
    sector:notice.sector,capability:'urn:antifraud:service:publication-source:v1'};
  const authority = {...query, endpoint:source.endpoint,origin:'https://gateway.example.invalid',
    credentialReference:'urn:example:source-admission',verifiedUntil:'2099-01-01T00:00:00.000Z',
    signingKeys:[{id:`${source.serviceDid}#synthetic-host-key`,thumbprint:computeRfc7638JwkThumbprint(publicJwk),publicJwk}],
  };
  const transport = jest.fn<typeof fetch>(async () => Response.json(authority));
  const signBytes = jest.fn(async (bytes:Uint8Array, _kid:string, _vaultId:string, _purpose:string) => {
    const header = Buffer.from(JSON.stringify({alg:'ES256',kid:publicJwk.kid,b64:false,crit:['b64']})).toString('base64url');
    return header + '..' + sign('sha256', Buffer.concat([Buffer.from(header + '.'), Buffer.from(bytes)]),
      {key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
  });
  const signer = (gateway as any).createIcaPublicationSourceSigner(config,'test-network',source,{
    getPublicVerificationKey:async () => publicJwk, createDetachedJwsForBytes:signBytes,
  },transport);
  return {signer,authority,transport,signBytes,publicJwk,query};
}

it('signs the exact claim bytes with the ICA-approved host key and lets the recipient verify them', async () => {
  const f = fixture();
  const signed = await f.signer.sign(buildInstitutionalPublication(notice),event);
  const bytes = Buffer.from(signed.body);
  const verified = await verifyInstitutionalPublicationEvent(bytes, signed.proof, {
    issuer:source.serviceDid, audience:event.audience, subscription:event.subscription, network:'test-network',
    jurisdiction:notice.jurisdiction, sector:notice.sector, topic:notice.topic,
    publisher:notice.publisher, organization:notice.organization, key:f.publicJwk as any, now:Date.parse(now), maxAgeMs:5000,
  });
  expect(verified).toMatchObject({id:event.id, publicationId:notice.id, version:notice.version});
  expect(signed.body).not.toContain(notice.text);
  expect(signed.body).not.toContain(notice.actor);
  expect(f.transport).toHaveBeenCalledWith(new URL(config.PUBLICATION_ICA_SERVICE_LOOKUP_URL), expect.objectContaining({
    redirect:'error', body:JSON.stringify(f.query),
  }));
  expect(f.signBytes).toHaveBeenCalledWith(bytes,f.publicJwk.kid,'host','comm_sig');
});

it('denies absent, unbound and revoked source keys and keeps private material out of signing', async () => {
  const f = fixture();
  const doc = buildInstitutionalPublication(notice);
  for (const wrong of [
    {endpoint:source.endpoint + '/other'}, {network:'network'},
    {signingKeys:[{...f.authority.signingKeys[0],thumbprint:'A'.repeat(43)}]},
    {signingKeys:[{...f.authority.signingKeys[0],publicJwk:{...f.publicJwk,d:'synthetic-private-value'}}]},
  ]) {
    f.transport.mockResolvedValueOnce(Response.json({...f.authority,...wrong}));
    await expect(f.signer.sign(doc,event)).resolves.toBeUndefined();
  }
  f.transport.mockResolvedValueOnce(new Response(null,{status:404}));
  await expect(f.signer.sign(doc,event)).resolves.toBeUndefined();
  await expect(f.signer.sign(buildInstitutionalPublication({...notice,
    audience:{type:'organization',recipients:['PractitionerRole/employee-one']},
  }),event)).rejects.toThrow(/public publication/u);
  expect(f.signBytes).not.toHaveBeenCalled();
});
