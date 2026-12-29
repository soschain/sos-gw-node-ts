// Flow contract for the loopback HTTPS journey.
// 1. Start the Gateway discovery route, ICA admission service and Personal callback with a private temporary CA.
// 2. Bind the synthetic Gateway and receiver DIDs, endpoints and public keys through scoped ICA admission evidence.
// 3. Handshake an exact whole-blood subscription and reject publication by an ungranted actor before delivery.
// 4. Commit the authorized public notice and retained Markdown in the encrypted memory vault.
// 5. Sign and deliver the notice over HTTPS. Personal verifies it and reads the exact stored revision from the Gateway.
// 6. Reject changed bytes without source readback and suppress an unchanged publishing replay.
// 7. Withdraw the notice. Personal confirms absence, the old link returns 404 and the protected revision remains.
// 8. Revoke receiver admission and confirm that later delivery and callback verification fail closed.
// 9. Restore service admission, switch the exact subscription off and confirm that a fresh notice sends no callback.
import assert from 'node:assert/strict';
import {createHash, randomUUID} from 'node:crypto';
import {execFileSync,spawnSync} from 'node:child_process';
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:https';
import {createRequire,registerHooks} from 'node:module';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';

const script = fileURLToPath(import.meta.url);
const gateway = fileURLToPath(new URL('../../',import.meta.url));
const [icaArgument,personalArgument,mode] = process.argv.slice(2);
if (!icaArgument || !personalArgument) throw new Error('Supply the ICA and Personal checkout paths.');
const ica = resolve(icaArgument);
const personal = resolve(personalArgument);
if (mode !== '--run-in-fixture') {
  const directory = mkdtempSync(join(tmpdir(),'sos-publication-https-proof-'));
  try {
    const certificate = join(directory,'tls-cert.pem');
    const key = join(directory,'tls-key.pem');
    const config = join(directory,'loopback.cnf');
    writeFileSync(config,[
      '[req]', 'distinguished_name=dn', 'x509_extensions=ext', 'prompt=no',
      '[dn]', 'CN=127.0.0.1', '[ext]', 'subjectAltName=IP:127.0.0.1',
      'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,digitalSignature,keyCertSign', '',
    ].join('\n'));
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
      '-config',config,'-keyout',key,'-out',certificate],{stdio:'ignore'});
    chmodSync(key,0o600);
    const child = spawnSync(process.execPath,[script,ica,personal,'--run-in-fixture'],{
      cwd:directory,stdio:'inherit',env:{...process.env,NODE_ENV:'development',DEV_SEED:'true',
        NODE_EXTRA_CA_CERTS:certificate,NODE_TLS_REJECT_UNAUTHORIZED:'1'},
    });
    if (child.error) throw child.error;
    process.exitCode = child.status ?? 1;
  } finally {
    rmSync(directory,{recursive:true,force:true});
  }
} else {
  await runFixture();
}

async function runFixture() {
  const load = (root, file) => import(pathToFileURL(join(root,file)).href);
  const local = file => load(gateway, 'build/' + file + '.js');
  const requireGateway = createRequire(join(gateway,'package.json'));
  const dependency = name => import(pathToFileURL(requireGateway.resolve(name)).href);
  const {default:express} = await dependency('express');
  const {createIcaLocalNetworkAdmissionServer} = await load(ica,'dist/index.js');
  const {CryptographyService} = await dependency('antifraud-data-utils-ts/cryptography');
  const {computeRfc7638JwkThumbprint} = await dependency('antifraud-data-utils-ts/jwk-thumbprints');
  const {AdapterCryptoSdkNode} = await local('gdc-backend-utils-node/adapters/node/crypto');
  const {KmsService} = await local('services/KmsService');
  const {InMemoryEnvelopeAdapter} = await local('services/kms-envelope-adapter');
  const {InMemoryWrappedKeyRepository} = await local('services/wrapped-key-repository');
  const {VaultMemRepository} = await local('database/repositories/vault/vault.mem.repository');
  const {TenantsCacheManager} = await local('managers/TenantsCacheManager');
  const {DiscoveryService} = await local('services/DiscoveryService');
  const {createDiscoveryRouter} = await local('routes/discovery');
  const {CareCoordinationManager} = await local('managers/CareCoordinationManager');
  const {SubscriptionManager} = await local('managers/SubscriptionManager');
  const {createIcaPublicationReceiver,createIcaPublicationSourceSigner} = await local('services/IcaPublicationReceiver');
  const {createPublicNoticeEventReader} = await local('services/PublicNoticeEventSource');
  const {getEnvSectionId} = await local('utils/section-env');
  const {getTenantVaultId} = await local('utils/tenant');
  const {CommunicationRequestClaim:C,DocumentReferenceClaim:D,HealthcareServiceClaim:H} = await dependency('fhir-data-utils-ts/claims');
  const {SchemaOrgOrganizationClaim:O,SchemaOrgServiceClaim:S} = await dependency('antifraud-data-utils-ts/schema-org-claims');
  const {ClaimsDirectoryServiceSchemaorg:Service,ClaimsPlaceSchemaorg:Place} = await dependency('sos-data-utils-ts/place-service-directory');
  const {BloodDonationServiceType} = await dependency('fhir-data-utils-ts/terminology-models');
  const {PublicAlertOperationalClaim} = await dependency('sos-data-utils-ts/public-notifications');
  registerHooks({resolve(specifier,context,next) {
    return next(specifier === '@/lib/server/publication-event-receiver'
      ? pathToFileURL(join(personal,'src/lib/server/publication-event-receiver.ts')).href : specifier,context);
  }});
  const {POST:receive} = await load(personal,'src/app/api/notifications/publication-events/route.ts');

  const tls = {key:readFileSync('tls-key.pem'),cert:readFileSync('tls-cert.pem')};
  const servers = [];
  async function listen(handler) {
    const server = createServer(tls,handler);
    servers.push(server);
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
    return 'https://127.0.0.1:' + server.address().port;
  }
  function didFromOrigin(origin) { return 'did:web:' + new URL(origin).host.replace(':','%3A'); }
  const jurisdiction = 'CA-BC';
  const sector = 'health-care';
  const network = 'local-network';
  const tenantId = 'synthetic-donation-centre';
  const organization = 'urn:org:bn:synthetic-donation-centre';
  const publisher = 'did:web:centre.example.invalid';
  const staff = 'did:web:staff.example.invalid';
  const actor = 'PractitionerRole/synthetic-editor';
  const group = 'Group/synthetic-donor-audience';
  const topic = 'ca-bc_health-care_public_blood-donation_whole-blood_o-rh-negative';
  const topicUrl = 'https://centre.example.invalid/SubscriptionTopic/donation-notices';
  const subscription = 'synthetic-bff-subscription';
  const vaultId = getTenantVaultId(sector,tenantId);
  const apiPath = '/api/public-notifications/search';
  const bffPath = '/api/notifications/publication-events';
  const readbacks = [];
  const received = [];
  const providerChecks = [];
  const denied = new Set();
  const crypto = new CryptographyService(new AdapterCryptoSdkNode());
  const repository = new VaultMemRepository();
  let kms;

  try {
    const app = express();
    app.use(express.json({limit:'1mb'}));
    app.post(apiPath,(request,response,next) => {
      assert.equal(request.headers.authorization,undefined);
      assert.equal(request.headers.cookie,undefined);
      const log = {body:request.body};
      readbacks.push(log);
      response.on('finish',()=>{log.status=response.statusCode;});
      next();
    });
    const gwOrigin = await listen(app);
    const sourceDid = didFromOrigin(gwOrigin);
    const sourceEndpoint = gwOrigin + apiPath;
    const personalOrigin = await listen(async (request,response) => {
      try {
        const chunks = [];
        for await (const data of request) chunks.push(data);
        const body = Buffer.concat(chunks).toString('utf8');
        assert.equal(request.url,bffPath);
        const result = await receive(new Request(personalOrigin + bffPath,{method:request.method,headers:request.headers,body}));
        received.push({mediaType:request.headers['content-type'],signature:request.headers['x-publication-signature'],body,status:result.status});
        response.writeHead(result.status);
        response.end(await result.text());
      } catch {
        response.writeHead(500);
        response.end();
      }
    });
    const receiverDid = didFromOrigin(personalOrigin);
    const receiverEndpoint = personalOrigin + bffPath;

    await repository.put('proof-host',[{id:'host'}]);
    await repository.put('proof-host',[{id:vaultId}],getEnvSectionId('tenants'));
    await repository.createNewVault({id:vaultId});
    const cacheForKms = new TenantsCacheManager(repository,()=>kms,tenantId);
    kms = new KmsService(crypto,cacheForKms,{wrappedKeyRepository:new InMemoryWrappedKeyRepository(),envelopeAdapter:new InMemoryEnvelopeAdapter()});
    await kms.init();
    await kms.provisionKeys(vaultId);
    await kms.provisionKeys('host');
    const {kty,alg,pub,kid,use} = await kms.getPublicVerificationKey('host',undefined,'comm_sig');
    const sourceKey = {kty,alg,pub,kid,use};
    assert.equal(alg,'ML-DSA-44');
    const {publicJWKey:receiverKey} = await crypto.generateKeyPairMlDsa();

    const issuerTenant = {didDocument:{id:publisher},collectionName:vaultId,claims:{
      [O.AlternateName]:tenantId, [O.Name]:'Synthetic donor centre', [O.IdentifierType]:'bn',
      [O.IdentifierValue]:'synthetic-donation-centre',[S.Category]:sector,
    }};
    const tenants = {
      getCollectionName:async id => id === vaultId ? vaultId : undefined,
      getOrganizationIdentifierUrn:async () => organization,
      getTenantJurisdiction:async () => jurisdiction,
      getTenantDid:async () => publisher,
      tenantExists:id => repository.vaultExists(id),
      getDidDocument:async id => ({id:id === 'host' ? sourceDid : publisher}),
      isTenantOperational:async () => true,
      listAutodiscoverableTenants:async () => [issuerTenant],
    };
    app.use(createDiscoveryRouter(tenants,new DiscoveryService(tenants),kms,
      {info(){},warn(){},error(){},debug(){}},repository,crypto,undefined,gwOrigin));

    const capabilitySource = 'urn:antifraud:service:publication-source:v1';
    const capabilityReceiver = 'urn:antifraud:service:publication-event-receiver:v1';
    const approvals = new Map();
    for (const [serviceDid,origin,endpoint,key,capability,type] of [
      [sourceDid,gwOrigin,sourceEndpoint,sourceKey,capabilitySource,'PublicationSource'],
      [receiverDid,personalOrigin,receiverEndpoint,receiverKey,capabilityReceiver,'PublicationEventReceiver'],
    ]) {
      const catalogUrl = origin + '/catalog.jsonld';
      const serviceId = serviceDid + '#publications';
      const methodId = serviceDid + '#signing';
      const identifier = {scheme:'BN',value:serviceDid === sourceDid ? 'synthetic-host' : 'synthetic-portal'};
      const verifiedFrom = new Date(Date.now()-1000).toISOString();
      const approval = {network,serviceDid,jurisdiction,sector,capability,origin,endpoint,catalogUrl,serviceId,identifier,
        active:true,originVerified:true,credentialReference:'urn:example:approved-publication-service',
        signingKeys:[{id:methodId,thumbprint:computeRfc7638JwkThumbprint(key)}],
        verifiedFrom,verifiedUntil:new Date(Date.now()+60_000).toISOString()};
      const observation = {didDocumentUrl:origin+'/.well-known/did.json',catalogUrl,
        didDocument:{id:serviceDid,verificationMethod:[{id:methodId,controller:serviceDid,publicKeyJwk:key}],
          assertionMethod:[methodId], service:[{id:serviceId,type,serviceEndpoint:endpoint}]},
        catalog:{'@id':catalogUrl,'@type':'dcat:Catalog','dcat:service':[{'@id':serviceId,'@type':'dcat:DataService',
          'dcat:endpointURL':endpoint,'dcterms:publisher':{'@id':serviceDid},'dcterms:conformsTo':{'@id':capability}}]},
      };
      approvals.set(serviceDid,{approval,observation});
    }
    const lookupToken = 'synthetic-publication-lookup';
    const providerToken = 'synthetic-provider-access';
    const authority = createIcaLocalNetworkAdmissionServer({
      ANTIFRAUD_DEPLOYMENT_STAGE:network, ANTIFRAUD_NETWORK_KIND:network,
      ANTIFRAUD_ICA_ADMISSION_HOST_DID:sourceDid, ANTIFRAUD_ICA_ADMISSION_GATEWAY_TOKEN:'synthetic-tenant-admission',
      ANTIFRAUD_ICA_ADMISSION_PROVIDER_URL:'https://approved-fixture.example.invalid/ica/',
      ANTIFRAUD_ICA_ADMISSION_PROVIDER_TOKEN:providerToken,
      ANTIFRAUD_ICA_ADMISSION_PROFILES_JSON:JSON.stringify([{jurisdiction,sector,method:'official-contact'}]),
      ANTIFRAUD_ICA_SERVICE_ADMISSION_LOOKUP_TOKEN:lookupToken,
    },async (url,init) => {
      const path = new URL(url).pathname;
      assert.equal(init.headers.authorization,'Bearer '+providerToken);
      const query = JSON.parse(init.body);
      providerChecks.push(path);
      if (path.endsWith('/verified-publication-service')) {
        const facts = approvals.get(query.serviceDid);
        return Response.json(facts);
      }
      assert.equal(path,'/ica/registry');
      const facts = [...approvals.values()].find(value=>value.approval.identifier.value===query.identifier.value);
      return Response.json({identifier:query.identifier,active:!denied.has(facts.approval.serviceDid),
        checkedAt:new Date().toISOString(),sourceUrl:'https://registry.example.invalid/'});
    });
    const icaOrigin = await listen(authority.listeners('request')[0]);
    const environment = {PUBLICATION_ICA_SERVICE_LOOKUP_URL:icaOrigin+'/publication-services/resolve',
      PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN:lookupToken,SOSCHAIN_PUBLICATION_EVENT_BINDINGS_JSON:JSON.stringify([
        {network,sourceDid,sourceEndpoint,receiverDid,receiverEndpoint,publisher,organization,tenantId,jurisdiction,sector,topic,subscription},
      ])};
    Object.assign(process.env,environment);
    const sign = createIcaPublicationSourceSigner(environment,network,{serviceDid:sourceDid,endpoint:sourceEndpoint},kms);
    const manager = new SubscriptionManager({vaultRepository:repository,kmsService:kms,tenantsCacheManager:tenants,
      authorizePublicationReceiver:createIcaPublicationReceiver(environment,network),
      publicationSigning:{signer:sign,readPublication:createPublicNoticeEventReader(repository,kms,tenants)}});

    const facility = 'collection-place';
    const service = 'blood-collection';
    const modality = BloodDonationServiceType.WholeBlood;
    async function seed(section,id,content) {
      return repository.put(vaultId,[await kms.protectConfidentialData({id,status:'active',sequence:0,content},vaultId)],section);
    }
    const directory = (resourceType,id,claims)=>({resource:{resourceType,id,meta:{claims}}});
    assert(await seed('places',facility,directory('Place',facility,{[Place.ownerIdentifier]:[publisher],[Place.addressRegion]:[jurisdiction]})));
    assert(await seed('services',service,directory('Service',service,{[Service.providerIdentifier]:[tenantId],
      [Service.placeIdentifier]:[facility],[Service.serviceType]:[modality]})));
    assert(await seed('healthcare-services',service,{claims:{[H.Active]:['true'],[H.Organization]:['Organization/'+tenantId],
      [H.Location]:['Location/'+facility],[H.ServiceType]:[modality]}}));
    const request = (resourceType,section,body,iss=staff)=>({tenantId,jurisdiction,sector,section,resourceType,format:'org.hl7.fhir.r5',
      action:'_batch',content:{iss,aud:publisher,thid:randomUUID(),body}});
    const filterParameter = PublicAlertOperationalClaim.DatasetName;
    async function register(resource) {
      const response = await manager.process(request(resource.resourceType,'entity',{entry:[{resource}]}));
      assert.equal(response.body.data[0].response.status,'201',JSON.stringify(response.body));
    }
    await register({resourceType:'SubscriptionTopic',id:'donation-topic',url:topicUrl,status:'active',
      resourceTrigger:[{resource:'CommunicationRequest'}],canFilterBy:[{resource:'CommunicationRequest',filterParameter,comparator:['eq']}]});
    const publicSubscription = {resourceType:'Subscription',id:subscription,status:'requested',topic:topicUrl,endpoint:receiverEndpoint,
      channelType:{code:'rest-hook'},content:'id-only',contentType:'application/vnd.api+json',
      filterBy:[{resourceType:'CommunicationRequest',filterParameter,comparator:'eq',value:topic}],
      extension:[{url:'urn:antifraud:subscription:receiver-service:v1',valueReference:{reference:receiverDid}}]};
    await register(publicSubscription);
    assert.equal(received.length,1);
    assert.equal(received[0].status,204);
    assert.equal(readbacks.length,0);

    const documents = new CareCoordinationManager({resourceType:'DocumentReference',repository,kms,tenantManager:tenants});
    const publications = new CareCoordinationManager({resourceType:'CommunicationRequest',repository,kms,tenantManager:tenants,
      authorizePublicPublisher:async job => job.content.iss === staff ? actor : undefined});
    const createdAt = new Date(Date.now()-1000).toISOString();
    const validUntil = new Date(Date.now()+3600_000).toISOString();
    const markdown = 'Synthetic O-negative appointment request.';
    const documentId = 'synthetic-markdown';
    const publicationId = 'synthetic-blood-notice';
    const body = (resourceType,id,claims,method='POST',ifMatch) => ({data:[{request:{method,url:resourceType+'/'+id,
      ...(ifMatch ? {ifMatch} : {})},resource:{resourceType,id,meta:{claims}}}]});
    const payload = await documents.process(request('DocumentReference','organization',body('DocumentReference',documentId,{
      [D.Identifier]:'urn:uuid:'+documentId,[D.Subject]:group,[D.Author]:actor,[D.ContentType]:'text/markdown',
      [D.ContentData]:Buffer.from(markdown).toString('base64'),[D.ContentHash]:createHash('sha256').update(markdown).digest('hex'),
    })));
    assert.equal(payload.body.data[0].response.status,'201',JSON.stringify(payload.body));
    const publicClaims = {[C.Identifier]:'urn:uuid:'+publicationId,[C.Status]:'active',[C.Intent]:'order',
      [C.Category]:'http://terminology.hl7.org/CodeSystem/communication-category|notification',[C.Subject]:group,
      [C.Requester]:actor,[C.Recipient]:'Endpoint/donation-topic',[C.InformationProvider]:'Organization/'+tenantId,[C.Note]:'Synthetic appeal',
      [C.AuthoredOn]:createdAt,[C.OccurrencePeriodStart]:createdAt,[C.OccurrencePeriodEnd]:validUntil,[C.PayloadReference]:'DocumentReference/'+documentId,
      [filterParameter]:topic};
    async function publish(claims, method='POST',ifMatch,issuer=staff,id=publicationId) {
      const job = request('CommunicationRequest','organization',body('CommunicationRequest',id,claims,method,ifMatch),issuer);
      const result = await publications.process(job);
      await manager.captureEvents(job,result);
      return result.body.data[0];
    }
    assert.equal((await publish(publicClaims,'POST',undefined,'did:web:unauthorized.example.invalid')).response.status,'403');
    assert.equal(received.length,1);
    const created = await publish(publicClaims);
    assert.equal(created.response.status,'201',JSON.stringify(created));
    assert.equal(received.length,2,JSON.stringify(received.map(({status})=>status)));
    assert.equal(received[1].status,204);
    assert.equal(readbacks.length,1);
    const version = created.meta.publicNoticeCommit.publicationSecond;
    const expected = {datasetNames:[topic],scope:{organization,jurisdiction,sector},version:{notificationId:publicationId,publicationSecond:version}};
    assert.deepEqual(readbacks[0],{body:expected,status:200});
    assert(!received[1].body.includes(markdown));
    assert(!received[1].body.includes(actor));
    const exact = async () => fetch(sourceEndpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(expected)});
    const projection = await exact();
    assert.equal(projection.status,200);
    assert.equal((await projection.json()).notifications[0].bodyMarkdown,markdown);
    assert.equal((await publish(publicClaims)).response.status,'200');
    assert.equal(received.length,2);
    const tampered = await fetch(receiverEndpoint,{method:'POST',headers:{'content-type':received[1].mediaType,
      'x-publication-signature':received[1].signature},body:received[1].body + ' '});
    assert.equal(tampered.status,401);
    assert.equal(readbacks.length,2);

    const withdrawn = await publish({...publicClaims,[C.Status]:'revoked'},'PUT',created.response.etag);
    assert.equal(withdrawn.response.status,'200',JSON.stringify(withdrawn));
    assert.equal(received.length,4);
    assert.equal(received[3].status,204);
    assert.deepEqual(readbacks[2],{body:{datasetNames:[topic],scope:{organization,jurisdiction,sector}},status:200});
    assert.equal((await exact()).status,404);
    assert.ok(await repository.get(vaultId,publicationId + '.1','public-notice-revisions'));

    denied.add(receiverDid);
    const deniedReplay = await fetch(receiverEndpoint,{method:'POST',headers:{'content-type':received[1].mediaType,
      'x-publication-signature':received[1].signature},body:received[1].body});
    assert.equal(deniedReplay.status,401);
    const anotherId = publicationId + '-after-revocation';
    assert.equal((await publish({...publicClaims,[C.Identifier]:'urn:uuid:'+anotherId},'POST',undefined,staff,anotherId)).response.status,'201');
    assert.equal(received.length,5);
    assert.equal(readbacks.length,4);
    const outbox = await repository.getContainersInSection(vaultId,getEnvSectionId('fhir-r5-subscription-notifications'));
    assert.deepEqual(outbox.map(row=>row.status).sort(),['delivered','delivered','failed']);
    denied.delete(receiverDid);
    await register({...publicSubscription,status:'off'});
    const optedOutId = publicationId + '-after-opt-out';
    assert.equal((await publish({...publicClaims,[C.Identifier]:'urn:uuid:'+optedOutId},'POST',undefined,staff,optedOutId)).response.status,'201');
    assert.equal(received.length,5);
    assert.equal((await repository.getContainersInSection(vaultId,getEnvSectionId('fhir-r5-subscription-notifications'))).length,outbox.length);

    console.log(JSON.stringify({result:'DONATION_SIGNED_PUBLICATION_HTTPS_LOCAL_OK',network,publisherGrantDenied:true,
      signedPublicationAndWithdrawal:true,signatureAlgorithm:alg,authorityReadbacks:providerChecks.filter(value=>value.endsWith('/registry')).length,
      personalAcknowledgements:received.map(record=>record.status),sourceReadbacks:readbacks.map(record=>record.status),
      revocationNoDelivery:true,subscriptionOptOutNoDelivery:true,versionRemoved:true,withdrawnHistoryRetained:true,privateFieldsExcluded:true,
      revisions:Object.fromEntries(Object.entries({gateway,ica,personal}).map(([name,path]) =>
        [name,execFileSync('git',['rev-parse','HEAD'],{cwd:path,encoding:'utf8'}).trim()])),
      node:process.version}));
  } finally {
    kms?.destroy();
    await Promise.all(servers.map(server => new Promise(resolve=>server.close(resolve))));
  }
}
