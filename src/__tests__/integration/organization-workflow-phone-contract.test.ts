// Flow contract: real Employee, licence and DCR writers feed Group and workflow Consent managers. Current grants govern appointments, notices and emergency access. An ICA-bound source signs the committed revisions and the configured recipient verifies both publication and withdrawal. The test injects verified transport and KMS ports.
import {DirectoryManager} from '../../managers/DirectoryManager';
import {SubscriptionManager} from '../../managers/SubscriptionManager';
import {createIcaPublicationSourceSigner} from '../../services/IcaPublicationReceiver';
import {createPublicNoticeEventReader} from '../../services/PublicNoticeEventSource';
import {verifyInstitutionalPublicationEvent} from 'antifraud-data-utils-ts/institutional-publication';
import {mock} from 'jest-mock-extended';
import {EmployeeManager} from '../../managers/EmployeeManager';
import {LicenseManager} from '../../managers/LicenseManager';
import {IdentityTokenManager} from '../../managers/IdentityTokenManager';
import {AppAuthorizationManager} from '../../managers/AppAuthorizationManager';
import {DeviceRegistrationManager} from '../../managers/DeviceRegistrationManager';
import {VaultMemRepository} from '../../database/repositories/vault/vault.mem.repository';
import type {IKmsService} from '../../gdc-backend-utils-node/models/IKmsService';
import type {ITokenVerifier} from '../../auth/ITokenVerifier';
import type {ICryptography} from 'antifraud-data-utils-ts/cryptography';
import {buildStableActorIdentifier,buildOrganizationEmployeeDidWeb,buildAuthorityDidWeb} from 'antifraud-data-utils-ts/organization-identity';
import {SchemaOrgPersonClaim as Person,SchemaOrgIndividualProductClaim as Product,SchemaOrgOrganizationClaim as Organization,SchemaOrgServiceClaim as Service} from 'antifraud-data-utils-ts/schema-org-claims';
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles';
import {JobStatus,type JobRequest} from 'sos-data-utils-ts/confidential-job';
import {REPOSITORY_SAFE_EXAMPLES as SAFE} from 'sos-data-utils-ts/repository-privacy';
import {resolveLedgerOrganizationId} from '../../utils/ledger-organization-registration-helpers';
import {createOrganizationUrn} from '../../utils/urn';
import {getEnvSectionId} from '../../utils/section-env';
import {getClinicalCreatorBindingsSectionId} from '../../utils/clinical-creator-binding';
import {generateKeyPairSync,sign} from 'node:crypto';

import {GroupManager,buildGroupMemberProjectionId,buildGroupMemberSectionId} from '../../managers/GroupManager';
import {ResearchStudyConsentManager,ORGANIZATION_WORKFLOW_CONSENT_SECTION} from '../../managers/ResearchStudyConsentManager';
import {ConsentManager} from '../../managers/ConsentManager';
import {ClaimConsent,ConsentStatuses,ConsentDecisions,HealthcareConsentPurposes} from 'fhir-data-utils-ts';
import {buildOrganizationControllerWorkflowAssignment,buildOrganizationSubjectRegisterCapability,OrganizationWorkflowGroupKinds,OrganizationWorkflowCapabilities} from 'sos-data-utils-ts/organization-workflow-access';
import {requireAppointmentCalendarSearchAuthority,requireAppointmentCentreReplyAuthority,requireAppointmentSchedulingAuthority,requirePublishedAppointmentDirectoryAuthority} from '../../utils/appointment-scheduling-authority';
import { SchedulingAppointmentReservation } from '../../managers/SchedulingAppointmentReservation';
import { SchedulingManager } from '../../managers/SchedulingManager';
import { createPatientDeviceAssociationSubjectResolver } from '../../bootstrap/patient-device-association-subject';
import { buildIndividualDidWeb, buildSecureIdValueIndividual } from 'sos-data-utils-ts/hosted-did';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { GatewayClaim } from '../../shared/gateway-claim-contract';
import { ClaimsDirectoryServiceSchemaorg as CatalogService, ClaimsPlaceSchemaorg as Place } from 'sos-data-utils-ts/place-service-directory';
import { HealthcareServiceClaim, CommunicationRequestClaim, DocumentReferenceClaim, TaskClaim } from 'fhir-data-utils-ts/claims';
import { buildServiceRequestTriageTaskFlatEntry } from 'fhir-data-utils-ts/care-emergency-alert';
import { EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import { openEmergencyPanelEditorAuthority, openEmergencyPanelResponderAuthority } from '../../utils/emergency-panel-responder-authority';
import { EmergencyPanelManager, emergencyPanelResponseId } from '../../managers/EmergencyPanelManager';
import { EmergencyPanelDisclosureManager } from '../../managers/EmergencyPanelDisclosureManager';
import { processEmergencyPanelCommunication } from '../../managers/EmergencyPanelCommunication';
import { buildEmergencyPanelRequest } from 'sos-sdk-core-ts/emergency-panel-request';
import { encodeEmergencySupportAnswers } from 'sos-data-utils-ts/emergency-questionnaire';
import { BloodDonationServiceType } from 'fhir-data-utils-ts/terminology-models';
import { humanDonationNotificationTopics, publicAlertFormDataToCommunicationRequestFlatClaims, PublicAlertOperationalClaim } from 'sos-data-utils-ts/public-notifications';
import { CareCoordinationManager } from '../../managers/CareCoordinationManager';
import { OrganizationPublicationOperations } from '../../services/OrganizationPublicationOperations';
import { buildInstitutionalPublication } from 'antifraud-data-utils-ts/institutional-publication';
import { requirePublicNotificationPublisher } from '../../utils/public-notification-authority';
import {admitIndividualRegistration} from '../../utils/individual-registration-admission';
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints';
import {normalizeCodeSystemAndValue} from '../../utils/normalize-codeAndSystem';
import type {ITenantsManager} from '../../managers/ITenantsManager';

const cleanups:(()=>void)[]=[];
afterEach(()=>{for(const cleanup of cleanups.splice(0))cleanup()});
async function fixture(role: string = HealthcareActorRoles.Dentist, sector = 'health-care'){
 const previousEnv=process.env;process.env={...previousEnv,LEDGER_ENABLED:'false'};
 try{
   const tenantId=SAFE.tenantId,vaultId=`${sector}_${tenantId}`;
   const providerDid=`${buildAuthorityDidWeb({authority:SAFE.httpsBaseUrl})}:${tenantId}:cds-es-md:v1:${sector}`;
   const contact={contactKind:'phone' as const,contact:SAFE.phoneE164};
   const stableActor=buildStableActorIdentifier(contact);
   const employeeDid=buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:providerDid,role});
   const controllerDid=`${providerDid}:employee:${stableActor.replace('urn:multibase:','')}:RESPRSN`;
   const tenantUrn=createOrganizationUrn({namespace:'cds',network:'test-network',jurisdiction:'ES-MD',sector,idType:'taxid',idValue:SAFE.organizationBusinessNumber});
   // Match TenantsCacheManager.toRuntimeView's actual ledger identifier source;
   // the separate clinical assignment owner is authored by EmployeeManager.
   const organizationLedgerIdentifier=resolveLedgerOrganizationId({[Organization.IdentifierType]:'taxid',[Organization.IdentifierValue]:SAFE.organizationBusinessNumber});
   const repository=new VaultMemRepository();
   const kms=mock<IKmsService>();
   kms.protectConfidentialData.mockImplementation(async document=>document);
   kms.unprotectConfidentialData.mockImplementation(async document=>(document as any).content);
   kms.getHmacBase64Url.mockImplementation(async value=>`protected:${value}`);
   kms.protectAttributesNameAndValue.mockImplementation(async attributes=>attributes.map(attribute=>({...attribute,name:`protected:${attribute.name}`,value:`protected:${attribute.value}`})));
   const tenants=mock<ITenantsManager>();
   tenants.getTenantIdentifierUrn.mockResolvedValue(tenantUrn);
   tenants.getCollectionName.mockResolvedValue(vaultId);
   tenants.getOrganizationIdentifierUrn.mockResolvedValue(organizationLedgerIdentifier);
   tenants.getTenantDid.mockResolvedValue(providerDid);
   tenants.getTenantJurisdiction.mockResolvedValue('ES-MD');
   tenants.tenantExists.mockResolvedValue(true);
   tenants.getDidDocument.mockResolvedValue({'@context':['https://www.w3.org/ns/did/v1'],id:providerDid,controller:[controllerDid]});
   await repository.put(vaultId,[{id:SAFE.demoOrganizationUuids.publicHealth,status:'available',sequence:0,content:{
    id:SAFE.demoOrganizationUuids.publicHealth,tenantId,userClass:'employee',type:'web',status:'available',orderId:'synthetic-seat-order',
    exp:Math.floor(Date.now()/1000)+3600,maxDevices:1,
   }}],getEnvSectionId('device-licenses'));
   const {publicKey:actorPublicKey}=generateKeyPairSync('ec',{namedCurve:'secp384r1'});
   const publicKeys=[{kty:'AKP',alg:'ML-DSA-44',kid:'synthetic-recipient-signing',pub:'synthetic-public-signing',use:'sig'},
    {kty:'OKP',crv:'ML-KEM-768',kid:'synthetic-recipient-encryption',x:'synthetic-public-encryption',use:'enc'},
    {...actorPublicKey.export({format:'jwk'}),alg:'ES384',kid:'synthetic-recipient-actor-signing',use:'sig'}];
   const job=(resourceType:string,action:string,body:unknown,issuer=controllerDid):JobRequest=>({
    id:SAFE.resourceUuid,status:JobStatus.DRAFT,sequence:0,createdAtTimestamp:Date.now(),tenantId,sector,jurisdiction:'ES-MD',
    section:resourceType==='Employee'?'entity':'identity',format:resourceType==='Employee'?'org.schema':'openid',resourceType,action,
    contentType:'application/x-www-form-urlencoded',content:{iss:issuer,aud:providerDid,thid:SAFE.resourceUuid,jti:SAFE.resourceUuid,type:'application/api+json',body,
     meta:{bearer:{token:'Bearer synthetic-verified-phone-token',jwt:{payload:{phone_number:contact.contact,phone_number_verified:true,sub:'verified-controller'}}},
      jws:{protected:{alg:'ML-DSA-44',kid:'synthetic-controller-signing',jwk:{...publicKeys[0],kid:'synthetic-controller-signing',pub:'synthetic-controller-public'} as any}},
      jwe:{header:{enc:'A256GCM',jwk:{...publicKeys[1],kid:'synthetic-controller-encryption',x:'synthetic-controller-public-encryption'} as any}}}},
   } as unknown as JobRequest);
   const employeeClaims={[Person.Identifier]:employeeDid,[Person.SameAs]:employeeDid,[Person.Telephone]:contact.contact,[Person.HasOccupation]:role};
   const employeeManager=new EmployeeManager(repository,kms,tenants,{addVerificationMethodToTenant:jest.fn()} as any,{hostCollectionName:'host',hostDid:SAFE.didWeb});
   const created=await employeeManager.process(job('Employee','_batch',{data:[{type:'Employee-form-v1.0',request:{method:'POST'},resource:{id:SAFE.resourceUuid,meta:{claims:employeeClaims}}}]}));
   expect((created.body as any).data[0].response.status).toBe('201');
   const employeeResourceId=(created.body as any).data[0].resource.id;
   const employeeReplay=await employeeManager.process(job('Employee','_batch',{data:[{type:'Employee-form-v1.0',request:{method:'POST'},resource:{id:SAFE.demoOrganizationUuids.healthCare,meta:{claims:employeeClaims}}}]}));
   expect((employeeReplay.body as any).data[0]).toMatchObject({response:{status:'200'},resource:{id:employeeResourceId}});
   const employeeRows=await repository.getContainersInSection<any>(vaultId,getEnvSectionId('employees'));
   expect(employeeRows.filter(row=>row.content?.type==='Person')).toHaveLength(1);
   expect(employeeRows.filter(row=>row.type==='Occupation')).toHaveLength(1);
   const licenseManager=new LicenseManager(repository,kms,tenants);
   const issued=await licenseManager.process(job('License','_issue',{data:[{type:'License-issue-request-v1.0',meta:{subjectId:employeeResourceId,subjectDid:employeeDid},resource:{meta:{claims:{
    [Person.Telephone]:contact.contact,[Person.HasOccupation]:role,[Product.Category]:'professional',[Product.AdditionalType]:'web',
   }}}}]}));
   const seat=(issued.body as any).data[0];
   expect(seat).toMatchObject({response:{status:'201'}});
   const activationCode=seat.resource.meta.claims[Product.SerialNumber];
   const verifier=mock<ITokenVerifier>();
   verifier.verify.mockResolvedValue({valid:true,payload:{sub:'verified-phone-recipient',phone_number:contact.contact}} as any);
   const auth=new AppAuthorizationManager(repository,verifier,kms,mock<ICryptography>());
   await expect(auth.verifyAndConsumeActivationCode(activationCode,tenantId,sector,{subject:'foreign-account',email:SAFE.firstContactEmail,emailVerified:true},'foreign-installation')).rejects.toThrow('licensed phone');
   const tokens=new IdentityTokenManager(auth,{createInitialAccessToken:jest.fn(async()=> 'synthetic-host-initial-token')} as any);
   const exchange=job('Token','_exchange',{subject_token:activationCode,client_instance_id:'synthetic-installation'},employeeDid);
   const token=await tokens.process(exchange);
   expect((token.body as any).initial_access_token).toBe('synthetic-host-initial-token');
   const dcr=job('Device','_dcr',{code:activationCode,application_type:'web',redirect_uris:['http://localhost:4338/__/auth/handler'],
    actor_did:employeeDid,profile_did:employeeDid,jwks:{keys:publicKeys},ext_device_info:{device_id:'synthetic-installation'}},employeeDid);
   (dcr.content!.meta as any).bearer={token:'Bearer synthetic-host-initial-token',jwt:{payload:{sub:'verified-phone-recipient',act_code:activationCode,scope:'dcr:register'}}};
   const registered=await new DeviceRegistrationManager('https://example.invalid',repository,kms,tenants as any).process(dcr);
   const device=(registered.body as any).data[0];

   expect(device.response.status).toBe('201');
   const occupations=await repository.getContainersInSection<any>(vaultId,getEnvSectionId('employees'));
   const occupation=occupations.find(record=>record.type==='Occupation'&&record.employeeId===employeeResourceId);
   if(!occupation)throw new Error('actual_employee_occupation_missing');
   const organizationReference=`Organization/${tenantId}`,memberReference=`PractitionerRole/${occupation.id}`;
   const workflowJob=(resourceType:string,entries:readonly unknown[],issuer=controllerDid):JobRequest=>{
    const base=job(resourceType,'_batch',{data:entries},issuer);
    return {...base,section:'organization',format:'org.hl7.fhir.r5'};
   };
   const groups=new GroupManager({vaultRepository:repository,kmsService:kms,tenantManager:tenants});
   const consents=new ResearchStudyConsentManager({vaultRepository:repository,kmsService:kms,tenantManager:tenants});
   const plan=(groupId:string,subjectRegistration=false,scheduling=false)=>buildOrganizationControllerWorkflowAssignment({networkKind:'test-network',controller:{authorityKind:'organization-controller',organizationReference,accountId:SAFE.resourceUuid},member:{accountId:SAFE.resourceUuid,practitionerRoleReference:memberReference,role},groupKind:subjectRegistration?OrganizationWorkflowGroupKinds.SubjectRegistration:scheduling?OrganizationWorkflowGroupKinds.SchedulingOperations:OrganizationWorkflowGroupKinds.EncounterOperations,groupReference:`Group/${groupId}`,capabilities:subjectRegistration?[buildOrganizationSubjectRegisterCapability(organizationReference)]:scheduling?[OrganizationWorkflowCapabilities.AppointmentCruds,OrganizationWorkflowCapabilities.ScheduleCruds,OrganizationWorkflowCapabilities.SlotCruds]:[OrganizationWorkflowCapabilities.EncounterCruds,OrganizationWorkflowCapabilities.EncounterHistoryCruds],assignedAt:new Date().toISOString()});
   const assign=async(value:ReturnType<typeof plan>)=>{
    expect(((await groups.process(workflowJob('Group',[value.group]))).body as any).data[0].response.status).toBe('201');
    expect(((await groups.process(workflowJob('Group',[value.membership]))).body as any).data[0].response.status).toBe('200');
    return consents.process(workflowJob('Consent',[value.authorization]));
   };
   const professionalJob=job('Organization','_register',{},employeeDid);
   if(!professionalJob.content)throw new Error('fixture_envelope_missing');
   Object.assign(professionalJob.content,{client_id:device.resource.client_id});
   const signingKey=publicKeys.find(key=>key.kid==='synthetic-recipient-signing');
   if(!signingKey)throw new Error('actual_registered_key_missing');
   const admittedJob=Object.assign(professionalJob,{authenticatedTransport:{kind:'registered-didcomm' as const,actorDid:employeeDid,signingKeyId:signingKey.kid,signingKeyThumbprint:await computeRfc7638JwkThumbprint(signingKey),signedClientId:device.resource.client_id}});
   const admission=()=>admitIndividualRegistration({job:admittedJob,claims:{[Service.Category]:sector,[Organization.OwnerTelephone]:SAFE.secondContactPhoneE164},vaultRepository:repository,kmsService:kms,tenantManager:tenants});
   const creatorBindings=await repository.listContainersInSection<any>(vaultId,getClinicalCreatorBindingsSectionId());
   const creatorBinding=creatorBindings.find(binding=>binding.actorDids?.includes(employeeDid)&&binding.dcrClientIds?.includes(device.resource.client_id));
   if(!creatorBinding && role === HealthcareActorRoles.Dentist)throw new Error('actual_registered_creator_binding_missing');
   const expectedProfessionalCreator=creatorBinding && {actorDid:employeeDid,clientId:device.resource.client_id,authorIdentifier:creatorBinding.authorIdentifier,ownerIdentifier:creatorBinding.ownerIdentifier,role:normalizeCodeSystemAndValue(role)};
   return {repository,kms,tenants,groups,consents,workflowJob,plan,assign,admission,admittedJob,organizationReference,expectedProfessionalCreator,vaultId,employeeResourceId,memberReference,controllerDid,employeeDid,role,cleanup:()=>{process.env=previousEnv}};
 }catch(error){process.env=previousEnv;throw error}
}
async function ready(role?: string, sector?: string){const value=await fixture(role, sector);cleanups.push(value.cleanup);return value}

it('binds a delegated editor to the registered healthcare contributor and exact card custodian', async () => {
 const f = await ready();
 f.tenants.isTenantOperational.mockResolvedValue(true);
 const custodianDid = SAFE.subjectCardProviders.humanIndexDid;
 const custodianVault = `health-care_${SAFE.organizationBusinessNumber}`;
 f.tenants.findTenantVaultIdByDid = jest.fn(async did => did === custodianDid ? custodianVault : undefined);
 f.tenants.getCollectionName.mockImplementation(async vaultId => vaultId);
 const subject = `${custodianDid}:individual:multibase:z1234`;
 const authorize = openEmergencyPanelEditorAuthority({
   vaultRepository: f.repository, kmsService: f.kms, tenantManager: f.tenants,
   resolvePatient: async ({subjectDid, vaultId}: { subjectDid: string; vaultId: string }) =>
     subjectDid === subject && vaultId === custodianVault
       ? { target: { kind: 'person', reference: subject }, patientReference: `Patient/${SAFE.resourceUuid}` } : undefined,
 });
 await expect(authorize(f.admittedJob, subject, '93165-9')).rejects.toThrow(/editor/iu);
 const plan = buildOrganizationControllerWorkflowAssignment({
   networkKind: 'test-network', controller: { authorityKind: 'organization-controller', organizationReference: f.organizationReference, accountId: SAFE.resourceUuid },
   member: { accountId: SAFE.resourceUuid, practitionerRoleReference: f.memberReference, role: f.role },
   groupKind: OrganizationWorkflowGroupKinds.ClinicalContribution,
   groupReference: `Group/${SAFE.demoOrganizationUuids.healthCare}`,
   capabilities: [OrganizationWorkflowCapabilities.CompositionCuds], assignedAt: new Date().toISOString(),
 });
 expect(((await f.assign(plan)).body as any).data[0].response.status).toBe('201');
 await expect(authorize(f.admittedJob, subject, '93165-9')).resolves.toEqual({
   scope: { vaultId: custodianVault, collectionName: custodianVault, subject, panelCode: '93165-9' }, editorDid: f.employeeDid,
 });
 await expect(authorize(f.admittedJob, `${subject}-different`, '93165-9')).rejects.toThrow(/editor/iu);
});

it('derives emergency disclosure authority from the registered police officer and exact live case', async () => {
 const role = EmergencyProfessionalRoles.police_officer;
 const f = await ready(role.claim, 'public-safety');
 expect(f.expectedProfessionalCreator).toBeUndefined();
 expect(((await f.assign(f.plan(SAFE.demoOrganizationUuids.healthCare))).body as any).data[0].response.status).toBe('403');
 await expect(f.admission()).rejects.toThrow(/licensed professional/u);
 const assignmentPlan = buildOrganizationControllerWorkflowAssignment({
   networkKind: 'test-network', controller: { authorityKind: 'organization-controller', organizationReference: f.organizationReference, accountId: SAFE.resourceUuid },
   member: { accountId: SAFE.resourceUuid, practitionerRoleReference: f.memberReference, role: role.claim },
   groupKind: OrganizationWorkflowGroupKinds.EmergencyPanelResponse,
   groupReference: `Group/${SAFE.demoOrganizationUuids.publicHealth}`,
   capabilities: [OrganizationWorkflowCapabilities.EmergencyPanelRead], assignedAt: new Date().toISOString(),
 });
 expect(((await f.assign(assignmentPlan)).body as any).data[0].response.status).toBe('201');
 f.tenants.isTenantOperational.mockResolvedValue(true);
 const custodianDid = SAFE.subjectCardProviders.humanIndexDid;
 const custodianVault = `health-care_${SAFE.tenantId}`;
 f.tenants.findTenantVaultIdByDid = jest.fn(async did => did === custodianDid ? custodianVault : undefined);
 f.tenants.getCollectionName.mockImplementation(async vaultId => vaultId);
 const organizationDid = f.admittedJob.content!.aud!;
 const subject = `${custodianDid}:individual:multibase:z1234`;
 const incidentId = SAFE.organizationScopedResources.serviceUuid;
 const patientReference = `Patient/${SAFE.resourceUuid}`;
 const entry = buildServiceRequestTriageTaskFlatEntry({
   identifier: `urn:uuid:${incidentId}`, entryId: incidentId, serviceRequestReference: `ServiceRequest/${SAFE.resourceUuid}`,
   subjectReference: patientReference, requesterReference: patientReference,
   ownerReference: f.memberReference, authoredAt: new Date().toISOString(),
 });
 const taskRecord = { id: incidentId, status: 'active', jwe: 'synthetic-protected-task', indexed: {
   attributes: (await f.kms.protectAttributesNameAndValue([
     { name: TaskClaim.For, value: patientReference, type: 'string' },
     { name: TaskClaim.Owner, value: f.memberReference, type: 'string' },
     { name: TaskClaim.Code, value: 'triage', type: 'string' },
   ], f.vaultId)),
 } };
 await f.repository.put(f.vaultId, [taskRecord], 'care-triage-tasks');
 let taskStatus = 'in-progress';
 f.kms.unprotectConfidentialData.mockImplementation(async document =>
   (document as any).id === incidentId ? { claims: Object.fromEntries(
     Object.entries({ ...entry.claims, [TaskClaim.Status]: taskStatus }).map(([name, value]) => [name, [value]]),
   ) } : (document as any).content);
 const authorize = openEmergencyPanelResponderAuthority({
   vaultRepository: f.repository, kmsService: f.kms, tenantManager: f.tenants,
   resolvePatient: async ({subjectDid, vaultId}) => subjectDid === subject && vaultId === custodianVault
     ? { target: { kind: 'person', reference: subject }, patientReference } : undefined,
 });
 const resolved = await authorize(f.admittedJob, subject, '93165-9', incidentId);
 expect(resolved?.assignment).toEqual({ id: incidentId, subject, active: true,
   audience: { organizationDid, role: role.id, jurisdiction: 'ES-MD' } });
 expect(resolved?.scope.vaultId).toBe(custodianVault);
 const cardLookup = await authorize(f.admittedJob, subject, '93165-9');
 expect(cardLookup?.assignment).toEqual(resolved?.assignment);
 if (!resolved) throw new Error('Expected a verified assignment');
 const panels = new EmergencyPanelManager(f.repository, f.kms);
 const disclosure = new EmergencyPanelDisclosureManager(f.repository, f.kms, panels);
 const saved = await panels.save(resolved.scope, 0, {
   id: emergencyPanelResponseId(resolved.scope), resourceType: 'QuestionnaireResponse',
   meta: { claims: Object.fromEntries(Object.entries(encodeEmergencySupportAnswers('93165-9', subject, {
     '95744-9': 'http://loinc.org|LA10944-9',
   })).map(([key, value]) => [key, [value]])) },
 });
 const readPanel = (panelCode: string) => {
   const { body } = buildEmergencyPanelRequest({ subject, sender: f.employeeDid, panelCode, operation: { kind: 'read' } });
   const job = { ...f.admittedJob, section: 'organization', format: 'org.hl7.fhir.api', resourceType: 'Communication', action: '_batch' };
   return processEmergencyPanelCommunication(job, body.data[0].resource.meta.claims, panels, async () => undefined, disclosure, authorize);
 };
 await expect(readPanel('93165-9')).resolves.toBeUndefined();
 await disclosure.approve(resolved.scope, resolved.assignment.audience, saved.revision);
 await expect(readPanel('93165-9')).resolves.toEqual(saved);
 await expect(readPanel('45993-3')).resolves.toBeUndefined();
 await disclosure.withdraw(resolved.scope, resolved.assignment.audience);
 await expect(readPanel('93165-9')).resolves.toBeUndefined();
 await expect(authorize(f.admittedJob, subject, '93165-9', SAFE.resourceUuid)).rejects.toThrow(/assigned responder/u);
 taskStatus = 'completed';
 await expect(resolved?.isCurrent()).resolves.toBe(false);
 await expect(authorize(f.admittedJob, subject, '93165-9', incidentId)).rejects.toThrow(/assigned responder/u);
});
it('requires the current Gateway publishing grant and rejects requester substitution and revoked grants', async () => {
 const f = await ready();
 const publisherPlan = buildOrganizationControllerWorkflowAssignment({
   networkKind: 'test-network',
   controller: {authorityKind: 'organization-controller', organizationReference: f.organizationReference, accountId: SAFE.resourceUuid},
   member: {accountId: SAFE.resourceUuid, practitionerRoleReference: f.memberReference, role: f.role},
   groupKind: OrganizationWorkflowGroupKinds.PublicCommunicationRequestPublishing,
   groupReference: `Group/${SAFE.demoOrganizationUuids.publicHealth}`,
   capabilities: [OrganizationWorkflowCapabilities.CommunicationRequestCreate],
   assignedAt: new Date().toISOString(),
 });
 const jurisdiction = 'ES-MD';
 const facilityId = SAFE.demoOrganizationUuids.healthCare;
 const serviceId = SAFE.organizationScopedResources.serviceUuid;
 const serviceType = BloodDonationServiceType.Plasma;
 const put = (section: string, id: string, content: Record<string, unknown>) =>
   f.repository.put(f.vaultId, [{id, status: 'active', sequence: 0, content}], section);
 const directoryResource = (resourceType: 'Place' | 'Service', id: string, claims: Record<string, string[]>) =>
   ({resource: {resourceType, id, meta: {claims}}});
 await put('places', facilityId, directoryResource('Place', facilityId, {
   [Place.ownerIdentifier]: [String(f.admittedJob.content?.aud)], [Place.addressRegion]: [jurisdiction],
 }));
 await put('services', serviceId, directoryResource('Service', serviceId, {
   [CatalogService.providerIdentifier]: [SAFE.tenantId], [CatalogService.placeIdentifier]: [facilityId], [CatalogService.serviceType]: [serviceType],
 }));
 await put('healthcare-services', serviceId, {claims: {
   [HealthcareServiceClaim.Active]: ['true'], [HealthcareServiceClaim.Organization]: [f.organizationReference],
   [HealthcareServiceClaim.Location]: [`Location/${facilityId}`], [HealthcareServiceClaim.ServiceType]: [serviceType],
 }});

 const datasetName = humanDonationNotificationTopics(jurisdiction).find(topic => topic.label === 'Plasma')!.datasetName;
 const notificationId = SAFE.resourceUuid;
 const claims = publicAlertFormDataToCommunicationRequestFlatClaims({
   datasetName, subject: 'Plasma appointments available', bodyMarkdown: 'See the published service calendar.',
   priority: 'routine', validUntil: new Date(Date.now() + 86_400_000).toISOString(), attachments: [],
 }, {
   identifier: `urn:uuid:${notificationId}`, status: 'active', intent: 'order',
   subjectGroupReference: `Group/${publisherPlan.group.resource.id}`,
   requesterPractitionerRoleReference: f.memberReference,
   recipientTopicEndpointReference: `Endpoint/${serviceId}`,
   informationProviderReference: f.organizationReference, authoredOn: new Date().toISOString(),
   payloadDocumentReference: `DocumentReference/${SAFE.wearableUuid}`,
 });
 const manager = new CareCoordinationManager({
   resourceType: 'CommunicationRequest', repository: f.repository, kms: f.kms, tenantManager: f.tenants,
   authorizePublicPublisher: job => requirePublicNotificationPublisher({job, vaultRepository: f.repository, kmsService: f.kms, tenantManager: f.tenants}),
 });
 const endpoint = 'https://receiver.example.invalid/publication-events';
 const serviceDid = 'did:web:receiver.example.invalid:bff';
 const source = {serviceDid:'did:web:gateway.example.invalid',endpoint:'https://gateway.example.invalid/api/public-notifications/search'};
 const signingKeys = generateKeyPairSync('ec',{namedCurve:'P-256'});
 const publicJwk = {...signingKeys.publicKey.export({format:'jwk'}),kid:'verified-host',alg:'ES256',use:'sig'};
 const signer = createIcaPublicationSourceSigner({
   PUBLICATION_ICA_SERVICE_LOOKUP_URL:'https://ica.example.invalid/publication-services/resolve',
   PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN:'synthetic-ica-token',
 }, 'local-network', source, {
   getPublicVerificationKey:async () => publicJwk as any,
   createDetachedJwsForBytes:async bytes => {
     const header = Buffer.from(JSON.stringify({alg:'ES256',kid:publicJwk.kid,b64:false,crit:['b64']})).toString('base64url');
     const proof = sign('sha256',Buffer.concat([Buffer.from(header + '.'),bytes]),
       {key:signingKeys.privateKey,dsaEncoding:'ieee-p1363'});
     return header + '..' + proof.toString('base64url');
   },
 }, async (_url, init) => Response.json({
   ...JSON.parse(String(init?.body)),origin:'https://gateway.example.invalid',endpoint:source.endpoint,
   credentialReference:'urn:example:source-admission',verifiedUntil:'2099-01-01T00:00:00.000Z',
   signingKeys:[{id:source.serviceDid + '#verified-host',thumbprint:computeRfc7638JwkThumbprint(publicJwk),publicJwk}],
 }))!;
 const deliveries: RequestInit[] = [];
 const subscriptionManager = new SubscriptionManager({
   vaultRepository:f.repository, kmsService:f.kms, tenantsCacheManager:f.tenants,
   authorizePublicationReceiver:async receiver => receiver.endpoint === endpoint && receiver.serviceDid === serviceDid,
   publicationSigning:{signer,readPublication:createPublicNoticeEventReader(f.repository,f.kms,f.tenants)},
   fetchFn:async (_url, init) => {
     deliveries.push(init!);
     return {ok:true,status:202};
   },
 });
 const topic = 'https://publisher.example.invalid/SubscriptionTopic/donation';
 const filterParameter = PublicAlertOperationalClaim.DatasetName;
 const subscribe = async (resource: {resourceType: string; [field: string]: unknown}) => {
   const reply = await subscriptionManager.process({
     ...f.admittedJob, section:'entity', format:'org.hl7.fhir.r5', resourceType:resource.resourceType, action:'_batch',
     content:{...f.admittedJob.content!,body:{entry:[{resource}]}},
   });
   expect((reply.body as any).data[0].response.status).toBe('201');
 };
 await subscribe({
   resourceType:'SubscriptionTopic',id:'donation-events',url:topic,status:'active',
   resourceTrigger:[{resource:'CommunicationRequest'}],
   canFilterBy:[{resource:'CommunicationRequest',filterParameter,comparator:['eq']}],
 });
 await subscribe({
   resourceType:'Subscription',id:'donation-receiver',topic,status:'requested',endpoint,content:'id-only',contentType:'application/vnd.api+json',
   filterBy:[{resourceType:'CommunicationRequest',filterParameter,comparator:'eq',value:datasetName}],
   channelType:{code:'rest-hook'},
   extension:[{url:'urn:antifraud:subscription:receiver-service:v1',valueReference:{reference:serviceDid}}],
 });
 expect(deliveries).toHaveLength(1);

 const publish = async (entryClaims: Record<string, string | undefined> = claims,
   request: {method: string; url: string; ifMatch?: string} = {method: 'POST', url: `CommunicationRequest/${notificationId}`}) => {
   const body = {data: [{request, resource: {resourceType: 'CommunicationRequest', id: notificationId, meta: {claims: entryClaims}}}]};
   const job: JobRequest = {
     ...f.admittedJob, section: 'organization', format: 'org.hl7.fhir.r5', resourceType: 'CommunicationRequest', action: '_batch',
     content: {...f.admittedJob.content!, body},
   };
   const reply = await manager.process(job);
   await subscriptionManager.captureEvents(job, reply);
   return (reply.body as any).data[0].response;
 };
 expect((await publish()).status).toBe('403');
 expect(await f.repository.get(f.vaultId, notificationId, 'care-communication-requests')).toBeUndefined();
 const markdownManager = new CareCoordinationManager({
   resourceType:'DocumentReference', repository:f.repository, kms:f.kms, tenantManager:f.tenants,
 });
 const document = {resourceType:'DocumentReference',id:SAFE.wearableUuid,meta:{claims:{
   [DocumentReferenceClaim.Identifier]:`urn:uuid:${SAFE.wearableUuid}`,
   [DocumentReferenceClaim.Subject]:claims[CommunicationRequestClaim.Subject],
   [DocumentReferenceClaim.Author]:f.memberReference,
   [DocumentReferenceClaim.ContentType]:'text/markdown',
   [DocumentReferenceClaim.ContentData]:'SGVsbG8=',
   [DocumentReferenceClaim.ContentHash]:'185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969',
 }}};
 const payloadReceipt = await markdownManager.process({
   ...f.admittedJob, section:'organization', format:'org.hl7.fhir.r5', resourceType:'DocumentReference', action:'_batch',
   content:{...f.admittedJob.content!,body:{data:[{request:{method:'POST'},resource:document}]}},
 });
 expect((payloadReceipt.body as any).data[0].response.status).toBe('201');
 const history = () => f.repository.listContainersInSection<any>(f.vaultId, 'public-notice-revisions');
 expect(await history()).toEqual([]);
 expect(((await f.assign(publisherPlan)).body as any).data[0].response.status).toBe('201');
 expect((await publish({...claims, [CommunicationRequestClaim.Requester]: `PractitionerRole/${SAFE.wearableUuid}`})).status).toBe('403');
 expect(deliveries).toHaveLength(1);
 const created = await publish();
 expect(created.status).toBe('201');
 expect((await publish()).status).toBe('200');
 expect(deliveries).toHaveLength(2);
 expect((await publish({...claims, [CommunicationRequestClaim.Status]: 'revoked'}, {
   method: 'PUT', url: `CommunicationRequest/${notificationId}`, ifMatch: created.etag,
 })).status).toBe('200');
 expect(deliveries).toHaveLength(3);
 const trust = {
   issuer:source.serviceDid, audience:serviceDid, subscription:'donation-receiver', network:'local-network' as const,
   jurisdiction, sector:String(f.admittedJob.sector), topic:datasetName,
   publisher:(await f.tenants.getTenantDid(f.vaultId))!, organization:(await f.tenants.getOrganizationIdentifierUrn(f.vaultId))!,
   key:publicJwk as any, now:Date.now(), maxAgeMs:5000,
 };
 const verified = await Promise.all(deliveries.slice(1).map(input => verifyInstitutionalPublicationEvent(
   Buffer.from(String(input.body)),new Headers(input.headers).get('x-publication-signature')!,trust)));
 expect(verified.map(item => [item.action,item.publicationId])).toEqual([['publish',notificationId],['withdraw',notificationId]]);
 expect(verified[0].version).toMatch(/^\d+$/u);
 expect(verified[1].version).not.toBe(verified[0].version);
 const outbox = await f.repository.listContainersInSection<any>(f.vaultId, getEnvSectionId('fhir-r5-subscription-notifications'));
 const signals = await Promise.all(outbox.map(row => f.kms.unprotectConfidentialData<any>(row, f.vaultId)));
 expect(signals.map(signal => signal.publicationCommit.action).sort()).toEqual(['publish','withdraw']);
 expect(new Set(signals.map(signal => signal.publicationCommit.versionId)).size).toBe(2);
 const archived = (await history()).sort((first, second) => first.sequence - second.sequence);
 expect(archived.map(record => record.id)).toEqual([`${notificationId}.0`, `${notificationId}.1`]);
 const contents = await Promise.all(archived.map(record => f.kms.unprotectConfidentialData<{claims: Record<string, string[]>}>(record, f.vaultId)));
 expect(contents.map(entry => entry.claims[CommunicationRequestClaim.Status])).toEqual([['active'], ['revoked']]);
 expect(contents.map(entry => entry.claims[CommunicationRequestClaim.Requester])).toEqual([[f.memberReference], [f.memberReference]]);

 const readHistory = () => manager.process({
   ...f.admittedJob, section: 'organization', format: 'org.hl7.fhir.r5', resourceType: 'CommunicationRequest', action: '_search',
   content: {...f.admittedJob.content!, body: {
     publicNoticeHistory: {},
     data: [{resource: {resourceType: 'CommunicationRequest', id: notificationId, meta: {claims: {
       [PublicAlertOperationalClaim.DatasetName]: datasetName, [CommunicationRequestClaim.Requester]: f.memberReference,
     }}}}],
   }},
 });
 const page = (await readHistory()).body as any;
 expect(page.data.map((row: any) => row.resource.meta.claims[CommunicationRequestClaim.Status])).toEqual([['revoked'], ['active']]);
 expect(page.data.map((row: any) => row.meta.publicNoticeRevision.sequence)).toEqual([1, 0]);

 const consent = publisherPlan.authorization;
 const inactive = {
   ...consent, request: {method: 'PUT', url: `Consent/${consent.resource.id}`},
   resource: {...consent.resource, meta: {claims: {...consent.resource.meta.claims, [ClaimConsent.status]: ConsentStatuses.Inactive}}},
 };
 expect(((await f.consents.process(f.workflowJob('Consent', [inactive]))).body as any).data[0].response.status).toBe('200');
 expect((await publish()).status).toBe('403');
 const withoutDataset = {...claims};
 delete withoutDataset[PublicAlertOperationalClaim.DatasetName];
 const illicitUpdate = {method: 'PUT', url: `CommunicationRequest/${notificationId}`, ifMatch: created.etag};
 expect((await publish(withoutDataset, illicitUpdate)).status).toBe('403');
 const stored = await f.repository.get(f.vaultId, notificationId, 'care-communication-requests');
 expect(stored).toMatchObject({content: {claims: {[PublicAlertOperationalClaim.DatasetName]: [datasetName]}}});
});

it('actual phone writer and explicit governed workflow grant authorize subject registration',async()=>{
 const f=await ready(),value=f.plan(SAFE.demoOrganizationUuids.publicHealth,true);
 expect(((await f.assign(value)).body as any).data[0].response.status).toBe('201');
 await expect(f.admission()).resolves.toEqual({sector:'health-care',professionalCreator:f.expectedProfessionalCreator});
});
it('full inactive PUT preserves an independent group grant until that grant is separately revoked',async()=>{
 const f=await ready(),first=f.plan(SAFE.demoOrganizationUuids.publicHealth,true),second=f.plan(SAFE.demoOrganizationUuids.healthCare,true);
 expect(((await f.assign(first)).body as any).data[0].response.status).toBe('201');
 expect(((await f.assign(second)).body as any).data[0].response.status).toBe('201');
 const before=await f.repository.getContainersInSection<any>(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION);expect(before).toHaveLength(2);
 const inactive={...first.authorization,request:{method:'PUT',url:`Consent/${first.authorization.resource.id}`},resource:{...first.authorization.resource,meta:{claims:{...first.authorization.resource.meta.claims,[ClaimConsent.status]:ConsentStatuses.Inactive}}}};
 const revoked=await f.consents.process(f.workflowJob('Consent',[inactive]));expect((revoked.body as any).data[0].response.status).toBe('200');
 const rows=await f.repository.getContainersInSection<any>(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION);expect(rows).toHaveLength(2);
 const stored=(id:string)=>rows.find(row=>row.id===id)?.content.claims;
 expect(stored(first.authorization.resource.id)[ClaimConsent.status]).toEqual([ConsentStatuses.Inactive]);
 expect(stored(second.authorization.resource.id)[ClaimConsent.status]).toEqual([ConsentStatuses.Active]);
 await expect(f.admission()).resolves.toEqual({sector:'health-care',professionalCreator:f.expectedProfessionalCreator});
 const secondInactive={...second.authorization,request:{method:'PUT',url:`Consent/${second.authorization.resource.id}`},resource:{...second.authorization.resource,meta:{claims:{...second.authorization.resource.meta.claims,[ClaimConsent.status]:ConsentStatuses.Inactive}}}};
 expect(((await f.consents.process(f.workflowJob('Consent',[secondInactive]))).body as any).data[0].response.status).toBe('200');
 await expect(f.admission()).rejects.toThrow('verified controller or an authorized licensed professional');
});
it('matching controller DID with a foreign verified bearer cannot create workflow authority',async()=>{
 const f=await ready(),value=f.plan(SAFE.demoOrganizationUuids.publicHealth,true);
 await f.groups.process(f.workflowJob('Group',[value.group]));await f.groups.process(f.workflowJob('Group',[value.membership]));
 const request=f.workflowJob('Consent',[value.authorization]);
 if(!request.content?.meta?.bearer?.jwt)throw new Error('fixture_verified_bearer_missing');
 request.content.meta.bearer.jwt.payload={sub:'foreign-verified-account',phone_number:SAFE.secondContactPhoneE164};
 await expect(f.consents.process(request)).rejects.toThrow('authenticated current tenant controller');
 expect(await f.repository.getContainersInSection(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION)).toHaveLength(0);
});
it('an employee cannot self-grant and ordinary patient Consent still requires its evidence attachment',async()=>{
 const f=await ready(),value=f.plan(SAFE.demoOrganizationUuids.publicHealth,true);
 await f.groups.process(f.workflowJob('Group',[value.group]));await f.groups.process(f.workflowJob('Group',[value.membership]));
 await expect(f.consents.process(f.workflowJob('Consent',[value.authorization],f.employeeDid))).rejects.toThrow('current tenant controller');
 const ordinary=new ConsentManager({vaultRepository:f.repository,tenantsCacheManager:f.tenants});
 const base=f.workflowJob('Consent',[{resource:{resourceType:'Consent',id:SAFE.resourceUuid,meta:{claims:{[ClaimConsent.status]:ConsentStatuses.Active,[ClaimConsent.decision]:ConsentDecisions.Permit,[ClaimConsent.subject]:SAFE.resourceUuid,[ClaimConsent.identifier]:`urn:uuid:${SAFE.resourceUuid}`,[ClaimConsent.date]:new Date().toISOString(),[ClaimConsent.purpose]:HealthcareConsentPurposes.Operations,[ClaimConsent.action]:'read',[ClaimConsent.actorRole]:HealthcareActorRoles.Dentist,[ClaimConsent.actorIdentifier]:f.memberReference}}},request:{method:'POST',url:'Consent'}}]);
 const denied=await ordinary.process({...base,section:'individual',format:'org.hl7.fhir.api'});
 expect((denied.body as any).data[0].response.status).toBe('400');
 expect((denied.body as any).data[0].response.outcome.issue[0].diagnostics).toContain('attachment');
});

it('full PUT cannot replace stored targets, scope or provenance while claiming revocation',async()=>{
 const f=await ready(),value=f.plan(SAFE.demoOrganizationUuids.publicHealth,true);
 expect(((await f.assign(value)).body as any).data[0].response.status).toBe('201');
 const before=await f.repository.getContainersInSection<any>(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION);
 for(const change of [{[ClaimConsent.actorRole]:HealthcareActorRoles.MedicalDoctors},{[ClaimConsent.sourceReference]:`Group/${SAFE.demoOrganizationUuids.healthCare}`},{[ClaimConsent.action]:OrganizationWorkflowCapabilities.CompositionCuds},{[ClaimConsent.date]:new Date(Date.now()+1000).toISOString()}]){
  const changed={...value.authorization,request:{method:'PUT',url:`Consent/${value.authorization.resource.id}`},resource:{...value.authorization.resource,meta:{claims:{...value.authorization.resource.meta.claims,...change,[ClaimConsent.status]:ConsentStatuses.Inactive}}}};
  const result=await f.consents.process(f.workflowJob('Consent',[changed]));
  expect((result.body as any).data[0].response.status).toBe('400');
  expect(await f.repository.getContainersInSection(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION)).toEqual(before);
 }
});
it('the current controller may revoke the exact stale grant and legacy status-only PATCH remains supported',async()=>{
 const f=await ready(),value=f.plan(SAFE.demoOrganizationUuids.publicHealth,true);
 expect(((await f.assign(value)).body as any).data[0].response.status).toBe('201');
 const removed=await f.groups.process(f.workflowJob('Group',[{...value.membership,request:{method:'DELETE',url:value.groupReference}}]));
 expect((removed.body as any).data[0].response.status).toBe('204');
 expect(await f.repository.get(f.vaultId,buildGroupMemberProjectionId(SAFE.demoOrganizationUuids.publicHealth,f.memberReference),buildGroupMemberSectionId(SAFE.demoOrganizationUuids.publicHealth))).toBeUndefined();
 const inactive={...value.authorization,request:{method:'PUT',url:`Consent/${value.authorization.resource.id}`},resource:{...value.authorization.resource,meta:{claims:{...value.authorization.resource.meta.claims,[ClaimConsent.status]:ConsentStatuses.Inactive}}}};
 expect(((await f.consents.process(f.workflowJob('Consent',[inactive]))).body as any).data[0].response.status).toBe('200');
 const before=await f.repository.getContainersInSection(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION);
 expect(((await f.consents.process(f.workflowJob('Consent',[inactive]))).body as any).data[0].response.status).toBe('200');
 expect(await f.repository.getContainersInSection(f.vaultId,ORGANIZATION_WORKFLOW_CONSENT_SECTION)).toEqual(before);
 const patch={request:{method:'PATCH',url:`Consent/${value.authorization.resource.id}`},resource:{resourceType:'Consent',id:value.authorization.resource.id,meta:{claims:{[ClaimConsent.status]:ConsentStatuses.Inactive}}}};
 expect(((await f.consents.process(f.workflowJob('Consent',[patch]))).body as any).data[0].response.status).toBe('200');
});

it('enforces current calendar viewing authority separately from appointment decisions', async () => {
 const f = await ready();
 f.tenants.isTenantOperational.mockResolvedValue(true);
 const job = {...f.admittedJob, section: 'organization', format: 'org.hl7.fhir.api', resourceType: 'Appointment', action: '_search'};
 const authority = {vaultRepository: f.repository, kmsService: f.kms, tenantManager: f.tenants};
 const manager = new SchedulingManager({
   resourceType: 'Appointment', repository: f.repository, kms: f.kms, tenantManager: f.tenants,
   authorizeOrganizationAppointmentSearch: job => requireAppointmentCalendarSearchAuthority({...authority, job}),
 });
 await expect(manager.process(job)).rejects.toThrow(/appointment calendar authority/i);
 const plan = buildOrganizationControllerWorkflowAssignment({
   networkKind: 'test-network',
   controller: {authorityKind: 'organization-controller', organizationReference: f.organizationReference, accountId: SAFE.resourceUuid},
   member: {accountId: SAFE.resourceUuid, practitionerRoleReference: f.memberReference, role: f.role},
   groupKind: OrganizationWorkflowGroupKinds.AppointmentViewing,
   groupReference: `Group/${SAFE.demoOrganizationUuids.healthCare}`,
   capabilities: [OrganizationWorkflowCapabilities.AppointmentReadSearch],
   assignedAt: new Date().toISOString(),
 });
 expect(((await f.assign(plan)).body as any).data[0].response.status).toBe('201');
 expect((await manager.process(job)).body).toMatchObject({type: 'searchset', data: []});
 await expect(requireAppointmentCentreReplyAuthority({...authority, job: {...job, action: '_respond'}}))
   .rejects.toThrow(/scheduling authority/i);
 const id = plan.authorization.resource.id!;
 const revoked = await f.consents.process(f.workflowJob('Consent', [{
   request: {method: 'PATCH', url: `Consent/${id}`},
   resource: {resourceType: 'Consent', id, meta: {claims: {[ClaimConsent.status]: ConsentStatuses.Inactive}}},
 }]));
 expect((revoked.body as any).data[0].response.status).toBe('200');
 await expect(manager.process(job)).rejects.toThrow(/appointment calendar authority/i);
 const scheduler = f.plan(SAFE.demoOrganizationUuids.publicHealth, false, true);
 expect(((await f.assign(scheduler)).body as any).data[0].response.status).toBe('201');
 expect((await manager.process(job)).body).toMatchObject({type: 'searchset', data: []});
});

it('binds an appointment offer to current organization scheduling authority and a registered recipient',async()=>{
 const f=await ready();
 const job={...f.admittedJob,section:'organization',format:'org.hl7.fhir.api',resourceType:'Appointment',action:'_reserve'};
 const centreDid=String(f.admittedJob.content!.aud);
 const recipient={providerDid:centreDid,locator:`${centreDid}:card`};
 const resolver=jest.fn(async()=>({kind:'person' as const,reference:`${SAFE.didWeb}:individual`}));
 const serviceReference=`HealthcareService/${SAFE.resourceUuid}`;
 f.tenants.isTenantOperational.mockResolvedValue(true);
 f.tenants.findTenantVaultIdByDid=jest.fn(async did=>did===recipient.providerDid?f.vaultId:undefined);
 f.tenants.getTenantDid.mockImplementation(async id=>id===f.vaultId?String(f.admittedJob.content!.aud):undefined);
 const authorize=()=>requireAppointmentSchedulingAuthority({
  job,recipient,serviceReference,vaultRepository:f.repository,kmsService:f.kms,tenantManager:f.tenants,resolveSubject:resolver,
 });
 const unrelated=f.plan(SAFE.demoOrganizationUuids.healthCare);
 expect(((await f.assign(unrelated)).body as any).data[0].response.status).toBe('201');
 await expect(authorize()).rejects.toThrow(/scheduling authority/i);
 expect(resolver).not.toHaveBeenCalled();
 const grant=f.plan(SAFE.demoOrganizationUuids.publicHealth,false,true);
 expect(((await f.assign(grant)).body as any).data[0].response.status).toBe('201');

 await expect(authorize()).resolves.toEqual({
  vaultId:f.vaultId,organizationReference:f.organizationReference,serviceReference,
  subjectReference:`${SAFE.didWeb}:individual`,requestedBy:'centre',recipientVaultId:f.vaultId,publication:{issuerDid:centreDid,jurisdiction:'ES-MD'},
 });
 const {authenticatedTransport:_unverified,...unsignedJob}=job;
 await expect(requireAppointmentSchedulingAuthority({
  job:unsignedJob,recipient,serviceReference,vaultRepository:f.repository,kmsService:f.kms,
  tenantManager:f.tenants,resolveSubject:resolver,
 })).rejects.toThrow(/scheduling authority/i);
 const consentId=(grant.authorization.resource as {id:string}).id;
 await f.repository.delete(f.vaultId,consentId,ORGANIZATION_WORKFLOW_CONSENT_SECTION);
 await expect(authorize()).rejects.toThrow(/scheduling authority/i);
});

it('holds a published slot from a current scheduling job and the registry’s canonical recipient', async()=>{
 const f=await ready();
 f.tenants.isTenantOperational.mockResolvedValue(true);
 const issuerDid=String(f.admittedJob.content!.aud);
 f.tenants.findTenantVaultIdByDid=jest.fn(async did=>did===issuerDid?f.vaultId:undefined);
 const plan=f.plan(SAFE.demoOrganizationUuids.publicHealth,false,true);
 expect(((await f.assign(plan)).body as any).data[0].response.status).toBe('201');

 const subjectId=SAFE.demoOrganizationUuids.healthCare;
 const registeredSubject=buildIndividualDidWeb({providerDidWeb:issuerDid,secureIdTypeIndividual:SecureIdTypesIndividual.Uuid,
   secureIdValueIndividual:buildSecureIdValueIndividual({secureIdTypeIndividual:SecureIdTypesIndividual.Uuid,privateIdValueIndividual:subjectId})});
 f.kms.unprotectConfidentialData.mockImplementation(async document=>document.content??document.jwe?.payload);
 await f.repository.put(f.vaultId,[{id:subjectId,status:'active',sequence:1,jwe:{payload:{
   claims:{[GatewayClaim.OrganizationDid]:registeredSubject},
 }}}],getEnvSectionId('individual'));
 const resolver=createPatientDeviceAssociationSubjectResolver({repository:f.repository,kms:f.kms,
   resolveProvider:async vaultId=>vaultId===f.vaultId?{collection:f.vaultId,issuer:issuerDid}:undefined});
 const resolveSubject=async (input:Parameters<typeof resolver>[0])=>(await resolver({...input,allowPrintedCard:true}))?.target;

 const locationReference='Location/donation-room',serviceReference='HealthcareService/plasma',
   scheduleReference='Schedule/plasma-calendar',slotReference='Slot/collection-hour';
 const put=async(section:string,id:string,content:Record<string,unknown>)=>
   f.repository.put(f.vaultId,[{id,status:'active',sequence:1,content}],section);
 await put('healthcare-services','plasma',{claims:{
   'HealthcareService.identifier':['plasma'],'HealthcareService.active':['true'],'HealthcareService.appointment-required':['true'],
   'HealthcareService.organization':[f.organizationReference],'HealthcareService.location':[locationReference],'HealthcareService.service-type':['plasma'],
 }});
 await put('locations','donation-room',{claims:{'Location.identifier':['donation-room'],
   'Location.status':['active'],'Location.organization':[f.organizationReference]}});
 await put('schedules','plasma-calendar',{claims:{'Schedule.identifier':['plasma-calendar'],'Schedule.active':['true'],
   'Schedule.actor':[serviceReference,locationReference]}});
 const start=Date.now()+86_400_000;
 await put('slots','collection-hour',{claims:{'Slot.identifier':['collection-hour'],'Slot.status':['free'],'Slot.schedule':[scheduleReference],
   'Slot.start':[new Date(start).toISOString()],'Slot.end':[new Date(start+3_600_000).toISOString()]}});
 await put('places','donation-room',{resource:{resourceType:'Place',id:'donation-room',meta:{claims:{
   [Place.identifier]:['donation-room'],[Place.ownerIdentifier]:[issuerDid],[Place.addressRegion]:['ES-MD'],
 }}}});
 await put('services','plasma',{resource:{resourceType:'Service',id:'plasma',meta:{claims:{
   [CatalogService.identifier]:['plasma'],[CatalogService.providerIdentifier]:[f.organizationReference.slice('Organization/'.length)],
   [CatalogService.placeIdentifier]:['donation-room'],[CatalogService.serviceType]:['plasma'],
 }}}});

 const reservations=new SchedulingAppointmentReservation(f.repository,f.kms,f.tenants);
 await put('places','private-room',{resource:{resourceType:'Place',id:'private-room',meta:{claims:{
   [Place.identifier]:['private-room'],[Place.ownerIdentifier]:[issuerDid],[Place.addressRegion]:['ES-MD'],
 }}}});
 const directory=new DirectoryManager({resourceType:'Place',repository:f.repository,kms:f.kms,tenantManager:{
   ...f.tenants,tenantExists:async vaultId=>vaultId===f.vaultId,getTenant:async()=>({didDocument:{controller:[SAFE.didWeb]}}),
 },
   readPublishedAppointmentDirectory: async job=>{
     const authority=await requirePublishedAppointmentDirectoryAuthority({job,vaultRepository:f.repository,kmsService:f.kms,tenantManager:f.tenants});
     return (await reservations.listPublishedBookingDirectory(authority,{offerCatalogOnly:true})).flatMap(({resource})=>
       resource.resourceType==='Place'?[resource]:[]);
   }});
 const query={...f.admittedJob,section:'organization',format:'org.schema',resourceType:'Place',action:'_search',
   content:{...f.admittedJob.content!,body:{data:[{resource:{resourceType:'Place',id:'search',meta:{claims:{}}}}]}}};
 expect((await directory.process(query)).body).toMatchObject({data:[{resource:{id:'donation-room',resourceType:'Place'}}]});
 const {authenticatedTransport:_unverifiedDirectory,...unsignedDirectory}=query as typeof query & {authenticatedTransport?:unknown};
 await expect(directory.process(unsignedDirectory)).rejects.toThrow(/scheduling authority/i);
 await expect(directory.process({...query,action:'_batch'})).rejects.toThrow(/controller/i);

 const manager=new SchedulingManager({resourceType:'Appointment',repository:f.repository,kms:f.kms,tenantManager:f.tenants,
   appointmentReplies:{reservations,authorize:async()=>{throw new Error('recipient route required')},
     authorizeCentre:job=>requireAppointmentCentreReplyAuthority({job,vaultRepository:f.repository,kmsService:f.kms,tenantManager:f.tenants})},
   appointmentOffers:{reservations,authorize:(job,request)=>requireAppointmentSchedulingAuthority({job,recipient:request.recipient,
     serviceReference:request.serviceReference,resolveSubject,vaultRepository:f.repository,kmsService:f.kms,tenantManager:f.tenants})}});
 const body={appointmentId:'offer-one',locationReference,serviceReference,scheduleReference,slotReference,
   recipient:{providerDid:issuerDid,locator:registeredSubject}};
 const job={...f.admittedJob,section:'organization',format:'org.hl7.fhir.api',resourceType:'Appointment',action:'_reserve',
   content:{...f.admittedJob.content!,body}};
 await expect(manager.process({...job,content:{...job.content,body:{...body,subjectReference:registeredSubject}}}))
   .rejects.toThrow(/invalid appointment reservation selection/i);
 const offered=await manager.process(job);
 expect(offered.body).toMatchObject({data:[{meta:{revision:1},resource:{id:body.appointmentId,meta:{claims:{
   'Appointment.subject':[registeredSubject],'Appointment.status':['pending'],'Appointment.slot':[slotReference],
 }}}}]});
 const replay=await manager.process(job);
 expect(replay.body).toEqual(offered.body);
 const withdraw={...job,action:'_respond',content:{...job.content,body:{
   appointmentId:body.appointmentId,slotReference,expectedRevision:1,response:'cancelled',
 }}};
 const {authenticatedTransport:_unverified,...unsignedWithdrawal}=withdraw;
 await expect(manager.process(unsignedWithdrawal)).rejects.toThrow(/scheduling authority/i);
 const cancelled=await manager.process(withdraw);
 expect(cancelled.body).toMatchObject({data:[{meta:{revision:2},resource:{id:body.appointmentId,meta:{claims:{
   'Appointment.status':['cancelled'],
 }}}}]});
 const slot=await f.repository.get(f.vaultId,'collection-hour','slots');
 expect((await f.kms.unprotectConfidentialData(slot as any,f.vaultId)) as any).toMatchObject({claims:{'Slot.status':['free']}});

 const requested=await reservations.reserve({appointmentId:'donor-request',locationReference,scheduleReference,slotReference},
   async()=>({vaultId:f.vaultId,organizationReference:f.organizationReference,serviceReference,
     subjectReference:registeredSubject,requestedBy:'subject'}));
 const decision=(response:string,expectedRevision:number)=>({...withdraw,content:{...withdraw.content,body:{
   appointmentId:'donor-request',slotReference,expectedRevision,response,
 }}});
 const booked=await manager.process(decision('accepted',requested.revision));
 expect(booked.body).toMatchObject({data:[{meta:{revision:2},resource:{meta:{claims:{'Appointment.status':['booked']}}}}]});
 const arrived=await manager.process(decision('arrived',2));
 expect(arrived.body).toMatchObject({data:[{meta:{revision:3},resource:{meta:{claims:{'Appointment.status':['arrived']}}}}]});
 const fulfilled=await manager.process(decision('fulfilled',3));
 expect(fulfilled.body).toMatchObject({data:[{meta:{revision:4},resource:{meta:{claims:{'Appointment.status':['fulfilled']}}}}]});
 const retainedSlot=await f.repository.get(f.vaultId,'collection-hour','slots');
 expect((await f.kms.unprotectConfidentialData(retainedSlot as any,f.vaultId)) as any).toMatchObject({claims:{'Slot.status':['busy']}});


});

it('publishes a private organization notice and excludes unregistered callers, broad searches and removed group members', async () => {
 const f = await ready(HealthcareActorRoles.Dentist, 'health-care');
 const publisherPlan = buildOrganizationControllerWorkflowAssignment({
   networkKind:'test-network',
   controller:{authorityKind:'organization-controller', organizationReference:f.organizationReference, accountId:SAFE.resourceUuid},
   member:{accountId:SAFE.resourceUuid, practitionerRoleReference:f.memberReference, role:f.role},
   groupKind:OrganizationWorkflowGroupKinds.PublicCommunicationRequestPublishing,
   groupReference:`Group/${SAFE.demoOrganizationUuids.healthCare}`,
   capabilities:[OrganizationWorkflowCapabilities.CommunicationRequestCreate],
   assignedAt:new Date().toISOString(),
 });
 const operations = new OrganizationPublicationOperations({
   vaultRepository:f.repository, kmsService:f.kms, tenantManager:f.tenants,
 });
 const manager = new CareCoordinationManager({
   resourceType:'CommunicationRequest', repository:f.repository, kms:f.kms, tenantManager:f.tenants,
   organizationPublications:operations,
 });
 const run = (action:string, body:unknown,
   source:JobRequest & Partial<Pick<typeof f.admittedJob, 'authenticatedTransport'>> = f.admittedJob) => manager.process({
   ...source, section:'organization', format:'org.hl7.fhir.r5', resourceType:'CommunicationRequest', action,
   content:{...source.content!, body},
 });
 const groupId = publisherPlan.group.resource.id;
 const publishedAt = new Date().toISOString();
 const draft = {
   id:SAFE.resourceUuid, version:'notice-one', action:'publish' as const,
   publisher:f.admittedJob.content!.aud!, organization:(await f.tenants.getOrganizationIdentifierUrn(f.vaultId))!,
   jurisdiction:'ES-MD', sector:'health-care', topic:'collection-staff-briefing',
   actor:f.memberReference, title:'Collection staff briefing', text:'Please review the rota.',
   publishedAt, changedAt:publishedAt, expiresAt:new Date(Date.now()+3_600_000).toISOString(),
   audience:{type:'organization' as const, recipients:[`Group/${groupId}`]},
 };
 const write = () => run('_batch', {organizationPublication:{document:buildInstitutionalPublication(draft)}});
 const request = {organizationPublication:{id:draft.id}};
 const scopeRequest = {organizationPublication:{scope:true}};
 expect((await run('_search', scopeRequest)).body).toEqual({organizationPublication:{
   scope:{publisher:draft.publisher, organization:draft.organization, jurisdiction:draft.jurisdiction, sector:draft.sector},
 }});
 await expect(write()).rejects.toMatchObject({status:'403'});
 expect(((await f.assign(publisherPlan)).body as any).data[0].response.status).toBe('201');
 expect((await write()).body).toEqual({organizationPublication:{id:draft.id, version:draft.version, status:'created'}});
 expect((await run('_search', request)).body).toEqual({
   organizationPublication:{document:buildInstitutionalPublication(draft)},
 });
 const withoutRegistration = {...f.admittedJob, authenticatedTransport:undefined};
 await expect(run('_search', scopeRequest, withoutRegistration)).rejects.toMatchObject({status:'403'});
 await expect(run('_search', request, withoutRegistration)).rejects.toMatchObject({status:'403'});
 const broad = await run('_search', {data:[{resource:{resourceType:'CommunicationRequest',id:'search',meta:{claims:{}}}}]});
 expect((broad.body as any).data).toEqual([]);
 await expect(run('_search', {...request,data:[]})).rejects.toMatchObject({status:'400'});
 await f.repository.delete(f.vaultId, buildGroupMemberProjectionId(groupId, f.memberReference), buildGroupMemberSectionId(groupId));
 await expect(run('_search', request)).rejects.toMatchObject({status:'404'});
});
