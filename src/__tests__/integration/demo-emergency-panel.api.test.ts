// Flow contract: only the configured Personal Demo service can submit a current synthetic card's coded Communication; revisions persist per panel and workspace generation.
import express from 'express';
import request from 'supertest';
import { randomBytes, randomUUID } from 'node:crypto';
import { ConditionClaim, FhirCodeSystems } from 'fhir-data-utils-ts';
import { CryptographyService } from 'antifraud-data-utils-ts/cryptography';
import { encodeEmergencyDiagnosisSelection, emergencyActiveDiagnosesPanel, encodeEmergencySupportAnswers, emergencySupportAnswerLists, emergencySupportPanels } from 'sos-data-utils-ts/emergency-questionnaire';
import { buildDemoWorkspaceScope } from 'sos-data-utils-ts/demo-workspace-scope';
import { EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { buildEmergencyPanelRequest } from 'sos-sdk-core-ts/emergency-panel-request';
import { VaultMemRepository } from '../../database/repositories/vault/vault.mem.repository';
import { AdapterCryptoSdkNode } from '../../gdc-backend-utils-node/adapters/node/crypto';
import { TenantsCacheManager } from '../../managers/TenantsCacheManager';
import { KmsService } from '../../services/KmsService';
import { createDemoEmergencyPanelRouter } from '../../routes/demo-emergency-panel';

it('stores flat claims through the Gateway and refuses invalid authority, stale revisions and other generations', async () => {
  const repository = new VaultMemRepository();
  let kms: KmsService;
  const tenants = new TenantsCacheManager(repository, () => kms, 'host');
  kms = new KmsService(new CryptographyService(new AdapterCryptoSdkNode()), tenants);
  await kms.init();
  try {
    await repository.createNewVault({ id: 'host' });
    const token = randomBytes(32).toString('base64url');
    const scope = buildDemoWorkspaceScope({ deployment: 'test', network: 'demo', portalFamily: 'soschain', tenantId: 'demo-soschain' });
    const route = '/api/internal/demo/emergency-panels';
    const app = express().use(createDemoEmergencyPanelRouter({ repository, kms, scope, token }));
    const subject = `urn:uuid:${randomUUID()}`;
    const sender = `urn:uuid:${randomUUID()}`;
    const panel = emergencySupportPanels[0];
    const question = panel.items[0];
    const options = emergencySupportAnswerLists[question.answerList];
    const generationId = randomUUID();
    const expiresAt = Date.now() + 60_000;
    const read = buildEmergencyPanelRequest({ subject, sender, panelCode: panel.code, operation: { kind: 'read' } }).body;
    const call = (body: object, credential = token) => request(app).post(route).set('Authorization', `Bearer ${credential}`)
      .send({ scopeKey: scope.key, generationId, expiresAt, ...body });

    await call({ communication: read }, randomBytes(32).toString('base64url')).expect(401);
    await call({ communication: read, scopeKey: 'another-workspace' }).expect(403);
    await call({ communication: read, expiresAt: Date.now() - 1 }).expect(403);
    const initial = await call({ communication: read }).expect(200);
    expect(initial.body.revision).toBe(0);
    const claims = encodeEmergencySupportAnswers(panel.code, subject, { [question.id]: `${options.system}|${options.options[0].code}` });
    const resource = { resourceType: 'QuestionnaireResponse' as const, id: initial.body.resource.id,
      meta: { claims: Object.fromEntries(Object.entries(claims).flatMap(([name, value]) => value === undefined ? [] : [[name, [value]]])) } };
    const write = buildEmergencyPanelRequest({ subject, sender, panelCode: panel.code, operation: { kind: 'write', revision: 0, resource } }).body;

    const [entry] = write.data;
    await call({ communication: { data: [{ ...entry, resource: { ...entry.resource, status: 'completed' } }] } }).expect(400);
    await call({ communication: write }).expect(200, { revision: 1, resource });
    await call({ communication: read }).expect(200, { revision: 1, resource });
    await call({ communication: write }).expect(409);
    const next = await call({ communication: read, generationId: randomUUID() }).expect(200);
    expect(next.body.revision).toBe(0);
    expect(next.body.resource.id).not.toBe(resource.id);

    const { id: role, claim: roleClaim } = EmergencyProfessionalRoles.paramedic;
    const audience = { organizationDid: REPOSITORY_SAFE_EXAMPLES.didWeb, jurisdiction: 'CA-BC', role };
    const consentAudience = { organizationDid: audience.organizationDid, jurisdiction: audience.jurisdiction, roleClaim };
    const assignment = { id: `assistance-${randomBytes(32).toString('hex')}`, audience };
    const approve = buildEmergencyPanelRequest({ subject, sender, panelCode: panel.code,
      operation: { kind: 'approve', revision: 1, audience: consentAudience } }).body;
    const withdraw = buildEmergencyPanelRequest({ subject, sender, panelCode: panel.code,
      operation: { kind: 'withdraw', audience: consentAudience } }).body;

    await call({ communication: read, assignment }).expect(200, 'null');
    await call({ communication: approve }).expect(200);
    await call({ communication: read, assignment }).expect(200, { revision: 1, resource });
    const editorActor = randomUUID();
    const editorDid = `${audience.organizationDid}:employee:${editorActor}`;
    const delegatedRead = buildEmergencyPanelRequest({ subject, sender: `urn:uuid:${editorActor}`, panelCode: panel.code,
      mode: 'delegated-draft', operation: { kind: 'read' } }).body;
    const delegatedWrite = buildEmergencyPanelRequest({ subject, sender: `urn:uuid:${editorActor}`, panelCode: panel.code,
      mode: 'delegated-draft', operation: { kind: 'write', revision: 1, resource } }).body;
    const editGrant = (allowed: boolean) => buildEmergencyPanelRequest({ subject, sender, panelCode: panel.code,
      operation: { kind: 'set-draft-editor', editorDid, allowed } }).body;
    await call({ communication: delegatedRead }).expect(403);
    await call({ communication: delegatedRead, editorDid }).expect(403);
    await call({ communication: editGrant(true) }).expect(200);
    await call({ communication: delegatedRead, editorDid: `${audience.organizationDid}:employee:${randomUUID()}` }).expect(403);
    await call({ communication: delegatedRead, editorDid }).expect(200, { revision: 1, resource });
    await call({ communication: delegatedWrite, editorDid }).expect(200, { revision: 2, resource });
    await call({ communication: read, assignment }).expect(200, { revision: 1, resource });
    await call({ communication: editGrant(false) }).expect(200);
    await call({ communication: delegatedRead, editorDid }).expect(403);

    await call({ communication: read, assignment, generationId: randomUUID() }).expect(200, 'null');
    await call({ communication: read, assignment: { ...assignment, audience: { ...audience, jurisdiction: 'CA-ON' } } }).expect(200, 'null');
    const otherPanel = buildEmergencyPanelRequest({ subject, sender, panelCode: emergencySupportPanels[1].code, operation: { kind: 'read' } }).body;
    await call({ communication: otherPanel, assignment }).expect(200, 'null');
    await call({ communication: withdraw, assignment }).expect(403);
    await call({ communication: withdraw }).expect(200);
    await call({ communication: read, assignment }).expect(200, 'null');

    const diagnosisPanel = emergencyActiveDiagnosesPanel.code;
    const diagnosisId = randomBytes(32).toString('hex');
    const diagnosisReference = `Condition/${diagnosisId}`;
    const diagnosisCode = `${FhirCodeSystems.SnomedCt}|35919005`;
    const diagnosisEvidence = [{ reference: diagnosisReference, code: diagnosisCode }];
    const diagnosisRead = buildEmergencyPanelRequest({ subject, sender, panelCode: diagnosisPanel, operation: { kind: 'read' } }).body;
    const diagnosisInitial = await call({ communication: diagnosisRead, diagnosisEvidence }).expect(200);
    const diagnosisResource = { resourceType: 'QuestionnaireResponse' as const, id: diagnosisInitial.body.resource.id,
      meta: { claims: Object.fromEntries(Object.entries(encodeEmergencyDiagnosisSelection(subject, [diagnosisReference]))
        .flatMap(([name, value]) => value === undefined ? [] : [[name, [value]]])) } };
    const diagnosisWrite = buildEmergencyPanelRequest({ subject, sender, panelCode: diagnosisPanel,
      operation: { kind: 'write', revision: 0, resource: diagnosisResource } }).body;
    await call({ communication: diagnosisWrite, diagnosisEvidence }, randomBytes(32).toString('base64url')).expect(401);
    await call({ communication: diagnosisWrite, diagnosisEvidence: [{ reference: `Condition/${randomBytes(32).toString('hex')}`, code: diagnosisCode }] }).expect(403);
    await call({ communication: diagnosisWrite, diagnosisEvidence }).expect(200);
    await call({ communication: diagnosisRead, diagnosisEvidence, assignment }).expect(200, 'null');
    const diagnosisApprove = buildEmergencyPanelRequest({ subject, sender, panelCode: diagnosisPanel,
      operation: { kind: 'approve', revision: 1, audience: consentAudience } }).body;
    await call({ communication: diagnosisApprove, diagnosisEvidence }).expect(200);
    const approvedDiagnosis = await call({ communication: diagnosisRead, diagnosisEvidence, assignment }).expect(200);
    expect(approvedDiagnosis.body.diagnoses).toEqual([{ resourceType: 'Condition', id: diagnosisId,
      meta: { claims: { [ConditionClaim.Code]: [diagnosisCode] } } }]);

  } finally {
    kms.destroy();
  }
});
