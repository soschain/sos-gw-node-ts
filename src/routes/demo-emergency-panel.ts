import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { json, Router } from 'express';
import { validate as isUuid } from 'uuid';
import { CommunicationClaim, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { JobStatus } from 'sos-data-utils-ts/confidential-job';
import { buildDemoWorkspaceScope, type DemoWorkspaceScope } from 'sos-data-utils-ts/demo-workspace-scope';
import { EmergencyProfessionalRoles, type EmergencyProfessionalRoleId } from 'sos-data-utils-ts/emergency-professional-roles';
import { emergencyActiveDiagnosesPanel, emergencySupportPanels } from 'sos-data-utils-ts/emergency-questionnaire';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { emergencyPanelDraftCategory } from 'sos-sdk-core-ts/emergency-panel-request';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { processEmergencyPanelCommunication } from '../managers/EmergencyPanelCommunication';
import { EmergencyPanelDisclosureManager, type EmergencyPanelAudience } from '../managers/EmergencyPanelDisclosureManager';
import { EmergencyPanelManager } from '../managers/EmergencyPanelManager';
import { requireClaimsOnlyResourceShape } from '../utils/fhir-flat-claims';

type Storage = Readonly<{ repository: IVaultRepository; kms: IKmsService }>;
const maximumWorkspaceLifetime = 24 * 60 * 60 * 1000;

function syntheticIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith('urn:uuid:') && isUuid(value.slice('urn:uuid:'.length))
    && value === value.toLowerCase();
}

function readAssignment(value: unknown): { id: string; audience: EmergencyPanelAudience } | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const { id, audience } = value as { id?: unknown; audience?: Record<string, unknown> };
  if (typeof id !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/u.test(id) || !audience) return undefined;
  const { organizationDid, jurisdiction, role } = audience;
  if (typeof organizationDid !== 'string' || !/^did:web:[^\s/?#]{1,512}$/u.test(organizationDid)
    || typeof jurisdiction !== 'string' || typeof role !== 'string' || !Object.hasOwn(EmergencyProfessionalRoles, role)) return undefined;
  return { id, audience: { organizationDid, jurisdiction, role: role as EmergencyProfessionalRoleId } };
}

function readDiagnosisEvidence(value: unknown) {
  if (!Array.isArray(value)) return undefined;
  const result = new Map<string, string>();
  for (const entry of value) {
    if (!entry || typeof entry !== 'object' || Object.keys(entry).length !== 2
      || typeof entry.reference !== 'string' || !/^Condition\/[a-f0-9]{64}$/u.test(entry.reference)
      || typeof entry.code !== 'string' || !/^[^|,\s]+\|[^|,\s]+(?:,[^|,\s]+\|[^|,\s]+)*$/u.test(entry.code)
      || result.has(entry.reference)) return undefined;
    result.set(entry.reference, entry.code);
  }
  return result;
}

/**
 * @openapi
 * /api/internal/demo/emergency-panels:
 *   post:
 *     summary: Read, revise or share a synthetic card's emergency panel
 *     description: Private Personal Demo service endpoint. The Personal BFF verifies the current PIN-bound card controller for draft and consent requests, or verifies the current professional identity for delegated edits or assigned-responder reads. The Gateway partitions the coded response by workspace generation, card and LOINC panel.
 *     security:
 *       - BearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [scopeKey, generationId, expiresAt, communication]
 *             properties:
 *               diagnosisEvidence:
 *                 type: array
 *                 description: Current code-only Condition evidence resolved by the trusted Personal BFF from professionally attested originals on this synthetic card.
 *                 items:
 *                   type: object
 *                   required: [reference, code]
 *                   properties:
 *                     reference: { type: string }
 *                     code: { type: string }
 *               editorDid:
 *                 type: string
 *                 description: Synthetic editor identity verified by the Personal BFF for a delegated draft operation.
 *               assignment:
 *                 type: object
 *                 description: Current incident ID and organization, role and jurisdiction verified by the Personal BFF for a responder read.
 *           examples:
 *             readPanel:
 *               $ref: '#/components/examples/DemoEmergencyPanel'
 *     responses:
 *       '200': { description: Coded panel revision or consent receipt. Unshared panels return null. }
 *       '400': { description: Invalid panel command }
 *       '401': { description: Invalid Personal Demo service credential }
 *       '403': { description: Invalid or expired synthetic workspace }
 *       '409': { description: Stale panel revision }
 */
export function createDemoEmergencyPanelRouter({ repository, kms, scope, token }: Storage & Readonly<{
  scope: DemoWorkspaceScope; token: string;
}>) {
  if (!/^[A-Za-z0-9._~+/=-]{32,}$/u.test(token) || /^(?:replace-with-|example-|dummy-)/iu.test(token)) {
    throw new Error('demo_emergency_panel_service_credential_invalid');
  }
  const digest = (authorization: string) => createHash('sha256').update(authorization).digest();
  const expected = digest(`Bearer ${token}`);
  const panels = new EmergencyPanelManager(repository, kms);
  const disclosure = new EmergencyPanelDisclosureManager(repository, kms, panels);
  const router = Router();
  router.post('/api/internal/demo/emergency-panels', (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    if (!timingSafeEqual(digest(req.get('authorization') ?? ''), expected)) {
      res.status(401).json({ error: 'demo_emergency_panel_unauthorized' });
      return;
    }
    next();
  }, json({ limit: '48kb' }), async (req, res) => {
    const { scopeKey, generationId, expiresAt, communication, assignment: assignmentInput, editorDid, diagnosisEvidence: diagnosisInput } = req.body ?? {};
    const now = Date.now();
    if (scopeKey !== scope.key || typeof generationId !== 'string' || !isUuid(generationId)
      || !Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt - now > maximumWorkspaceLifetime) {
      return res.status(403).json({ error: 'demo_emergency_workspace_forbidden' });
    }
    const data = communication?.data;
    const resource = Array.isArray(data) && data.length === 1 && data[0]?.resource;
    const invalid = () => res.status(400).json({ error: 'demo_emergency_panel_invalid' });
    try {
      requireClaimsOnlyResourceShape(resource, ResourceTypesFhirR4.Communication, 'Demo emergency panel Communication');
      const value = resource.meta.claims;
      if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
      const entries = Object.entries(value);
      if (!entries.every((entry): entry is [string, string] => typeof entry[1] === 'string')) return invalid();
      const claims = Object.fromEntries(entries);
      const subject = claims[CommunicationClaim.Subject];
      if (!syntheticIdentifier(subject) || !syntheticIdentifier(claims[CommunicationClaim.Sender])) return invalid();
      const assignment = readAssignment(assignmentInput);
      if (assignmentInput !== undefined && !assignment) return invalid();
      const delegated = claims[CommunicationClaim.Category] === emergencyPanelDraftCategory;
      const editorActor = typeof editorDid === 'string' && /^did:web:[^\s/?#]{1,450}:employee:([0-9a-f-]{36})$/u.exec(editorDid)?.[1];
      if (delegated ? assignment || !editorActor || claims[CommunicationClaim.Sender] !== `urn:uuid:${editorActor}`
        : editorDid !== undefined) {
        return res.status(403).json({ error: 'demo_emergency_panel_editor_forbidden' });
      }
      const diagnosisEvidence = readDiagnosisEvidence(diagnosisInput);
      if (diagnosisInput !== undefined && !diagnosisEvidence) return invalid();
      const panelScope = async (_job: unknown, panelCode: string) => {
        const isDiagnosis = panelCode === emergencyActiveDiagnosesPanel.code;
        if (isDiagnosis ? delegated || !diagnosisEvidence : diagnosisEvidence || !emergencySupportPanels.some(panel => panel.code === panelCode)) return undefined;
        return { vaultId: 'host', collectionName: 'host', subject, panelCode,
          demoWorkspaceGeneration: JSON.stringify([scope.key, generationId.toLowerCase()]), diagnosisEvidence };
      };
      const result = await processEmergencyPanelCommunication({
        id: randomUUID(), status: JobStatus.DRAFT, sequence: 0, createdAtTimestamp: now,
        section: assignment || delegated ? 'organization' : 'individual',
        format: Format.FHIR_API, resourceType: ResourceTypesFhirR4.Communication, action: '_batch',
      }, claims, panels, panelScope, disclosure, assignment && (async (job, _subject, panelCode) => {
        const authorizedScope = await panelScope(job, panelCode);
        if (!authorizedScope) return undefined;
        return { scope: authorizedScope, assignment: { ...assignment, subject, active: true },
          isCurrent: async () => expiresAt > Date.now() };
      }), typeof editorDid === 'string' && delegated ? async (job, _subject, panelCode) => {
        const authorizedScope = await panelScope(job, panelCode);
        return authorizedScope && { scope: authorizedScope, editorDid };
      } : undefined);
      return res.json(result ?? null);
    } catch (error) {
      return res.status(error instanceof ManagerError ? Number(error.status) : 500)
        .json({ error: 'demo_emergency_panel_failed' });
    }
  });
  return router;
}

export function configureDemoEmergencyPanelRouter(storage: Storage, networkMode: string) {
  const token = process.env.DEMO_EMERGENCY_PANEL_SERVICE_TOKEN;
  if (!token || networkMode === 'network' || process.env.DEPLOYMENT_ENV === 'production') return undefined;
  const [deployment, network, portalFamily, tenantId] = (process.env.DEMO_EMERGENCY_PANEL_SCOPE ?? '').split('/');
  const scope = buildDemoWorkspaceScope({ deployment, network, portalFamily, tenantId });
  if (scope.network !== 'demo' || scope.key !== process.env.DEMO_EMERGENCY_PANEL_SCOPE) {
    throw new Error('demo_emergency_workspace_scope_invalid');
  }
  return createDemoEmergencyPanelRouter({ ...storage, token, scope });
}
