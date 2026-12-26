import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { json, Router } from 'express';
import { validate as isUuid } from 'uuid';
import { CommunicationClaim, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import { JobStatus } from 'sos-data-utils-ts/confidential-job';
import { buildDemoWorkspaceScope, type DemoWorkspaceScope } from 'sos-data-utils-ts/demo-workspace-scope';
import { emergencySupportPanels } from 'sos-data-utils-ts/emergency-questionnaire';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { processEmergencyPanelCommunication } from '../managers/EmergencyPanelCommunication';
import { EmergencyPanelManager } from '../managers/EmergencyPanelManager';
import { requireClaimsOnlyResourceShape } from '../utils/fhir-flat-claims';

type Storage = Readonly<{ repository: IVaultRepository; kms: IKmsService }>;
const maximumWorkspaceLifetime = 24 * 60 * 60 * 1000;

function syntheticIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith('urn:uuid:') && isUuid(value.slice('urn:uuid:'.length))
    && value === value.toLowerCase();
}

/**
 * @openapi
 * /api/internal/demo/emergency-panels:
 *   post:
 *     summary: Read or revise a synthetic card's emergency panel
 *     description: Private Personal Demo service endpoint. The Personal BFF verifies the current PIN-bound card controller before issuing the request. The Gateway partitions the coded response by workspace generation, card and LOINC panel.
 *     security:
 *       - BearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [scopeKey, generationId, expiresAt, communication]
 *           examples:
 *             readPanel:
 *               $ref: '#/components/examples/DemoEmergencyPanel'
 *     responses:
 *       '200': { description: Current coded panel revision }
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
  const drafts = { read: panels.read.bind(panels), save: panels.save.bind(panels) };
  const router = Router();
  router.post('/api/internal/demo/emergency-panels', (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    if (!timingSafeEqual(digest(req.get('authorization') ?? ''), expected)) {
      res.status(401).json({ error: 'demo_emergency_panel_unauthorized' });
      return;
    }
    next();
  }, json({ limit: '48kb' }), async (req, res) => {
    const { scopeKey, generationId, expiresAt, communication } = req.body ?? {};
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
      const result = await processEmergencyPanelCommunication({
        id: randomUUID(), status: JobStatus.DRAFT, sequence: 0, createdAtTimestamp: now,
        section: 'individual', format: Format.FHIR_API, resourceType: ResourceTypesFhirR4.Communication, action: '_batch',
      }, claims, drafts, async (_job, panelCode) => {
        if (!emergencySupportPanels.some(panel => panel.code === panelCode)) return undefined;
        return { vaultId: 'host', collectionName: 'host', subject, panelCode,
          demoWorkspaceGeneration: JSON.stringify([scope.key, generationId.toLowerCase()]) };
      });
      return res.json(result);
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
