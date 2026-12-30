import { Router, type Request, type Response } from 'express';
import { IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { IssueLevel } from 'fhir-data-utils-ts/operation-outcome';
import { createOperationOutcome } from '../utils/outcome';
import type { VitalSignObservationGraph } from 'fhir-data-utils-ts/vital-sign-observations';
import {
  IncidentDeviceObservationActions, projectIncidentDeviceObservation,
} from 'sos-data-utils-ts/incident-device-observation';
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { readIncidentDeviceObservationClaims, type IncidentDeviceUploadScope } from '../services/IncidentDeviceIngestService';
import type { IncidentDeviceReadScope } from '../services/IncidentDeviceReadService';
import { observationPath } from './patient-device-association';

type TenantScope = Pick<IncidentDeviceReadScope, 'tenantId' | 'jurisdiction' | 'sector'>;
type Operation = 'capture' | 'latest' | 'link' | 'share';

export interface IncidentDeviceHttpRuntime {
  /** Proves the actor and client against the selected tenant, subject and operation. */
  authenticate(input: TenantScope & Readonly<{
    bearer: string;
    operation: Operation;
    subjectDid: string;
    incidentId?: string;
  }>): Promise<Readonly<{ actorDid: string; clientId: string }> | undefined>;
  capture(scope: IncidentDeviceUploadScope, resource: unknown): Promise<void>;
  link(scope: Omit<IncidentDeviceUploadScope, 'deviceId'>, unit: Readonly<{ deviceId: string; label: string }>): Promise<void>;
  share(scope: IncidentDeviceUploadScope, incidentId: string, requestId: string): Promise<void>;
  withdraw(scope: IncidentDeviceUploadScope): Promise<void>;
  latest(scope: IncidentDeviceReadScope, clientId: string): Promise<Readonly<{
    observation: VitalSignObservationGraph;
    sourceId: string;
  }> | undefined>;
}

const route = `/:tenantId/cds-:jurisdiction/v1/:sector/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.Observation}`;
const subjectDidPattern = /^did:web:[^\s/?#]{1,1015}$/u;
const captureIdPattern = /^[A-Za-z0-9.-]{1,64}$/u;
const deviceUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const incidentIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const operationFields = {
  capture: ['subjectDid', 'deviceId', 'resource'],
  latest: ['subjectDid', 'incidentId'],
  link: ['subjectDid', 'deviceId', 'label'],
  share: ['subjectDid', 'deviceId', 'incidentId', 'requestId'],
  withdraw: ['subjectDid', 'deviceId'],
};

const outcomes = {
  invalid: 'Invalid incident device request.',
  unauthorized: 'An authenticated incident device request is required.',
  forbidden: 'The incident device request is not authorized.',
  unavailable: 'Incident device service is unavailable.',
} as const;

function replyError(res: Response, status: number, issue: Parameters<typeof createOperationOutcome>[1], detail: string) {
  return res.status(status).json(createOperationOutcome(IssueLevel.Error, issue, detail));
}

/** Mounted only by a Gateway runtime with authoritative capture and incident-read bindings. */
export function createIncidentDeviceRouter(runtime: IncidentDeviceHttpRuntime): Router {
  const router = Router();

  function handle(operation: Operation | 'withdraw') {
    return async (req: Request, res: Response) => {
      res.set('Cache-Control', 'no-store');
      const match = /^Bearer (\S+)$/iu.exec(String(req.headers.authorization || ''));
      if (!match) return replyError(res, 401, IssueType.Security, outcomes.unauthorized);
      if (req.method !== 'GET' && !req.is('application/json')) {
        return replyError(res, 415, IssueType.Invalid, outcomes.invalid);
      }

      const body: unknown = req.method === 'GET' ? req.query : req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
      }
      const { subjectDid, incidentId, deviceId, resource, label, requestId } = body as Record<string, unknown>;
      const fields = operationFields[operation];
      if (typeof subjectDid !== 'string' || !subjectDidPattern.test(subjectDid)
        || Object.keys(body).length !== fields.length || Object.keys(body).some(field => !fields.includes(field))) {
        return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
      }
      if (operation !== 'latest') {
        if (typeof deviceId !== 'string' || !captureIdPattern.test(deviceId) || deviceId === '.' || deviceId === '..') {
          return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
        }
        if (operation === 'link' && (!deviceUuid.test(deviceId) || typeof label !== 'string'
          || !label.trim() || label.length > 120)) return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
        if (operation === 'share' && (!deviceUuid.test(deviceId) || typeof incidentId !== 'string' || !incidentIdPattern.test(incidentId)
          || typeof requestId !== 'string' || !deviceUuid.test(requestId))) return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
        if (operation === 'capture') {
          try {
            readIncidentDeviceObservationClaims(resource);
          } catch {
            return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
          }
        }
      } else if (typeof incidentId !== 'string' || !incidentIdPattern.test(incidentId)) {
        return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
      }

      const scope = {
        tenantId: String(req.params.tenantId), jurisdiction: String(req.params.jurisdiction),
        sector: String(req.params.sector),
      };
      try {
        const identity = await runtime.authenticate({
          ...scope, subjectDid, operation: operation === 'withdraw' ? 'capture' : operation,
          bearer: match[1], ...(typeof incidentId === 'string' && { incidentId }),
        });
        if (!identity) return replyError(res, 403, IssueType.Forbidden, outcomes.forbidden);
        if (operation === 'link' && typeof deviceId === 'string' && typeof label === 'string') {
          await runtime.link({ ...scope, ...identity, subjectDid }, { deviceId, label: label.trim() });
          return res.status(204).end();
        }
        if (operation !== 'latest' && typeof deviceId === 'string') {
          const publication = { ...scope, ...identity, subjectDid, deviceId };
          if (operation === 'withdraw') await runtime.withdraw(publication);
          else if (operation === 'share' && typeof incidentId === 'string' && typeof requestId === 'string') {
            await runtime.share(publication, incidentId, requestId);
          }
          else await runtime.capture(publication, resource);
          return res.status(204).end();
        }
        if (typeof incidentId !== 'string') return replyError(res, 400, IssueType.Invalid, outcomes.invalid);
        const latest = await runtime.latest({ ...scope, subjectDid, incidentId, responderDid: identity.actorDid }, identity.clientId);
        if (!latest) return res.status(204).end();
        return res.json({ sourceId: latest.sourceId, resource: projectIncidentDeviceObservation(latest.observation) });
      } catch (error) {
        if (error instanceof ManagerError) {
          if (error.code === IssueType.Invalid) return replyError(res, 400, error.code, outcomes.invalid);
          if (error.code === IssueType.Conflict) return replyError(res, 409, error.code, outcomes.unavailable);
          if (error.code === IssueType.Forbidden || error.code === IssueType.Security) {
            return replyError(res, 403, error.code, outcomes.forbidden);
          }
        }
        return replyError(res, 503, IssueType.Exception, outcomes.unavailable);
      }
    };
  }

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_incident-capture:
   *   post:
   *     deprecated: true
   *     summary: Submit a linked-device heart-rate sample
   *     description: Compatibility for existing clients pending retirement. Use the shared patient-device SDK for new integrations. The authenticated Personal client must hold a current publication grant for the exact subject and device.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, deviceId, resource]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               deviceId: { type: string }
   *               resource: { type: object, description: Claims-first Observation. }
   *           examples:
   *             capture: { $ref: '#/components/examples/IncidentDeviceCapture' }
   *     responses:
   *       '204': { description: Reading recorded }
   *       '400': { description: Invalid Observation or request }
   *       '401': { description: Authentication required }
   *       '403': { description: Publication denied }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Device service unavailable }
   */
  router.post(`${route}/${IncidentDeviceObservationActions.Capture}`, handle('capture'));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_incident-capture:
   *   put:
   *     deprecated: true
   *     summary: Register a private wearable link for this card
   *     description: Compatibility for existing clients pending retirement. Use the shared patient-device SDK for new integrations. Registers one UUID-scoped Bluetooth wearable for the authenticated Personal controller's subject. Incident sharing requires its own grant.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, deviceId, label]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               deviceId: { type: string, format: uuid }
   *               label: { type: string, maxLength: 120 }
   *           examples:
   *             link: { $ref: '#/components/examples/IncidentWearableLink' }
   *     responses:
   *       '204': { description: Wearable linked }
   *       '400': { description: Invalid request }
   *       '401': { description: Authentication required }
   *       '403': { description: Linking denied for this profile }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Device service unavailable }
   */
  router.put(`${route}/${IncidentDeviceObservationActions.Capture}`, handle('link'));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_incident-capture:
   *   patch:
   *     deprecated: true
   *     summary: Start wearable sharing for an assigned incident
   *     description: Compatibility for existing clients pending retirement. Use the shared patient-device SDK for new integrations. Opens bounded sharing for the authenticated Personal controller, the linked device and the active triage assignment of the same patient.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, deviceId, incidentId, requestId]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               deviceId: { type: string, format: uuid }
   *               incidentId: { type: string }
   *               requestId: { type: string, format: uuid }
   *           examples:
   *             share: { $ref: '#/components/examples/IncidentWearableShare' }
   *     responses:
   *       '204': { description: Sharing is authorized }
   *       '400': { description: Invalid request }
   *       '401': { description: Authentication required }
   *       '403': { description: Sharing denied }
   *       '409': { description: Sharing request already used }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Device service unavailable }
   */
  router.patch(`${route}/${IncidentDeviceObservationActions.Capture}`, handle('share'));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_incident-capture:
   *   delete:
   *     deprecated: true
   *     summary: Withdraw incident wearable sharing
   *     description: Compatibility for existing clients pending retirement. Use the shared patient-device SDK for new integrations. Withdraws the sharing revisions associated with this authenticated publisher, subject and device. This operation is idempotent.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, deviceId]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               deviceId: { type: string }
   *           examples:
   *             withdraw: { $ref: '#/components/examples/IncidentDeviceWithdraw' }
   *     responses:
   *       '204': { description: Sharing withdrawn }
   *       '400': { description: Invalid request }
   *       '401': { description: Authentication required }
   *       '403': { description: Withdrawal denied for this profile }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Device service unavailable }
   */
  router.delete(`${route}/${IncidentDeviceObservationActions.Capture}`, handle('withdraw'));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_incident-latest:
   *   post:
   *     deprecated: true
   *     summary: Read the latest authorized incident heart rate
   *     description: Compatibility for existing clients pending retirement. Use the shared patient-device SDK for new integrations. Resolves the incident grant from the verified responder, selected subject, and incident. A current grant revision and audit precede disclosure.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, incidentId]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               incidentId: { type: string }
   *           examples:
   *             latest: { $ref: '#/components/examples/IncidentDeviceRead' }
   *     responses:
   *       '200':
   *         description: Authorized source and recent Observation claims
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               required: [sourceId, resource]
   *               properties:
   *                 sourceId: { type: string }
   *                 resource: { type: object, description: Claims-first Observation. }
   *       '204': { description: No recent authorized reading available }
   *       '400': { description: Invalid incident or subject request }
   *       '401': { description: Authentication required }
   *       '403': { description: Incident device disclosure denied }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Device service unavailable }
   */
  router.post(`${route}/${IncidentDeviceObservationActions.Latest}`, handle('latest'));
  const readLatest = handle('latest');
  router.get(observationPath, (req, res, next) => {
    if (!Object.hasOwn(req.query, 'incidentId')) return next();
    return readLatest(req, res);
  });
  return router;
}
