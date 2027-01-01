import { Router, type Request, type Response } from 'express';
import { IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { DeviceClaim, DeviceUseStatementClaim } from 'fhir-data-utils-ts/claims';
import { IssueLevel } from 'fhir-data-utils-ts/operation-outcome';
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { validate as isUuid } from 'uuid';
import type { createPatientDeviceAssociationCommands, PatientDeviceChoice } from '../services/PatientDeviceAssociationCommands';
import { isPatientDeviceReference, type PatientDeviceAssociation } from 'sos-sdk-core-ts/patient-device-association-directory';
import { createOperationOutcome } from '../utils/outcome';
import type { createPatientDeviceAssociationRuntime } from '../bootstrap/patient-device-association-runtime';

const path = `/:tenantId/cds-:jurisdiction/v1/:sector/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.DeviceUseStatement}/_association`;
type Commands = ReturnType<typeof createPatientDeviceAssociationCommands>;
type Action = Exclude<keyof Commands, 'listAvailable'>;
type ReadObservations = ReturnType<typeof createPatientDeviceAssociationRuntime>['listDeviceObservations'];
type ListObservationSources = ReturnType<typeof createPatientDeviceAssociationRuntime>['listObservationSources'];
type ListMonitoringNotices = ReturnType<typeof createPatientDeviceAssociationRuntime>['listMonitoringNotices'];
type WithdrawObservations = ReturnType<typeof createPatientDeviceAssociationRuntime>['withdrawDeviceObservations'];
type WithdrawalCommand = Parameters<WithdrawObservations>[1] & { subjectDid: string; deviceReference: string };
export const observationPath = `/:tenantId/cds-:jurisdiction/v1/:sector/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.Observation}/_patient-device`;
const monitoringPath = `/:tenantId/cds-:jurisdiction/v1/:sector/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.Communication}/_patient-device-monitoring`;

const subjectPattern = /^did:web:[^\s/?#]{1,1015}$/u;
const writeKeys = ['subjectDid', 'associationId', 'deviceReference'];

function mutationFrom(body: unknown): { subjectDid: string; associationId: string; deviceReference: string } | undefined {
  if (!body || typeof body !== 'object' || Array.isArray(body)
    || Object.keys(body).length !== writeKeys.length || Object.keys(body).some(key => !writeKeys.includes(key))) return undefined;
  const { subjectDid, associationId, deviceReference } = body as Record<string, unknown>;
  if (typeof subjectDid !== 'string' || !subjectPattern.test(subjectDid)
    || typeof associationId !== 'string' || !isUuid(associationId) || associationId !== associationId.toLowerCase()
    || !isPatientDeviceReference(deviceReference)) return undefined;
  return { subjectDid, associationId, deviceReference };
}

function project(link: PatientDeviceAssociation) {
  return {
    resourceType: ResourceTypesFhirR4.DeviceUseStatement,
    id: link.id,
    meta: {
      claims: {
        [DeviceUseStatementClaim.Identifier]: link.id,
        [DeviceUseStatementClaim.Subject]: link.target.reference,
        [DeviceUseStatementClaim.Device]: link.deviceReference,
        [DeviceUseStatementClaim.Status]: link.effectiveUntil === undefined ? 'active' : 'stopped',
        [DeviceUseStatementClaim.TimingDateTime]: link.effectiveFrom,
      },
    },
  };
}

function projectDevice(device: PatientDeviceChoice) {
  return {
    resourceType: ResourceTypesFhirR4.Device,
    id: device.reference.slice('urn:uuid:'.length),
    meta: {
      claims: {
        [DeviceClaim.Identifier]: device.reference,
        ...(device.ownerOrganizationDid && { [DeviceClaim.Organization]: device.ownerOrganizationDid }),
        ...(device.name && { [DeviceClaim.DeviceName]: device.name }),
        ...(device.type && { [DeviceClaim.Type]: device.type }),
      },
    },
  };
}

function error(res: Response, status: number, issue: Parameters<typeof createOperationOutcome>[1], message: string) {
  return res.status(status).json(createOperationOutcome(IssueLevel.Error, issue, message));
}

/** A patient-scoped device association can be managed by either authorized presenter. */
export function createPatientDeviceAssociationRouter(
  commands: Commands,
  readObservations?: ReadObservations,
  withdrawObservations?: WithdrawObservations,
  listObservationSources?: ListObservationSources,
  listMonitoringNotices?: ListMonitoringNotices,
): Router {
  const router = Router();

  function handle(action: Action) {
    return async (req: Request, res: Response) => {
      res.set('Cache-Control', 'no-store');
      const bearer = /^Bearer (\S+)$/iu.exec(req.get('authorization') ?? '')?.[1];
      if (!bearer) return error(res, 401, IssueType.Security, 'Authentication is required.');
      if (action !== 'list' && !req.is('application/json')) {
        return error(res, 415, IssueType.Invalid, 'The device association request requires JSON.');
      }
      const mutation = action === 'list' ? undefined : mutationFrom(req.body);
      const subjectDid = action === 'list' ? req.query.subjectDid : mutation?.subjectDid;
      const showAvailable = req.query.available === 'true';
      if (typeof subjectDid !== 'string' || !subjectPattern.test(subjectDid)
        || (action === 'list' && ((req.query.available !== undefined && !showAvailable)
          || Object.keys(req.query).length !== (showAvailable ? 2 : 1)))) {
        return error(res, 400, IssueType.Invalid, 'Invalid patient device association request.');
      }
      const { tenantId, sector, jurisdiction } = req.params;
      const presenter = { tenantId, sector, jurisdiction, subjectDid, bearer };
      try {
        if (action === 'list') {
          const resources = showAvailable
            ? (await commands.listAvailable(presenter)).map(projectDevice)
            : (await commands.list(presenter)).map(project);
          return res.json({
            resourceType: ResourceTypesFhirR4.Bundle,
            type: 'collection',
            entry: resources.map(resource => ({ resource })),
          });
        }
        if (!mutation) return error(res, 400, IssueType.Invalid, 'Invalid patient device association request.');
        const link = await commands[action](presenter, {
          id: mutation.associationId,
          deviceReference: mutation.deviceReference,
        });
        return res.json(project(link));
      } catch (reason) {
        if (reason instanceof ManagerError) {
          const status = Number(reason.status);
          if (status >= 400 && status < 500) {
            return error(res, status, reason.code, 'The patient device association request could not be applied.');
          }
        }
        return error(res, 503, IssueType.Exception, 'The patient device association service is unavailable.');
      }
    };
  }

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/DeviceUseStatement/_association:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *   get:
   *     summary: Read active associations or available devices for the authorized patient
   *     parameters:
   *       - { name: subjectDid, in: query, required: true, schema: { type: string } }
   *       - name: available
   *         in: query
   *         description: Request unassigned, non-retired devices for this patient. Personal presenters can select personal devices. Organization equipment is offered to eligible Professional presenters from its registered organization.
   *         schema: { type: string, enum: ['true'] }
   *     responses:
   *       '200': { description: Claims-first DeviceUseStatement collection or Device collection when available is true }
   *       '400': { description: Invalid query }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient access denied }
   *       '503': { description: Association service unavailable }
   *   put:
   *     summary: Associate a registered clinical device with the authorized patient
   *     description: Only a Professional presenter from the registered organization can assign its equipment.
   *     requestBody:
   *       $ref: '#/components/requestBodies/PatientDeviceAssociationCommand'
   *     responses:
   *       '200': { description: Authoritative DeviceUseStatement }
   *       '400': { description: Invalid command }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient or device access denied }
   *       '409': { description: Device association conflict }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Association service unavailable }
   *   delete:
   *     summary: End this patient device association and preserve its history
   *     description: Only a Professional presenter from the organization's current registration and saved assignment can end an organization equipment assignment. An active assignment remains closable when the device is marked retired.
   *     requestBody:
   *       $ref: '#/components/requestBodies/PatientDeviceAssociationCommand'
   *     responses:
   *       '200': { description: Closed DeviceUseStatement }
   *       '400': { description: Invalid command }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient access denied }
   *       '404': { description: Association missing for the authorized patient }
   *       '409': { description: Device association conflict }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Association service unavailable }
   * components:
   *   requestBodies:
   *     PatientDeviceAssociationCommand:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [subjectDid, associationId, deviceReference]
   *             additionalProperties: false
   *             properties:
   *               subjectDid: { type: string }
   *               associationId: { type: string, format: uuid }
   *               deviceReference: { type: string, format: uri }
   *           examples:
   *             association: { $ref: '#/components/examples/PatientDeviceAssociation' }
   */
  router.get(path, handle('list'));
  router.put(path, handle('associate'));
  router.delete(path, handle('disassociate'));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Observation/_patient-device:
   *   get:
   *     summary: Read stored device observations, discover monitoring sources or read the latest incident sample
   *     description: Requires current read authority for the requested patient and device. A treatment-scoped clinical DeviceUseStatement read grant returns only the requesting professional organization's readings for that patient and device. An active break-glass grant covering vital signs, medical devices or all clinical sections can also read organization-owned telemetry. Follow the Bundle next link until absent, including when an emergency page has no matching readings. Each primary Observation exposes its revision in meta.versionId. A composite Observation links its reduced Observation entries through Observation.has-member. The linked entries are marked search.mode include and have no clinical status.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *       - name: subjectDid
   *         in: query
   *         required: true
   *         schema: { type: string }
   *         examples:
   *           patient: { $ref: '#/components/examples/PatientDeviceObservationSubject' }
   *       - name: deviceReference
   *         in: query
   *         description: Required to read historical observations. Omit it for source discovery or an incident sample.
   *         schema: { type: string, format: uri }
   *         examples:
   *           device: { $ref: '#/components/examples/PatientDeviceObservationDevice' }
   *       - name: sources
   *         in: query
   *         description: Return devices with retained readings. Controller and clinical treatment discovery also include active assignments with declared observation codes before the first reading, within their authorized patient and equipment ownership. Active patient-wide Break Glass can discover retained monitoring across equipment owners, including devices removed from the catalogue. An emergency grant scoped to specific Observation devices allows only direct reads of those devices.
   *         schema: { type: string, enum: ['true'] }
   *       - { name: after, in: query, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,128}$' }, description: Cursor from the previous response }
   *       - name: incidentId
   *         in: query
   *         schema: { type: string, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$' }
   *         description: Read the latest sample under the exact incident and responder installation grant. Use with subjectDid only.
   *     responses:
   *       '200':
   *         description: Claims-first searchset Bundle with up to 100 primary Observation or Device entries plus any linked Observation components, or the incident sample with sourceId and resource.
   *         headers:
   *           Link:
   *             description: Optional describedby relation to a public FHIR capability description for an active assignment in the caller's routine reading scope.
   *             schema: { type: string }
   *       '204': { description: No sample within the currently authorized incident window }
   *       '400': { description: Invalid query }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient or device access denied }
   *       '503': { description: Observation service unavailable }
   *   delete:
   *     summary: Withdraw selected device observations from one patient's history
   *     description: Requires a current Observation update grant for the exact patient and device. The Gateway preserves the original measurement, records the withdrawal and removes the affected readings from history.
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
   *             additionalProperties: false
   *             required: [subjectDid, deviceReference, operationId, reason, observations]
   *             properties:
   *               subjectDid: { type: string }
   *               deviceReference: { type: string, format: uri }
   *               operationId: { type: string, format: uuid }
   *               reason: { type: string, enum: [incorrect-patient, invalid-capture] }
   *               observations:
   *                 type: array
   *                 minItems: 1
   *                 maxItems: 100
   *                 items:
   *                   type: object
   *                   additionalProperties: false
   *                   required: [id, revision]
   *                   properties:
   *                     id: { type: string }
   *                     revision: { type: integer, minimum: 0 }
   *           examples:
   *             withdrawal: { $ref: '#/components/examples/PatientDeviceObservationWithdrawal' }
   *     responses:
   *       '200': { description: Authorized withdrawal receipt }
   *       '400': { description: Invalid selection }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient or device access denied }
   *       '404': { description: Selected observation not found in the patient and device history }
   *       '409': { description: Stale revision or reused operation identifier }
   *       '415': { description: Content type unsupported }
   *       '503': { description: Observation service unavailable }
   */
  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/Communication/_patient-device-monitoring:
   *   get:
   *     summary: Read clinical monitoring Communications as the patient controller
   *     description: Returns the start and end events for clinic-owned external equipment. The patient controller presents a subject-bound medical-device read grant.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *       - name: subjectDid
   *         in: query
   *         required: true
   *         schema: { type: string }
   *         examples:
   *           patient: { $ref: '#/components/examples/PatientDeviceMonitoringSubject' }
   *       - { name: after, in: query, schema: { type: string }, description: Opaque cursor from the next link }
   *     responses:
   *       '200': { description: Claims-first Communication searchset }
   *       '400': { description: Invalid query }
   *       '401': { description: Authentication required }
   *       '403': { description: Controller authority or subject denied }
   *       '503': { description: Notice storage unavailable }
   */
  if (listMonitoringNotices) router.get(monitoringPath, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const bearer = /^Bearer (\S+)$/iu.exec(req.get('authorization') ?? '')?.[1];
    if (!bearer) return error(res, 401, IssueType.Security, 'Authentication is required.');
    const { subjectDid, after } = req.query;
    if (typeof subjectDid !== 'string' || !subjectPattern.test(subjectDid)
      || (after !== undefined && (typeof after !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(after)))
      || Object.keys(req.query).length !== (after === undefined ? 1 : 2)) {
      return error(res, 400, IssueType.Invalid, 'Invalid monitoring Communication query.');
    }
    const { tenantId, sector, jurisdiction } = req.params;
    try {
      const { notices, next } = await listMonitoringNotices({ tenantId, sector, jurisdiction, subjectDid, bearer, after });
      const route = monitoringPath.replace(':tenantId', encodeURIComponent(tenantId))
        .replace(':jurisdiction', encodeURIComponent(jurisdiction)).replace(':sector', encodeURIComponent(sector));
      const link = next && [{ relation: 'next', url: `${route}?${new URLSearchParams({ subjectDid, after: next })}` }];
      return res.json({ resourceType: ResourceTypesFhirR4.Bundle, type: 'searchset',
        entry: notices.map(resource => ({ resource })), ...(link && { link }) });
    } catch (reason) {
      if (reason instanceof ManagerError && Number(reason.status) === 403) {
        return error(res, 403, reason.code, 'The monitoring Communication request was denied.');
      }
      return error(res, 503, IssueType.Exception, 'The monitoring Communication service is unavailable.');
    }
  });
  if (readObservations) router.get(observationPath, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const bearer = /^Bearer (\S+)$/iu.exec(req.get('authorization') ?? '')?.[1];
    if (!bearer) return error(res, 401, IssueType.Security, 'Authentication is required.');
    const { subjectDid, deviceReference, sources, after } = req.query;
    const sourceQuery = sources === 'true' && deviceReference === undefined;
    if (typeof subjectDid !== 'string' || !subjectPattern.test(subjectDid)
      || (after !== undefined && (typeof after !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/u.test(after)))
      || Object.keys(req.query).length !== (after === undefined ? 2 : 3)) {
      return error(res, 400, IssueType.Invalid, 'Invalid patient device observation query.');
    }
    const { tenantId, sector, jurisdiction } = req.params;
    const route = observationPath.replace(':tenantId', encodeURIComponent(tenantId))
      .replace(':jurisdiction', encodeURIComponent(jurisdiction)).replace(':sector', encodeURIComponent(sector));
    if (sourceQuery && (!listObservationSources || (after !== undefined && (!isUuid(after) || after !== after.toLowerCase())))) {
      return error(res, 400, IssueType.Invalid, 'Invalid patient device observation source query.');
    }
    try {
      if (sourceQuery && listObservationSources) {
        const { devices, next } = await listObservationSources({ tenantId, sector, jurisdiction, subjectDid, bearer, after });
        const link = next && [{ relation: 'next', url: `${route}?${new URLSearchParams({ subjectDid, sources: 'true', after: next })}` }];
        return res.json({ resourceType: ResourceTypesFhirR4.Bundle, type: 'searchset',
          entry: devices.map(device => ({ resource: projectDevice(device) })), ...(link && { link }) });
      }
      if (sources !== undefined || !isPatientDeviceReference(deviceReference)) {
        return error(res, 400, IssueType.Invalid, 'Invalid patient device observation query.');
      }
      const { observations, components, next, observationDefinitionUrl } = await readObservations({ tenantId, sector, jurisdiction, subjectDid, deviceReference, bearer, after });
      if (observationDefinitionUrl) res.links({ describedby: observationDefinitionUrl });
      const link = next ? [{ relation: 'next', url: `${route}?${new URLSearchParams({ subjectDid, deviceReference, after: next })}` }] : undefined;
      return res.json({
        resourceType: ResourceTypesFhirR4.Bundle, type: 'searchset', entry: [
          ...observations.map(resource => ({ resource })),
          ...(components ?? []).map(resource => ({ resource, search: { mode: 'include' } })),
        ],
        ...(link && { link }),
      });
    } catch (reason) {
      const status = reason instanceof ManagerError ? Number(reason.status) : 503;
      if (reason instanceof ManagerError && status >= 400 && status < 500) {
        return error(res, status, reason.code, 'The patient device observation request was denied.');
      }
      return error(res, 503, IssueType.Exception, 'The patient device observation service is unavailable.');
    }
  });
  if (withdrawObservations) router.delete(observationPath, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const bearer = /^Bearer (\S+)$/iu.exec(req.get('authorization') ?? '')?.[1];
    if (!bearer) return error(res, 401, IssueType.Security, 'Authentication is required.');
    if (!req.is('application/json')) return error(res, 415, IssueType.Invalid, 'The withdrawal requires JSON.');
    const body = req.body as WithdrawalCommand | undefined;
    if (!body || typeof body !== 'object' || Object.keys(body).length !== 5) {
      return error(res, 400, IssueType.Invalid, 'Invalid patient device observation withdrawal.');
    }
    const { subjectDid, deviceReference, operationId, reason, observations } = body;
    if (typeof subjectDid !== 'string' || !subjectPattern.test(subjectDid) || !isPatientDeviceReference(deviceReference)
      || !Array.isArray(observations) || observations.some(selection => !selection || Object.keys(selection).length !== 2)) {
      return error(res, 400, IssueType.Invalid, 'Invalid patient device observation withdrawal.');
    }
    const { tenantId, sector, jurisdiction } = req.params;
    try {
      const receipt = await withdrawObservations({ tenantId, sector, jurisdiction, subjectDid, deviceReference, bearer },
        { operationId, reason, observations });
      return res.json(receipt);
    } catch (reason) {
      const status = reason instanceof ManagerError ? Number(reason.status) : 503;
      if (reason instanceof ManagerError && status >= 400 && status < 500) {
        return error(res, status, reason.code, 'The patient device observation could not be withdrawn.');
      }
      return error(res, 503, IssueType.Exception, 'The patient device observation service is unavailable.');
    }
  });
  return router;
}
