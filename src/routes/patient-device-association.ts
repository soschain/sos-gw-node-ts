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

const path = `/:tenantId/cds-:jurisdiction/v1/:sector/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.DeviceUseStatement}/_association`;
type Commands = ReturnType<typeof createPatientDeviceAssociationCommands>;
type Action = Exclude<keyof Commands, 'listAvailable'>;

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
export function createPatientDeviceAssociationRouter(commands: Commands): Router {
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
   *         description: Request unassigned devices with the permission to associate a device for this patient.
   *         schema: { type: string, enum: ['true'] }
   *     responses:
   *       '200': { description: Claims-first DeviceUseStatement collection or Device collection when available is true }
   *       '400': { description: Invalid query }
   *       '401': { description: Authentication required }
   *       '403': { description: Patient access denied }
   *       '503': { description: Association service unavailable }
   *   put:
   *     summary: Associate a registered clinical device with the authorized patient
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
  return router;
}
