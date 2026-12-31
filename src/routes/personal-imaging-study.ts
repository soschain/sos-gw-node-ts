import { json, raw, Router, type NextFunction, type Request, type Response } from 'express';
import { IssueType } from 'fhir-data-utils-ts';
import { IssueLevel, type IssueTypeCode } from 'fhir-data-utils-ts/operation-outcome';
import {
  dicomMediaType,
  isDicomUid,
  isPersonalImagingStudySubject,
  maxDicomInstanceBytes,
  personalImagingStudyCompleteAction,
  personalImagingStudyImportAction,
  personalImagingStudyResourcePath,
} from 'sos-data-utils-ts/personal-imaging-study-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { ImagingStudyImportManager, ImagingStudyScope } from '../managers/ImagingStudyImportManager';
import { createOperationOutcome } from '../utils/outcome';

type RequestAuthority = Readonly<{ bearer: string; tenantId: string; jurisdiction: string; sector: string; subjectDid: string }>;
type Runtime = Readonly<{
  authenticate(input: RequestAuthority): Promise<ImagingStudyScope | undefined>;
  manager: Pick<ImagingStudyImportManager, 'start' | 'status' | 'storeInstance' | 'complete' | 'readInstance' | 'list' | 'readStudy'>;
}>;

const base = `/:tenantId/cds-:jurisdiction/v1/:sector${personalImagingStudyResourcePath}`;
const imports = `${base}/${personalImagingStudyImportAction}`;
const pathInstance = '/series/:seriesUid/instances/:instanceUid';
const importJson = json({ limit: '512kb', inflate: false });
const dicomBytes = raw({ type: dicomMediaType, limit: maxDicomInstanceBytes, inflate: false });

export function createPersonalImagingStudyRouter({ authenticate, manager }: Runtime) {
  const router = Router();

  function error(res: Response, status: number, issue: IssueTypeCode, details: string) {
    return res.status(status).json(createOperationOutcome(IssueLevel.Error, issue, details));
  }

  const authorize = async (req: Request, res: Response, next: NextFunction) => {
    res.set('Cache-Control', 'no-store');
    const bearer = /^Bearer (\S+)$/iu.exec(String(req.headers.authorization || ''))?.[1];
    if (!bearer) return error(res, 401, IssueType.Security, 'An authenticated DICOM request is required.');
    const subjectDid = req.query.subject;
    if (!isPersonalImagingStudySubject(subjectDid)) {
      return error(res, 400, IssueType.Invalid, 'An exact subject is required.');
    }
    try {
      const authority = await authenticate({
        bearer, subjectDid, tenantId: String(req.params.tenantId), jurisdiction: String(req.params.jurisdiction),
        sector: String(req.params.sector),
      });
      if (!authority || authority.subjectDid !== subjectDid) return error(res, 403, IssueType.Forbidden, 'DICOM access denied.');
      res.locals.imagingScope = authority;
      next();
    } catch {
      return error(res, 403, IssueType.Forbidden, 'DICOM access denied.');
    }
  };

  function mediaType(expected: string) {
    return (req: Request, res: Response, next: NextFunction) => {
      if (!req.is(expected)) return error(res, 415, IssueType.Invalid, 'Unexpected DICOM request format.');
      next();
    };
  }

  function serve(operation: (req: Request, res: Response, scope: ImagingStudyScope) => Promise<unknown>) {
    return async (req: Request, res: Response) => {
      try {
        await operation(req, res, res.locals.imagingScope);
      } catch (failure) {
        if (failure instanceof ManagerError) {
          if (failure.code === IssueType.Invalid) return error(res, 400, failure.code, failure.message);
          if (failure.code === IssueType.Conflict) return error(res, 409, failure.code, failure.message);
          if (failure.code === IssueType.NotFound) return error(res, 404, failure.code, 'ImagingStudy not found.');
        }
        return error(res, 503, IssueType.Exception, 'ImagingStudy service unavailable.');
      }
    };
  }

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/_import:
   *   post:
   *     summary: Open or resume a personal DICOM study import
   *     description: The registered controller needs an exact subject-pinned ImagingStudy scope. The manifest declares the instances that must be stored before registration.
   *     parameters:
   *       - { name: tenantId, in: path, required: true, schema: { type: string } }
   *       - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *       - { name: sector, in: path, required: true, schema: { type: string } }
   *       - { name: subject, in: query, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema: { type: object, required: [resource, manifest] }
   *           examples:
   *             imagingStudy: { $ref: '#/components/examples/PersonalImagingStudyImport' }
   *     responses:
   *       '200': { description: Import identifier and verified receipt status }
   *       '400': { description: Invalid ImagingStudy claims or manifest }
   *       '403': { description: Subject controller access denied }
   *       '409': { description: A different manifest already owns the import }
   */
  router.post(imports, authorize, mediaType('application/json'), importJson, serve(async (req, res, scope) => {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(key => key !== 'resource' && key !== 'manifest')) {
      return error(res, 400, IssueType.Invalid, 'Invalid ImagingStudy import.');
    }
    return res.json(await manager.start(scope, body.resource, body.manifest));
  }));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/_import/{id}:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: id, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   get:
   *     summary: Read receipt status for a personal DICOM import
   *     responses:
   *       '200': { description: Import status with the verified received instance identifiers }
   *       '403': { description: Subject controller access denied }
   *       '404': { description: Import not found }
   */
  router.get(`${imports}/:id`, authorize, serve(async (req, res, scope) =>
    res.json(await manager.status(scope, String(req.params.id)))));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/_import/{id}/series/{seriesUid}/instances/{instanceUid}:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: id, in: path, required: true, schema: { type: string } }
   *     - { name: seriesUid, in: path, required: true, schema: { type: string } }
   *     - { name: instanceUid, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   put:
   *     summary: Persist one original DICOM instance for an open import
   *     requestBody:
   *       required: true
   *       content:
   *         application/dicom:
   *           schema: { type: string, format: binary }
   *     responses:
   *       '204': { description: Verified instance stored or identical receipt already committed }
   *       '400': { description: DICOM instance absent from or inconsistent with the manifest }
   *       '403': { description: Subject controller access denied }
   *       '409': { description: Instance identifier already used for different content }
   *       '415': { description: Unsupported request media type }
   */
  router.put(`${imports}/:id${pathInstance}`, authorize, mediaType(dicomMediaType), dicomBytes, serve(async (req, res, scope) => {
    const { seriesUid, instanceUid } = req.params;
    if (!isDicomUid(seriesUid) || !isDicomUid(instanceUid) || !Buffer.isBuffer(req.body)) {
      return error(res, 400, IssueType.Invalid, 'An original DICOM image instance is required.');
    }
    await manager.storeInstance(scope, String(req.params.id), { seriesUid, instanceUid }, req.body);
    return res.status(204).end();
  }));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/_import/{id}/_complete:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: id, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   post:
   *     summary: Register a personal ImagingStudy after all declared instances are stored
   *     responses:
   *       '200': { description: Registered claims-first ImagingStudy }
   *       '403': { description: Subject controller access denied }
   *       '409': { description: One or more declared instances are missing }
   */
  router.post(`${imports}/:id/${personalImagingStudyCompleteAction}`, authorize, serve(async (req, res, scope) =>
    res.json(await manager.complete(scope, String(req.params.id)))));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   get:
   *     summary: List registered personal ImagingStudies for the exact subject
   *     responses:
   *       '200': { description: Page of claims-first ImagingStudy records and optional continuation cursor }
   *       '403': { description: Subject controller access denied }
   */
  router.get(base, authorize, serve(async (req, res, scope) => {
    const { after } = req.query;
    if (after !== undefined && typeof after !== 'string') return error(res, 400, IssueType.Invalid, 'Invalid ImagingStudy cursor.');
    return res.json(await manager.list(scope, after));
  }));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/{id}:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: id, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   get:
   *     summary: Read a registered personal ImagingStudy and its instance manifest
   *     responses:
   *       '200': { description: Claims-first ImagingStudy with the protected series and instance identifiers }
   *       '403': { description: Subject controller access denied }
   *       '404': { description: Registered study not found }
   */
  router.get(`${base}/:id`, authorize, serve(async (req, res, scope) =>
    res.json(await manager.readStudy(scope, String(req.params.id)))));

  /**
   * @openapi
   * /{tenantId}/cds-{jurisdiction}/v1/{sector}/individual/org.hl7.fhir.api/ImagingStudy/{id}/instances/{instanceUid}:
   *   parameters:
   *     - { name: tenantId, in: path, required: true, schema: { type: string } }
   *     - { name: jurisdiction, in: path, required: true, schema: { type: string } }
   *     - { name: sector, in: path, required: true, schema: { type: string } }
   *     - { name: id, in: path, required: true, schema: { type: string } }
   *     - { name: instanceUid, in: path, required: true, schema: { type: string } }
   *     - { name: subject, in: query, required: true, schema: { type: string } }
   *   get:
   *     summary: Retrieve one authorized original instance from a registered personal ImagingStudy
   *     responses:
   *       '200':
   *         description: Authenticated original instance
   *         content:
   *           application/dicom:
   *             schema: { type: string, format: binary }
   *       '403': { description: Subject controller access denied }
   *       '404': { description: Registered instance not found }
   */
  router.get(`${base}/:id/instances/:instanceUid`, authorize, serve(async (req, res, scope) => {
    const { instanceUid } = req.params;
    if (!isDicomUid(instanceUid)) return error(res, 400, IssueType.Invalid, 'Invalid DICOM instance UID.');
    const bytes = await manager.readInstance(scope, String(req.params.id), instanceUid);
    res.set('X-Content-Type-Options', 'nosniff').type(dicomMediaType).send(bytes);
  }));
  return router;
}
