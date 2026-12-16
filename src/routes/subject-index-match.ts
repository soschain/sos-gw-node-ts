import { createHash, timingSafeEqual } from 'node:crypto';
import { json, Router } from 'express';
import { Format } from 'sos-data-utils-ts/bff-wire-contract';
import type { SubjectIndexAccessManager, SubjectIndexResolutionRequest } from '../managers/SubjectIndexAccessManager';
import { authorizeSubjectIndexLaunch, configureSubjectIndexLaunchAuthorization, identifierCandidates,
  readSubjectIndexRecord, type SubjectIndexLaunchAuthorization } from '../utils/subject-index-launch-authorization';

export type SubjectIndexMatchOptions = SubjectIndexLaunchAuthorization & Readonly<{
  serviceToken: string;
  resolve: (input: SubjectIndexResolutionRequest) => ReturnType<SubjectIndexAccessManager['resolve']>;
}>;

const digest = (value: string) => createHash('sha256').update(value).digest();

/**
 * @openapi
 * /ehr-patient-matches/resolve:
 *   post:
 *     summary: Resolve a selected chart through the authorized subject index
 *     description: Private service operation. Requires a configured and authenticated source application. Applies current controller consent and returns only an eligible match reference.
 *     security:
 *       - BearerAuth: []
 *     parameters:
 *       - in: query
 *         name: summaryFormat
 *         schema:
 *           type: string
 *           enum: [org.hl7.fhir.r4]
 *         description: Request a native FHIR R4 document in the authorized match response.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [launch, identity, organization, assignment, identifiers]
 *           examples:
 *             synthetic:
 *               $ref: '#/components/examples/SubjectIndexMatch'
 *     responses:
 *       '200':
 *         description: Authorized match with the consented clinical summary, no exact link, or ambiguous candidates.
 *       '400':
 *         description: Unsupported summary format.
 *       '401':
 *         description: Missing or invalid service credential.
 *       '403':
 *         description: Source evidence or controller permission did not authorize this operation.
 *       '503':
 *         description: Verification or indexing service unavailable.
 */
export function createSubjectIndexMatchRouter(options: SubjectIndexMatchOptions) {
  const router = Router();
  if (options.serviceToken.length < 32 || /\s/u.test(options.serviceToken)) throw new Error('subject_index_service_credential_invalid');
  const expectedTokenDigest = digest(options.serviceToken);
  router.post('/ehr-patient-matches/resolve', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    const token = /^Bearer (\S+)$/i.exec(req.get('authorization') ?? '')?.[1];
    if (!token || !timingSafeEqual(digest(token), expectedTokenDigest)) {
      res.status(401).json({ status: 'denied' });
      return;
    }
    next();
  }, json({ limit: '24kb' }), async (req, res) => {
    const deny = () => res.status(403).json({ status: 'denied' });
    try {
      const { summaryFormat } = req.query;
      if (summaryFormat !== undefined && summaryFormat !== Format.FHIR_R4) {
        return res.status(400).json({ status: 'invalid-format' });
      }
      const body = readSubjectIndexRecord(req.body);
      const authority = await authorizeSubjectIndexLaunch(body, options);
      if (!authority) return deny();
      const identifiers = identifierCandidates(body?.identifiers, authority.profile);
      if (!identifiers) return deny();
      const { actor, purpose, profile } = authority;
      const result = await options.resolve({ actor, purpose, identifiers, sections: profile.sections,
        ...(summaryFormat && { summaryFormat }),
      });
      if (result.status === 'denied') return deny();
      if (result.status !== 'matched') return res.json({ status: result.status });
      return res.json({
        status: result.status,
        subjectReference: result.subjectReference,
        indexProviderDid: result.indexProviderDid,
        summary: result.summary,
        ...('summaryFormat' in result && { summaryFormat: result.summaryFormat }),
      });
    } catch {
      return res.status(503).json({ status: 'unavailable' });
    }
  });
  return router;
}

export function configureSubjectIndexMatchRouter(
  resolve: SubjectIndexMatchOptions['resolve'] | undefined,
  network: SubjectIndexMatchOptions['network'],
) {
  const serviceToken = process.env.SUBJECT_INDEX_MATCH_SERVICE_TOKEN;
  if (!serviceToken || !resolve) return undefined;
  const authorization = configureSubjectIndexLaunchAuthorization(network);
  return authorization && createSubjectIndexMatchRouter({ ...authorization, serviceToken, resolve });
}
