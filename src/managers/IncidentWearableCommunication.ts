import { CommunicationClaim } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import {
  IncidentWearableCommunicationReference,
  readIncidentWearableLinkCommand,
} from 'sos-data-utils-ts/incident-device-observation';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IncidentDeviceHttpRuntime } from '../routes/incident-device';
import type { requireRegisteredIndividualController } from '../utils/appointment-scheduling-authority';

export type IncidentWearableCommunicationRuntime = Pick<IncidentDeviceHttpRuntime, 'authenticate' | 'link'> & {
  authorizeController(job: JobRequest): ReturnType<typeof requireRegisteredIndividualController>;
};

export async function processIncidentWearableLink(
  job: JobRequest,
  claims: Readonly<Record<string, string>>,
  runtime: IncidentWearableCommunicationRuntime,
): Promise<string> {
  const operationId = claims[CommunicationClaim.Identifier];
  const subjectDid = claims[CommunicationClaim.Subject];
  const encoded = claims[CommunicationClaim.ContentAttachmentData];
  if (!operationId || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(operationId)
    || !subjectDid || !encoded || encoded.length > 2048
    || claims[CommunicationClaim.Status] !== 'completed'
    || claims[CommunicationClaim.ContentReference] !== IncidentWearableCommunicationReference
    || claims[CommunicationClaim.ContentAttachmentType] !== 'application/json') {
    throw new ManagerError('Invalid incident wearable link claims.', IssueType.Invalid);
  }
  let unit: ReturnType<typeof readIncidentWearableLinkCommand>;
  try {
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) throw new TypeError('Invalid base64.');
    const json = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    unit = readIncidentWearableLinkCommand(JSON.parse(json));
  } catch {
    throw new ManagerError('Invalid incident wearable link attachment.', IssueType.Invalid);
  }

  const denied = () => new ManagerError('The incident wearable link is not authorized.', IssueType.Forbidden);
  const { tenantId, jurisdiction, sector, content } = job;
  const bearerEvidence = content?.meta?.bearer;
  const authorization = bearerEvidence && 'token' in bearerEvidence ? bearerEvidence.token : undefined;
  const bearer = typeof authorization === 'string' ? /^Bearer (\S+)$/iu.exec(authorization)?.[1] : undefined;
  if (!tenantId || !jurisdiction || !sector || !bearer || !content || !('client_id' in content)) throw denied();

  const controller = await runtime.authorizeController(job);
  if (controller.subjectReference !== subjectDid) throw denied();
  const scope = { tenantId, jurisdiction, sector, subjectDid };
  const identity = await runtime.authenticate({ ...scope, bearer, operation: 'link' });
  if (!identity || identity.actorDid !== content.iss || identity.clientId !== content.client_id) throw denied();

  const { deviceId, label } = unit;
  await runtime.link({ ...scope, ...identity }, { deviceId, label });
  return operationId;
}
