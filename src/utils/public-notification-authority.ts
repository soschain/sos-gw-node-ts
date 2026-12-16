import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import { OrganizationWorkflowCapabilities } from 'sos-data-utils-ts/organization-workflow-access';
import { canonicalPractitionerRoleFromAuthor } from '../managers/ResearchStudyConsentManager';
import { requireProfessionalOrganizationWorkflow } from './individual-registration-admission';

type PublishingContext = Omit<Parameters<typeof requireProfessionalOrganizationWorkflow>[0], 'capabilityFor' | 'deny'>;

export async function requirePublicNotificationPublisher(context: PublishingContext): Promise<string> {
  const deny = (): never => {
    throw new ManagerError('Current organization public notification publishing authority is required.', IssueType.Forbidden);
  };
  const publisher = await requireProfessionalOrganizationWorkflow({
    ...context,
    capabilityFor: () => OrganizationWorkflowCapabilities.CommunicationRequestCreate,
    deny,
  });
  return canonicalPractitionerRoleFromAuthor(publisher.authorIdentifier) ?? deny();
}
