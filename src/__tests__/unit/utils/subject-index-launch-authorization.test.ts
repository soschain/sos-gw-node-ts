// Flow contract: bind a launch to a registered sender, reverify its ICA organization, and resolve only an approved issuer namespace.
import { describe, expect, it, jest } from '@jest/globals';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { SUBJECT_INDEX_MATCH_EXAMPLE as launch } from '../../../api-examples/subject-index.examples';
import { normalizeConsentActorRole } from '../../../utils/consent';
import {
  authorizeSubjectIndexLaunch, resolveSubjectIndexIdentifier, type SubjectIndexLaunchAuthorization,
} from '../../../utils/subject-index-launch-authorization';

const registered = {
  kind: 'registered-didcomm' as const, actorDid: 'did:web:professional.example.test',
  signedClientId: 'synthetic-bff-client', signingKeyId: 'test-key', signingKeyThumbprint: 'test-thumbprint',
};
const identifier = launch.identifiers[0];

function fixture() {
  const actorRole = HealthcareActorRoles.GeneralistMedicalPractitioner;
  const [coding] = launch.assignment.codes;
  const verifyOrganization = jest.fn<SubjectIndexLaunchAuthorization['verifyOrganization']>(async () => launch.organization);
  const options: SubjectIndexLaunchAuthorization = {
    network: 'test-network',
    now: () => Date.parse(launch.organization.verifiedUntil) - 1_000,
    verifyOrganization,
    profiles: { [launch.identity.issuer]: {
      sector: launch.organization.sector,
      sections: ['LOINC|48765-2'],
      clientPurposes: { [launch.launch.clientId]: HealthcareConsentPurposes.Treatment },
      registeredClients: { [launch.launch.clientId]: { actorDid: registered.actorDid, clientId: registered.signedClientId } },
      roles: { [`${coding.system}|${coding.code}`]: actorRole },
      identifierSystems: {
        [identifier.system]: { codingSystem: identifier.codingSystem, jurisdiction: identifier.jurisdiction },
        'urn:example:other-province': { codingSystem: identifier.codingSystem, jurisdiction: 'CA-ON' },
      },
    } },
  };
  return { options, verifyOrganization };
}

describe('registered SMART subject launch authorization', () => {
  it('uses the identifier issuer independently of the ICA organization jurisdiction', async () => {
    const { options, verifyOrganization } = fixture();
    const result = await authorizeSubjectIndexLaunch(launch, options, registered);
    expect(verifyOrganization).toHaveBeenCalledWith(expect.objectContaining({
      jurisdiction: launch.organization.jurisdiction, domain: launch.organization.domain,
    }));
    expect(result?.actor).toMatchObject({ id: expect.stringMatching(/^urn:sha256:/u),
      role: normalizeConsentActorRole(HealthcareActorRoles.GeneralistMedicalPractitioner, 'professional'),
      organizationDid: launch.organization.organizationDid });
    expect(result).toBeDefined();
    expect(resolveSubjectIndexIdentifier({ system: identifier.system, value: identifier.value }, result!.profile)).toEqual({
      codingSystem: identifier.codingSystem, jurisdiction: identifier.jurisdiction, codeValue: identifier.value,
    });
    expect(resolveSubjectIndexIdentifier({ system: 'urn:example:other-province', value: identifier.value }, result!.profile)?.jurisdiction)
      .toBe('CA-ON');
    expect(resolveSubjectIndexIdentifier({ system: 'urn:example:unapproved', value: identifier.value }, result!.profile))
      .toBeUndefined();
  });

  it('rejects a different registered sender or registration before contacting ICA', async () => {
    const { options, verifyOrganization } = fixture();
    await expect(authorizeSubjectIndexLaunch(launch, options, { ...registered, actorDid: 'did:web:other.example.test' }))
      .resolves.toBeUndefined();
    await expect(authorizeSubjectIndexLaunch(launch, options, { ...registered, signedClientId: 'another-client' }))
      .resolves.toBeUndefined();
    expect(verifyOrganization).not.toHaveBeenCalled();
  });

  it('rejects an independently verified organization in a different jurisdiction', async () => {
    const { options, verifyOrganization } = fixture();
    verifyOrganization.mockResolvedValueOnce({ ...launch.organization, jurisdiction: 'CA-AB' });
    await expect(authorizeSubjectIndexLaunch(launch, options, registered)).resolves.toBeUndefined();
  });
});
