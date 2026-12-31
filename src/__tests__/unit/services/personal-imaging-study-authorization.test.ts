// Flow contract: registered controller authority must be current and pinned to the exact issuer, client, routed vault and selected study subject.
import { jest } from '@jest/globals';
import { buildPersonalImagingStudyScope } from 'sos-data-utils-ts/personal-imaging-study-contract';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { createPersonalImagingStudyAuthorization } from '../../../services/personal-imaging-study-authorization';
import { individualMemberAssurance, registeredIndividualControllerMethods } from '../../../services/registered-individual-member-authority';

it('requires a current controller with an exact subject-pinned grant and rejects broader and mismatched tokens', async () => {
  const issuer = `did:web:${safe.domain}`;
  const request = { bearer: 'token', tenantId: safe.tenantId, jurisdiction: 'CA', sector: 'health-care', subjectDid: `${issuer}:subject` };
  const verifyCurrentController = jest.fn(async () => true);
  const grant = {
    iss: issuer, aud: issuer, sub: `${issuer}:controller`, client_id: 'registered-controller',
    acr: individualMemberAssurance, amr: [...registeredIndividualControllerMethods],
    scope: buildPersonalImagingStudyScope(request.subjectDid),
  };
  const authorize = (claims: Record<string, unknown>) => createPersonalImagingStudyAuthorization({
    async resolveTenant() { return { issuer, vaultId: safe.tenantId, collection: safe.tenantId }; },
    async verify() { return claims; },
    verifyCurrentController,
  })(request);
  for (const claims of [{ ...grant, aud: request.subjectDid }, { ...grant, scope: grant.scope.replace('.crus?', '.cruds?') },
    { ...grant, emergency: true }, { ...grant, amr: [] }, { ...grant, scope: buildPersonalImagingStudyScope(issuer) }]) {
    await expect(authorize(claims)).resolves.toBeUndefined();
  }
  expect(verifyCurrentController).not.toHaveBeenCalled();
  await expect(authorize(grant)).resolves.toEqual({ vaultId: safe.tenantId, collection: safe.tenantId, subjectDid: request.subjectDid });
  expect(verifyCurrentController).toHaveBeenCalledWith({
    vaultId: safe.tenantId, actorDid: grant.sub, clientId: grant.client_id, subjectDid: request.subjectDid,
  });
  verifyCurrentController.mockResolvedValueOnce(false);
  await expect(authorize(grant)).resolves.toBeUndefined();
});
