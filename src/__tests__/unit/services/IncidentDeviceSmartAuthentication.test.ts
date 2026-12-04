// Flow contract: the Gateway derives the wearable actor from an exact tenant and subject-pinned SMART token and preserves the incident constraint.
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { createIncidentDeviceSmartAuthentication } from '../../../services/IncidentDeviceSmartAuthentication';

const subjectDid = `${example.didWeb}:individual:subject`;
const request = {
  tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care',
  operation: 'latest' as const, subjectDid, incidentId: 'synthetic-incident',
  bearer: 'synthetic-signed-smart-token',
};
const issuer = example.didWeb;
const actorDid = 'did:web:example.invalid:responder';
const clientId = 'synthetic-client';
const scopeFor = (subject: string, permission = 'r', section: string = HealthcareCoreSections.VitalSigns.attributeValue) =>
  `organization/Composition.${permission}?${new URLSearchParams({ subject, section })}`;
const verified = { iss: issuer, aud: issuer, sub: actorDid, client_id: clientId, ledger_verified: true, scope: scopeFor(subjectDid) };

function fixture(verifyCurrentReadConsent?: NonNullable<Parameters<typeof createIncidentDeviceSmartAuthentication>[0]['verifyCurrentReadConsent']>) {
  const verify = jest.fn<(bearer: string, vaultId: string) => Promise<Record<string, unknown>>>().mockResolvedValue(verified);
  const authenticate = createIncidentDeviceSmartAuthentication({
    resolveTenant: async input => input.tenantId === request.tenantId ? { vaultId: 'test-vault', issuer } : undefined,
    verify, requireLedgerVerification: true, verifyCurrentReadConsent,
  });
  return { authenticate, verify };
}

it('uses only the signed actor and registration from the selected tenant', async () => {
  const { authenticate, verify } = fixture();
  await expect(authenticate(request)).resolves.toEqual({ actorDid, clientId });
  expect(verify).toHaveBeenCalledWith(request.bearer, 'test-vault');
  await expect(authenticate({ ...request, tenantId: 'different-tenant' })).resolves.toBeUndefined();
  expect(verify).toHaveBeenCalledTimes(1);
});

it('rejects a foreign subject, wildcard, wrong role operation, unrelated section and foreign incident', async () => {
  const { authenticate, verify } = fixture();
  const denials = [
    { scope: scopeFor(`${subjectDid}-different`) },
    { scope: scopeFor('*') },
    { scope: scopeFor(subjectDid, 'c') },
    { scope: scopeFor(subjectDid, 'r', HealthcareCoreSections.AllergiesAndIntolerances.attributeValue) },
    { scope: scopeFor(subjectDid, 'r', '*') },
    { emergency: true, break_glass_incident_id: 'other-incident' },
    { iss: 'did:web:example.invalid:foreign-issuer' },
    { ledger_verified: false },
  ];
  for (const denial of denials) {
    verify.mockResolvedValueOnce({ ...verified, ...denial });
    await expect(authenticate(request)).resolves.toBeUndefined();
  }
  await expect(authenticate({ ...request, operation: 'capture' })).resolves.toBeUndefined();
});

it('permits the exact registered Personal controller proof for capture only', async () => {
  const { authenticate, verify } = fixture();
  const registeredController = {
    ...verified, ledger_verified: false, scope: scopeFor(subjectDid, 'cru'),
    acr: 'urn:antifraud:acr:openid4vp:individual',
    amr: ['dcr', 'private_key_jwt', 'individual_controller'],
  };
  verify.mockResolvedValue(registeredController);
  await expect(authenticate({ ...request, operation: 'capture' })).resolves.toEqual({ actorDid, clientId });
  await expect(authenticate(request)).resolves.toBeUndefined();
  verify.mockResolvedValue({ ...registeredController, amr: ['dcr', 'private_key_jwt'] });
  await expect(authenticate({ ...request, operation: 'capture' })).resolves.toBeUndefined();
});

it('rechecks current consent even when an ordinary read SMART token is still valid', async () => {
  const verifyCurrentReadConsent = jest.fn(async () => false);
  const { authenticate, verify } = fixture(verifyCurrentReadConsent);
  verify.mockResolvedValue({ ...verified, consent_ids: [example.resourceUuid] });
  await expect(authenticate(request)).resolves.toBeUndefined();
  expect(verifyCurrentReadConsent).toHaveBeenCalledWith(expect.objectContaining({
    tokenIssuer: issuer, tokenSubject: actorDid, tokenScope: scopeFor(subjectDid), consentIdentifiers: [example.resourceUuid],
  }));
  verifyCurrentReadConsent.mockResolvedValue(true);
  await expect(authenticate(request)).resolves.toEqual({ actorDid, clientId });
});
