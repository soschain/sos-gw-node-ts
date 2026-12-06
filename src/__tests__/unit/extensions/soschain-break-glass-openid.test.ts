// Flow contract: preserve SOSChain break-glass OpenID authorization and make the test green only with the complete real behavior.
import { createHash } from 'node:crypto';
import type { ClearingHouseVerificationRequest } from '../../../services/ClearingHouseService';
import { OpenIdAuthManager } from '../../../managers/OpenIdAuthManager';
import { buildUnsignedProfessionalIdentityVpJwt } from 'sos-data-utils-ts/professional-smart';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD } from 'sos-data-utils-ts/portal-demo-fixtures';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { getTenantVaultId } from '../../../utils/tenant';
import { mockKmsService as sharedKmsServiceMock } from '../../mocks/kms.mock';

describe('SOSChain break-glass SMART integration', () => {
  it.each([
    { kind: 'human', sector: 'health-care', role: HealthcareActorRoles.Paramedic, reasonCode: 'life-threatening' },
    { kind: 'animal', sector: 'animal-care', role: HealthcareActorRoles.Veterinarian, reasonCode: 'animal-emergency' },
  ] as const)('audits the exact indexed patient when a registered responder scans a $kind card', async ({ kind, sector, role, reasonCode }) => {
    const cardDid = SOSCHAIN_PERSONAL_DEMO_HOUSEHOLD.find(card => card.subjectKind === kind)!.uhcId;
    const provider = examples.didWeb;
    const patient = `${provider}:individual:multibase:${examples.resourceUuid}`;
    const actorDid = buildOrganizationEmployeeDidWeb({ organizationDidWeb: provider, role, contactKind: 'phone', contact: examples.phoneE164 });
    const clientId = examples.resourceUuid;
    const authorize = jest.fn().mockResolvedValue({
      authorizationId: clientId, emergencyConsentId: examples.wearableUuid,
      expiresAt: new Date(Date.now() + 120_000).toISOString(), lifetimeSeconds: 120,
    });
    const createCompactJws = jest.fn().mockResolvedValue(examples.resourceUuid);
    const resolveClinicalDevicePatient = jest.fn().mockResolvedValue({ reference: patient, kind: kind === 'human' ? 'person' : 'animal' });
    const manager = new OpenIdAuthManager({
      getPublicVerificationKey: async () => ({ kid: clientId }), createCompactJws,
    } as any, {
      tenantExists: async () => true, getDidDocument: async () => ({ id: provider }),
    } as any, { getContainersInSection: async () => [] } as any, {
      async verifyVpToken(request: ClearingHouseVerificationRequest) {
        return { acr: professionalAssurance, ledgerVerified: true,
          vpHash: createHash('sha256').update(request.vpToken).digest('hex') };
      },
    } as any, { authorize }, { resolveClinicalDevicePatient });
    const verifyClient = jest.spyOn(manager as any, 'validateClientAssertion').mockResolvedValue({ clientId });
    const readScope = (did: string) => buildScopeSmartCompositionAccess({ subjectDid: did, sections: ['*'] });
    const body = {
      sub: actorDid, scope: readScope(cardDid), purpose: HealthcareConsentPurposes.EmergencyTreatment,
      vp_token: buildUnsignedProfessionalIdentityVpJwt({ clientId, actorDid, role }), acr_values: professionalAssurance,
      break_glass: { incidentId: examples.wearableUuid, subjectKind: kind, reasonCode,
        justification: 'Immediate access is needed to avoid serious harm.' },
    };
    const process = (request = body) => manager.process({
      tenantId: examples.tenantId, jurisdiction: 'CA-BC', sector, section: 'identity', format: 'openid',
      resourceType: 'smart', action: 'token', createdAtTimestamp: Date.now(),
      content: { thid: clientId, iss: actorDid, aud: provider, body: request },
    } as any);

    await expect(process()).resolves.toMatchObject({ body: { subject: patient, scope: readScope(patient), emergency: true } });
    expect(resolveClinicalDevicePatient).toHaveBeenCalledWith({ vaultId: getTenantVaultId(sector, examples.tenantId), subjectDid: cardDid });
    expect(authorize).toHaveBeenCalledWith(expect.objectContaining({ subjectDid: patient, requestedScope: readScope(patient) }));
    expect(createCompactJws.mock.calls[0][0]).toMatchObject({ scope: readScope(patient) });

    authorize.mockClear();
    await expect(process({ ...body, scope: body.scope.replace('.rs?', '.cruds?') })).rejects.toThrow(/printed card/u);
    expect(authorize).not.toHaveBeenCalled();
    resolveClinicalDevicePatient.mockResolvedValue(undefined);
    await expect(process()).rejects.toThrow(/active patient/u);
    expect(authorize).not.toHaveBeenCalled();
    verifyClient.mockResolvedValue(undefined);
    resolveClinicalDevicePatient.mockClear();
    await expect(process()).rejects.toThrow(/registered.*break-glass/u);
    expect(resolveClinicalDevicePatient).not.toHaveBeenCalled();
  });

  it('issues a short emergency token only after the extension authorizer records the exception', async () => {
    const actorDid = 'did:web:provider.example:employee:doctor@example.org:ISCO-08|2211';
    const subjectDid = 'did:web:soschain-gw.unid.online:individual:123';
    const vpToken = buildUnsignedProfessionalIdentityVpJwt({ clientId: actorDid, actorDid, role: 'ISCO-08|2211' });
    const authorize = jest.fn().mockResolvedValue({
      authorizationId: 'authorization-123', issuedAt: '2026-08-26T12:00:00.000Z',
      expiresAt: '2026-08-26T12:10:00.000Z', lifetimeSeconds: 600,
      auditAssetId: 'soschain-break-glass:authorization-123', notificationId: 'notification-123',
    });
    const now = Math.floor(Date.parse('2026-08-26T12:00:00.000Z') / 1000);
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(now * 1000);
    try {
      const manager = new OpenIdAuthManager(
        {
          getPublicVerificationKey: jest.fn().mockResolvedValue({ kid: 'tenant-key', alg: 'ES384' }),
          signWithManagedKey: jest.fn().mockResolvedValue({ signatures: [{ signature: 'signature' }] }),
          createCompactJws: jest.fn(sharedKmsServiceMock.createCompactJws.getMockImplementation()),
        } as any,
        { tenantExists: jest.fn().mockResolvedValue(true), getDidDocument: jest.fn().mockResolvedValue({ id: 'did:web:soschain-gw.unid.online' }) } as any,
        { getContainersInSection: jest.fn().mockResolvedValue([]) } as any,
        { verifyVpToken: jest.fn().mockImplementation(async (request: ClearingHouseVerificationRequest) => ({ acr: 'urn:antifraud:acr:openid4vp:employee', amr: ['openid4vp', 'vc'], vpHash: createHash('sha256').update(request.vpToken).digest('hex'), ledgerVerified: true })) } as any,
        { authorize },
      );

      const response = await manager.process({
        tenantId: 'municipal-service', jurisdiction: 'ES', sector: 'health-care', section: 'identity', format: 'openid',
        resourceType: 'smart', action: 'token', id: '', sequence: 0, status: 'DRAFT', createdAtTimestamp: Date.now(),
        content: { thid: 'emergency-token-123', iss: actorDid, aud: 'did:web:soschain-gw.unid.online', body: {
          sub: actorDid,
          scope: `organization/Composition.rs?subject=${subjectDid}&section=allergies,medications`,
          purpose: 'EMERGENCY', expires_in: 1200, vp_token: vpToken,
          acr_values: 'urn:antifraud:acr:openid4vp:employee',
          break_glass: { incidentId: 'incident-123', subjectKind: 'human', reasonCode: 'life-threatening', justification: 'Immediate access is needed to avoid serious harm.' },
        } },
      } as any);

      expect(authorize).toHaveBeenCalledWith(expect.objectContaining({ routeSector: 'health-care', subjectDid, professionalRole: 'ISCO-08|2211' }));
      expect(response.body).toMatchObject({ emergency: true, break_glass_authorization_id: 'authorization-123', expires_in: 600 });
      const payload = JSON.parse(Buffer.from(String(response.body.access_token).split('.')[1], 'base64url').toString('utf8'));
      expect(payload).toMatchObject({ emergency: true, break_glass_authorization_id: 'authorization-123', break_glass_incident_id: 'incident-123' });
    } finally {
      nowSpy.mockRestore();
    }
  });
});
