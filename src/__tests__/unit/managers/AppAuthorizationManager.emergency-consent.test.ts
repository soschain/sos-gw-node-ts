// Flow contract: a tenant-signed emergency SMART token needs current consent
// on every verification. An inactive incident denies the same unexpired token.
import { createHash, randomUUID } from 'node:crypto';
import express from 'express';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { emergencyConsentStorageId } from 'sos-sdk-node-ts/emergency-access';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { AppAuthorizationManager } from '../../../managers/AppAuthorizationManager';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { buildDeterministicSignedJwt } from '../../utils/deterministic-jwt-fixtures';
import { getTenantVaultId } from '../../../utils/tenant';
import { getIndividualSectionId } from '../../../utils/individual-sections';
import { AsyncResponseStoreMem } from '../../../adapters/async-response-store.mem';
import { createApiRouter } from '../../../routes/api';
import { emergencySummaryResponseId } from '../../../services/async-job-submission';
import { invokeExpress } from '../../integration/helpers/invokeExpress';

describe('current emergency SMART consent', () => {
  it('rejects the same signed token after its incident consent is revoked', async () => {
    const sector = 'animal-care';
    const tenantId = example.tenantId;
    const vaultId = getTenantVaultId(sector, tenantId);
    const issuer = example.didWeb + ':index';
    const patient = issuer + ':individual:multibase:synthetic-patient';
    const actor = example.didWeb + ':employee:synthetic-veterinarian';
    const incidentId = example.resourceUuid;
    const consentId = example.wearableUuid;
    const now = Math.floor(Date.now() / 1000);
    const scope = buildScopeSmartCompositionAccess({ subjectDid: patient, sections: ['*'] });
    const repository = new VaultMemRepository();
    const notificationHash = createHash('sha256').update('synthetic-notification').digest('hex');
    const consent = {
      id: emergencyConsentStorageId(tenantId, sector, actor, patient, incidentId),
      [ClaimConsent.identifier]: `urn:uuid:${consentId}`,
      [ClaimConsent.status]: ConsentStatuses.Active,
      [ClaimConsent.decision]: ConsentDecisions.Permit,
      [ClaimConsent.subject]: patient,
      [ClaimConsent.actorIdentifier]: actor,
      [ClaimConsent.eventBasedOn]: `urn:sha256:${createHash('sha256').update(incidentId).digest('hex')}`,
      [ClaimConsent.purpose]: HealthcareConsentPurposes.EmergencyTreatment,
      [ClaimConsent.action]: scope,
      [ClaimConsent.periodStart]: new Date((now - 10) * 1000).toISOString(),
      [ClaimConsent.periodEnd]: new Date((now + 90) * 1000).toISOString(),
      notificationIdHash: notificationHash,
    };
    const section = getIndividualSectionId(patient, 'emergency_consents');
    await repository.put(vaultId, [consent], section);
    const { compactToken, publicJwk } = await buildDeterministicSignedJwt({
      seed: example.resourceUuid, purpose: 'local-emergency-consent-test',
      payload: {
        iss: issuer, aud: issuer, sub: actor, scope, iat: now, nbf: now, exp: now + 60, jti: randomUUID(),
        purpose: HealthcareConsentPurposes.EmergencyTreatment, emergency: true, ledger_verified: true,
        acr: 'urn:antifraud:acr:openid4vp:employee', client_id: 'synthetic-registered-client',
        emergency_consent_id: consentId, break_glass_incident_id: incidentId,
        break_glass_authorization_id: example.organizationScopedResources.serviceUuid,
      },
    });
    const manager = new AppAuthorizationManager(repository,
      { verify: async () => ({ valid: false }) }, { getPublicVerificationKey: async () => publicJwk } as any, {} as any);
    await expect(manager.verifySmartAccessToken(compactToken, { vaultId })).resolves.toMatchObject({ valid: true });

    const app = express();
    const responses = new AsyncResponseStoreMem();
    const route = `/${tenantId}/cds-ES/v1/${sector}/individual/org.hl7.fhir.api/Communication/_batch-response`;
    const authorization = `Bearer ${compactToken}`;
    const thid = 'synthetic-emergency-summary';
    const responseId = emergencySummaryResponseId(route, authorization, thid);
    responses.set(responseId, { status: 'PENDING', vaultId });
    app.use(express.json());
    app.use(createApiRouter({} as any, {
      tenantExists: async () => true,
      getCollectionName: async () => vaultId,
    } as any, {} as any, responses, repository, {} as any, example.httpsBaseUrl, manager));
    const poll = () => invokeExpress(app, {
      method: 'POST', url: route,
      headers: { authorization, 'content-type': 'application/json' }, body: { thid },
    });
    expect((await poll()).status).toBe(202);

    await repository.put(vaultId, [{ ...consent, [ClaimConsent.status]: ConsentStatuses.Inactive }], section);
    await expect(manager.verifySmartAccessToken(compactToken, { vaultId })).rejects.toThrow('No current emergency consent');
    responses.set(responseId, { status: 'COMPLETED', vaultId, result: 'synthetic-response' });
    expect((await poll()).status).toBe(403);
  });
});
