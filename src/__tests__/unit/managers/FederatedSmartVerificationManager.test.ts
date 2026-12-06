// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.

import { createHash } from 'node:crypto';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { EXAMPLE_DEVICE_CLIENT_ID, EXAMPLE_EMPLOYEE_DEVICE_CLIENT_ID_PRIMARY, EXAMPLE_SUBJECT_DID } from 'sos-data-utils-ts/gateway-flow-examples';
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes';
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { SmartIntrospectionExtensionFields } from 'sos-data-utils-ts/smart-authorization-profile';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';
import { professionalAssurance } from '../../../services/LedgerPresentationVerifier';
import { buildDeterministicSignedJwt } from '../../utils/deterministic-jwt-fixtures';
import { FederatedSmartVerificationManager } from '../../../managers/FederatedSmartVerificationManager';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from '../../../managers/ITenantsManager';
import type { IVaultRepository } from '../../../database/repositories/vault/vault.repository';
import type { IClearingHouseService } from '../../../services/ClearingHouseService';
import { ReplayProtectionStoreMem } from '../../../adapters/replay-protection-store';

const INDEX_PROVIDER_DID = 'did:web:index.example';
const CUSTODIAN_TENANT_DID = 'did:web:custodian.example';
const PROFESSIONAL_DID = 'did:web:clinic.example:professional:doctor';
const PROFESSIONAL_PRESENTATION = 'professional.presentation.compact';
const CONSENT_IDENTIFIER = 'urn:uuid:fedcba98-7654-4321-aaaa-0123456789ab';
const FIXED_NOW_SECONDS = 1_798_761_600;

function encodeKmsFixture(payload: Record<string, unknown>, header: Record<string, unknown>): string {
  return `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.signature`;
}

describe('FederatedSmartVerificationManager', () => {
  it.each([false, true])('preserves the original authorization in the signed RFC 9701 response (emergency=%s)', async emergency => {
    const verifyAudience = `${CUSTODIAN_TENANT_DID}/identity/openid/smart/token/_verify`;
    const createClientAssertion = (jti: string) => buildDeterministicSignedJwt({
      seed: EXAMPLE_DEVICE_CLIENT_ID, purpose: 'federated-smart-client-assertion',
      payload: { iss: EXAMPLE_DEVICE_CLIENT_ID, sub: EXAMPLE_DEVICE_CLIENT_ID, aud: verifyAudience,
        iat: FIXED_NOW_SECONDS, exp: FIXED_NOW_SECONDS + 300, jti },
    });
    const clientAssertionFixture = await createClientAssertion('ehr-client-assertion-jti');
    const scope = buildScopeSmartCompositionAccess({
      subjectDid: EXAMPLE_SUBJECT_DID,
      sections: emergency ? ['*'] : [HealthcareCoreSections.AllergiesAndIntolerances.attributeValue],
      accessVerb: 'rs',
    });
    const presentationHash = createHash('sha256').update(PROFESSIONAL_PRESENTATION, 'utf8').digest('hex');
    const purpose = emergency ? HealthcareConsentPurposes.EmergencyTreatment : HealthcareConsentPurposes.Treatment;
    const authorization = emergency ? { emergency: true, emergency_consent_id: example.wearableUuid,
      break_glass_incident_id: example.resourceUuid, break_glass_authorization_id: example.organizationScopedResources.serviceUuid }
      : { consent_ids: [CONSENT_IDENTIFIER] };
    const foreignTokenFixture = await buildDeterministicSignedJwt({
      seed: 'federated-smart-index-provider',
      purpose: 'index-smart-token',
      payload: {
        iss: INDEX_PROVIDER_DID,
        aud: INDEX_PROVIDER_DID,
        sub: PROFESSIONAL_DID,
        scope,
        purpose,
        acr: professionalAssurance,
        client_id: EXAMPLE_EMPLOYEE_DEVICE_CLIENT_ID_PRIMARY,
        iat: FIXED_NOW_SECONDS,
        nbf: FIXED_NOW_SECONDS,
        exp: FIXED_NOW_SECONDS + 300,
        jti: 'index-smart-token-jti',
        vp_token: PROFESSIONAL_PRESENTATION,
        vp_hash: presentationHash,
        ledger_verified: true,
        ...authorization,
      },
    });

    const kmsService = {
      getPublicVerificationKey: jest.fn().mockResolvedValue({ kid: `${CUSTODIAN_TENANT_DID}#comm-sig` }),
      unprotectConfidentialData: jest.fn().mockResolvedValue({
        clientId: EXAMPLE_DEVICE_CLIENT_ID,
        jwks: { keys: [clientAssertionFixture.publicJwk] },
      }),
      createCompactJws: jest.fn(async (payload: Record<string, unknown>, _kid: string, _vault: string, _purpose: string, header: Record<string, unknown>) =>
        encodeKmsFixture(payload, header)),
    } as unknown as jest.Mocked<IKmsService>;
    const tenantsManager = {
      tenantExists: jest.fn().mockResolvedValue(true),
      isTenantOperational: jest.fn().mockResolvedValue(true),
      getTenantJurisdiction: jest.fn().mockResolvedValue('ES'),
      getDidDocument: jest.fn().mockResolvedValue({ id: CUSTODIAN_TENANT_DID }),
    } as unknown as jest.Mocked<ITenantsManager>;
    const vaultRepository = {
      get: jest.fn().mockResolvedValue({ status: 'active', content: {} }),
    } as unknown as jest.Mocked<IVaultRepository>;
    const clearingHouseService = {
      verifyVpToken: jest.fn().mockResolvedValue({
        acr: 'urn:antifraud:acr:openid4vp:employee',
        amr: ['openid4vp', 'vc'],
        vpHash: presentationHash,
        ledgerVerified: true,
      }),
    } as jest.Mocked<IClearingHouseService>;

    const manager = new FederatedSmartVerificationManager({
      kmsService,
      tenantsManager,
      vaultRepository,
      clearingHouseService,
      replayProtectionStore: new ReplayProtectionStoreMem(),
      now: () => FIXED_NOW_SECONDS,
      trustedIndexProviderIssuers: () => new Set([INDEX_PROVIDER_DID]),
      resolveIssuerDidDocument: jest.fn().mockResolvedValue({
        id: INDEX_PROVIDER_DID,
        verificationMethod: [{
          id: String(foreignTokenFixture.publicJwk.kid),
          type: 'JsonWebKey2020',
          controller: INDEX_PROVIDER_DID,
          publicKeyJwk: foreignTokenFixture.publicJwk,
        }],
        assertionMethod: [String(foreignTokenFixture.publicJwk.kid)],
      }),
    });

    const input = {
      tenantId: 'custodian',
      jurisdiction: 'ES',
      sector: 'health-care',
      token: foreignTokenFixture.compactToken,
      tokenTypeHint: 'access_token',
      clientAssertionType: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      clientAssertion: clientAssertionFixture.compactToken,
      requestUrl: verifyAudience,
    };
    await expect(manager.verify({ ...input, jurisdiction: 'CA' })).rejects.toThrow(/jurisdiction/i);
    tenantsManager.isTenantOperational.mockResolvedValueOnce(false);
    await expect(manager.verify(input)).rejects.toThrow(/inactive|operational/i);
    expect(vaultRepository.get).not.toHaveBeenCalled();
    expect(clearingHouseService.verifyVpToken).not.toHaveBeenCalled();
    const result = await manager.verify(input);

    expect(result.active).toBe(true);
    expect(decodeProtectedHeader(result.compactResponse).typ).toBe('token-introspection+jwt');
    const outer = decodeJwt(result.compactResponse) as any;
    expect(outer.iss).toBe(CUSTODIAN_TENANT_DID);
    expect(outer.aud).toBe(EXAMPLE_DEVICE_CLIENT_ID);
    expect(outer.token_introspection).toMatchObject({
      active: true,
      iss: INDEX_PROVIDER_DID,
      aud: INDEX_PROVIDER_DID,
      sub: PROFESSIONAL_DID,
      scope,
      purpose,
      exp: FIXED_NOW_SECONDS + 300,
      jti: 'index-smart-token-jti',
      ...authorization,
      [SmartIntrospectionExtensionFields.VpToken]: PROFESSIONAL_PRESENTATION,
    });
    expect(outer.token_introspection.exp).toBeLessThanOrEqual(FIXED_NOW_SECONDS + 300);
    expect(clearingHouseService.verifyVpToken).toHaveBeenCalledWith(expect.objectContaining({
      tenantDid: CUSTODIAN_TENANT_DID,
      tenantVaultId: 'health-care_custodian',
      authenticatedClientId: EXAMPLE_EMPLOYEE_DEVICE_CLIENT_ID_PRIMARY,
      vpToken: PROFESSIONAL_PRESENTATION,
      tokenIssuer: INDEX_PROVIDER_DID,
      tokenSubject: PROFESSIONAL_DID,
      tokenScope: scope,
      consentIdentifiers: emergency ? [] : [CONSENT_IDENTIFIER],
      ...(emergency && { emergencyGrant: { incidentId: example.resourceUuid, consentId: example.wearableUuid } }),
    }));
    if (emergency) {
      clearingHouseService.verifyVpToken.mockRejectedValueOnce(new Error('The indexed incident consent has expired.'));
      const retry = await createClientAssertion('ehr-client-new-assertion-jti');
      const denied = await manager.verify({ ...input, clientAssertion: retry.compactToken });
      expect(denied.active).toBe(false);
      expect(decodeJwt(denied.compactResponse).token_introspection).toEqual({ active: false });
    }
  });
});
