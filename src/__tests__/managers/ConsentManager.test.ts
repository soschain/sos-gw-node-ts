// Flow contract: preserve actual Consent persistence and revocation, provider/caller/thread reply binding and bare Consent acknowledgements without inventing returned resource IDs; reuse canonical fixtures and types.
import { createHash, randomUUID } from 'crypto';
import { mock, MockProxy } from 'jest-mock-extended';
import { JobRequest, JobStatus } from 'sos-data-utils-ts/confidential-job';
import { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import { ConsentManager } from '../../managers/ConsentManager';
import { IVaultRepository } from '../../database/repositories/vault/vault.repository';
import { BundleJsonApi, BundleEntryRequest, BundleEntryResponse, ErrorEntry } from 'sos-data-utils-ts/bundle-contract';
import { OperationOutcome } from 'fhir-data-utils-ts/operation-outcome';
import { type ConsentRule, ClaimConsent, ConsentStatuses } from 'fhir-data-utils-ts';
import { CONSENT_CREATION_MESSAGE } from '../data/example-payloads';
import { buildConsentRuleStorageKey, expandConsentActorRoles, hashConsentRuleId } from '../../utils/consent';
import { getClaimValue } from '../../utils/claims';
import { knownDomainsReversed, KnownClaimNamespaces } from 'sos-data-utils-ts/gateway-transport-values';
import { getTenantVaultId } from '../../utils/tenant';
import { getIndividualSectionId } from '../../utils/individual-sections';
import type { IBlockchainAdapter } from '../../adapters/IBlockchainAdapter';
import {
  buildConsentRulePrimaryDocument,
  deriveConsentRuleBlockchainStatus,
} from '../../utils/consent-access-blockchain';
import { getJurisdictionGroup } from '../../utils/jurisdiction';
import { ServiceCapability } from 'sos-data-utils-ts/service-capabilities';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';

/**
 * @fileoverview This test suite verifies the functionality of the ConsentManager.
 *
 * @architecture
 * **Mocking Strategy: `jest-mock-extended`**
 *
 * This test suite uses the `jest-mock-extended` library to create type-safe mocks
 * of external dependencies, such as the `IVaultRepository`.
 *
 * **Why this pattern is used:**
 * 1.  **True Unit Testing:** By using `mock<IVaultRepository>()`, we test the `ConsentManager`'s
 *     interaction with the repository *interface* (the contract), not a specific
 *     implementation like `VaultMemRepository`. This isolates the manager's logic.
 * 2.  **Type Safety:** The mock is fully type-safe. If the `IVaultRepository` interface
 *     changes (e.g., a method is added or renamed), TypeScript will raise a
 *     compilation error in this test file, preventing stale tests.
 * 3.  **Avoids Brittle Tests:** The test is not dependent on the internal workings
 *     of `VaultMemRepository`. This means changes to the in-memory repository
 *     won't break the `ConsentManager`'s unit tests, as long as the manager
 *     still respects the `IVaultRepository` contract.
 */
describe('ConsentManager', () => {
  let consentManager: ConsentManager;
  let mockVaultRepository: MockProxy<IVaultRepository>;
  let mockBlockchainAdapter: MockProxy<IBlockchainAdapter>;

  // --- Test Data Setup ---
  const mockTenantId = 'test-tenant';
  const mockSubjectId = 'unified-health-id';
  const mockJurisdiction = 'ES';
  const mockSector = 'test-sector';
  const mockIdentifier = CONSENT_CREATION_MESSAGE.body.entry[0].resource.meta.claims['Consent.identifier'];
  const mockActorIdentifier = CONSENT_CREATION_MESSAGE.body.entry[0].resource.meta.claims['Consent.actor-identifier'];
  const mockAttachmentData = CONSENT_CREATION_MESSAGE.body.entry[0].resource.meta.claims['Consent.attachment-data'];
  const mockAttachmentHash = createHash('sha3-384')
    .update(Buffer.from(mockAttachmentData, 'base64'))
    .digest('hex');
  const mockAttachmentDataBase64 = mockAttachmentData;

  const mockClaims: ConsentRule = {
    ...CONSENT_CREATION_MESSAGE.body.entry[0].resource.meta.claims,
    '@context': 'org.hl7.fhir.api',
    [ClaimConsent.decision]: 'permit',
    [ClaimConsent.subject]: mockSubjectId,
    [ClaimConsent.status]: ConsentStatuses.Active,
  };

  const mockEntry: BundleEntryRequest = {
    type: 'Consent',
    resource: { resourceType: 'Consent', meta: { claims: mockClaims } } as any,
    request: { method: 'POST', url: `/${mockSector}/individual/org.hl7.fhir.api/Consent`},
  };
  const mockBundleJsonApi: BundleJsonApi<BundleEntryRequest> = {
    resourceType: 'Bundle',
    type: 'batch',
    data: [mockEntry],
  };
  const mockDecodedMessage: IDecodedDidcommPayload = {
      jti: randomUUID(),
      type: 'org.hl7.fhir.r4.Bundle',
      thid: randomUUID(),
      iss: 'did:web:app.example.com',
      aud: `did:web:gateway.example.com#v1_${mockSector}_individual_org.hl7.fhir.api_Consent__batch`,
      body: mockBundleJsonApi,
  };
  const mockJobRequest: JobRequest = {
      content: mockDecodedMessage,
      tenantId: mockTenantId,
      jurisdiction: mockJurisdiction,
      sector: mockSector,
      section: 'individual',
      format: KnownClaimNamespaces['org.hl7.fhir.api'],
      resourceType: 'Consent',
      action: '_batch',
      id: randomUUID(),
      status: JobStatus.DRAFT,
      sequence: 0,
      createdAtTimestamp: Date.now(),
  };

  beforeEach(() => {
    // Create a type-safe mock of the repository
    mockVaultRepository = mock<IVaultRepository>();
    mockBlockchainAdapter = mock<IBlockchainAdapter>();
    mockVaultRepository.getAllSections.mockResolvedValue([]);
    mockVaultRepository.listContainersInSection.mockResolvedValue([]);
    mockVaultRepository.get.mockResolvedValue(undefined);
    mockVaultRepository.delete.mockResolvedValue(true);
    // Inject the mock into the manager
    consentManager = new ConsentManager({vaultRepository: mockVaultRepository, blockchainAdapter: mockBlockchainAdapter});
  });

  it('rejects a non-active Consent without materializing a rule or blockchain authorization', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    const request = structuredClone(mockJobRequest);
    const claims = (request.content!.body as any).data[0].resource.meta.claims;
    claims[ClaimConsent.status] = ConsentStatuses.Draft;

    const response = await consentManager.process(request);

    expect((response.body as any).data[0].response.status).toBe('400');
    expect(mockVaultRepository.put).not.toHaveBeenCalled();
    expect(mockBlockchainAdapter.registerConsentAccessBundle).not.toHaveBeenCalled();
  });

  it('persists an inactive update and revokes the corresponding blockchain authorization', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-revoked' });
    const request = structuredClone(mockJobRequest);
    const entry = (request.content!.body as any).data[0];
    entry.request.method = 'PUT';
    entry.resource.meta.claims[ClaimConsent.status] = ConsentStatuses.Inactive;

    const response = await consentManager.process(request);

    expect((response.body as any).data[0].response.status).toBe('200');
    const consentProjection = mockVaultRepository.put.mock.calls
      .find((call) => String(call[2]).includes('consents'))?.[1][0] as unknown as Record<string, unknown>;
    expect(getClaimValue(consentProjection, ClaimConsent.status)).toBe(ConsentStatuses.Inactive);
    expect(mockBlockchainAdapter.registerConsentAccessBundle).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ status: 'revoked' }) }),
    );
  });

  it('deactivates a read-back Consent projection using its original stored attachment', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-revoked' });
    await consentManager.process(mockJobRequest);
    const [, attachments, attachmentSection] = mockVaultRepository.put.mock.calls[0];
    const [, rules, ruleSection] = mockVaultRepository.put.mock.calls[1];
    const rule = rules[0];
    const attachment = attachments[0];
    const tenantVaultId = getTenantVaultId(mockSector, mockTenantId);
    mockVaultRepository.get.mockImplementation(async (vault, id, section) => {
      if (vault !== tenantVaultId) return undefined;
      if (id === rule.id && section === ruleSection) return rule as any;
      if (id === attachment.id && section === attachmentSection) return attachment as any;
      return undefined;
    });
    mockVaultRepository.put.mockClear();
    const request = structuredClone(mockJobRequest);
    const entry = (request.content!.body as any).data[0];
    entry.request.method = 'PUT';
    entry.resource.meta.claims = {
      ...mockClaims, [ClaimConsent.status]: ConsentStatuses.Inactive,
      [ClaimConsent.attachmentData]: undefined, [ClaimConsent.attachmentId]: mockAttachmentHash,
    };
    expect((await consentManager.process(request)).body).toMatchObject({ data: [{ response: { status: '200' } }] });
    const inactive = mockVaultRepository.put.mock.calls.find(([, , section]) => section === ruleSection)?.[1][0];
    if (!inactive) throw new Error('Expected the inactive permission to be stored.');
    expect(inactive.id).toBe(rule.id);
    expect(getClaimValue(inactive, ClaimConsent.status)).toBe(ConsentStatuses.Inactive);
    expect(getClaimValue(inactive, ClaimConsent.attachmentId)).toBe(mockAttachmentHash);
    expect(getClaimValue(inactive, ClaimConsent.attachmentData)).toBeUndefined();
    expect(mockBlockchainAdapter.registerConsentAccessBundle).toHaveBeenLastCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ status: 'revoked' }) }),
    );
    entry.resource.meta.claims[ClaimConsent.identifier] = `urn:uuid:${randomUUID()}`;
    mockVaultRepository.put.mockClear();
    expect((await consentManager.process(request)).body).toMatchObject({ data: [{ response: { status: '404' } }] });
    expect(mockVaultRepository.put).not.toHaveBeenCalled();
  });

  it('deletes the local permission only while publishing a revoked ledger state', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-deleted' });
    const request = structuredClone(mockJobRequest);
    const entry = (request.content!.body as any).data[0];
    entry.request.method = 'DELETE';

    const response = await consentManager.process(request);

    expect((response.body as any).data[0].response.status).toBe('204');
    expect(mockVaultRepository.delete).toHaveBeenCalledTimes(2);
    expect(mockVaultRepository.put).not.toHaveBeenCalled();
    expect(mockBlockchainAdapter.registerConsentAccessBundle).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ status: 'revoked' }) }),
    );
  });

  it('disables the subject digital-twin projection when research use is withdrawn', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    const request = structuredClone(mockJobRequest);
    const claims = (request.content!.body as any).data[0].resource.meta.claims;
    claims[ClaimConsent.decision] = 'deny';
    claims[ClaimConsent.purpose] = 'RESEARCH';
    claims[ClaimConsent.action] = ServiceCapability.DigitalTwinReader;
    // These exact values distinguish two source-reference serialization cases.
    claims[ClaimConsent.sourceReference] = 'https://portal.example/research';
    delete claims[ClaimConsent.identifier];
    delete claims[ClaimConsent.attachmentContentType];
    delete claims[ClaimConsent.attachmentData];

    const response = await consentManager.process(request);

    expect((response.body as any).data[0].response.status).toBe('201');
    expect(mockVaultRepository.put).toHaveBeenCalledWith(
      getTenantVaultId(mockSector, mockTenantId),
      [expect.objectContaining({
        type: 'digital-twin-secondary-use-status',
        status: 'disabled',
      })],
      expect.stringContaining('digitaltwin_secondary_use_status'),
    );
  });

  it('assigns the stable GW identifier for attachment-free Digital Twin research consent', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    const request = structuredClone(mockJobRequest);
    const claims = (request.content!.body as any).data[0].resource.meta.claims;
    delete claims[ClaimConsent.identifier];
    delete claims[ClaimConsent.attachmentContentType];
    delete claims[ClaimConsent.attachmentData];
    claims[ClaimConsent.purpose] = HealthcareConsentPurposes.Research;
    claims[ClaimConsent.action] = ServiceCapability.DigitalTwinReader;
    claims[ClaimConsent.sourceReference] = 'https://portal.example/research';

    const response = await consentManager.process(request);

    expect((response.body as any).data[0].response.status).toBe('201');
    const storedRule = mockVaultRepository.put.mock.calls
      .filter((call) => String(call[2]).includes('rules'))[0]?.[1][0] as unknown as Record<string, unknown>;
    expect(getClaimValue(storedRule, ClaimConsent.identifier)).toMatch(/^urn:uuid:/);
    expect(mockVaultRepository.put).not.toHaveBeenCalledWith(
      expect.anything(), expect.anything(), expect.stringContaining('attachments'),
    );
  });

  it('upserts by source reference while keeping the internal identifier out of the caller contract', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    const registerConsentAccessBundle = jest.fn().mockResolvedValue({
      accepted: 1,
      txId: 'tx-consent-id-isolation',
    });
    mockBlockchainAdapter.registerConsentAccessBundle = registerConsentAccessBundle;
    const buildRequest = (sourceReference: string, decision: 'permit' | 'deny') => {
      const request = structuredClone(mockJobRequest);
      const claims = (request.content!.body as any).data[0].resource.meta.claims;
      claims[ClaimConsent.identifier] = `urn:uuid:caller-owned-${decision}-${sourceReference}`;
      claims[ClaimConsent.sourceReference] = sourceReference;
      claims[ClaimConsent.decision] = decision;
      claims[ClaimConsent.purpose] = HealthcareConsentPurposes.Research;
      claims[ClaimConsent.action] = ServiceCapability.DigitalTwinReader;
      return request;
    };

    await consentManager.process(buildRequest('https://portal.example/research', 'permit'));
    await consentManager.process(buildRequest('urn:study:future-trial-42', 'permit'));
    await consentManager.process(buildRequest('https://portal.example/research', 'deny'));

    const storedRules = mockVaultRepository.put.mock.calls
      .filter((call) => String(call[2]).includes('rules'))
      .map((call) => call[1][0] as Record<string, any>);
    expect(storedRules).toHaveLength(3);
    expect(storedRules[0].id).not.toBe(storedRules[1].id);
    expect(storedRules[2].id).toBe(storedRules[0].id);
    expect(getClaimValue(storedRules[2], ClaimConsent.identifier)).toBe(
      getClaimValue(storedRules[0], ClaimConsent.identifier),
    );
    expect(getClaimValue(storedRules[0], ClaimConsent.identifier)).not.toContain('caller-owned');
    const ledgerAssetIds = registerConsentAccessBundle.mock.calls
      .map((call: any[]) => call[0].assetId);
    expect(ledgerAssetIds[0]).not.toBe(ledgerAssetIds[1]);
  });

  it('should save attachment and rule to the correct sections in the vault', async () => {
    // Arrange: Define the behavior of the mocked repository for this specific test
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);

    // Act
    const jobResponse = await consentManager.process(mockJobRequest);

    expect(jobResponse.iss).toBe(mockDecodedMessage.aud);
    expect(jobResponse.aud).toBe(mockDecodedMessage.iss);
    expect(jobResponse.thid).toBe(mockDecodedMessage.thid);

    // Assert: Verify the response and interactions with the mock
    const responseBody = jobResponse.body as BundleJsonApi;
    const responseEntry = responseBody.data[0] as BundleEntryResponse;
    expect(responseEntry.type).toBe('Consent');
    expect(responseEntry).not.toHaveProperty('resource');
    expect(responseEntry.response.status).toEqual('201');
    expect(responseBody.type).toEqual('_batch-response');
    expect(responseEntry.response.location).toEqual(
      `/test-tenant/cds-${mockJurisdiction}/v1/test-sector/individual/org.hl7.fhir.api/Consent/_batch-response`
    );
    expect(responseEntry.response.location).not.toMatch(/\/Consent\/[0-9a-f]{8,}/i);

    const tenantVaultId = getTenantVaultId(mockSector, mockTenantId);
    expect(mockVaultRepository.vaultExists).toHaveBeenCalledWith(tenantVaultId);
    expect(mockVaultRepository.put).toHaveBeenCalledTimes(3);

    // Assert the attachment was stored correctly
    const [attachmentVaultId, attachmentDocs, attachmentSection] = mockVaultRepository.put.mock.calls[0];
    const storedAttachment = attachmentDocs[0];
    expect(attachmentVaultId).toEqual(tenantVaultId);
    expect(attachmentSection).toEqual(getIndividualSectionId(mockSubjectId, 'attachments'));
    expect(storedAttachment.id).toEqual(mockAttachmentHash);
    expect((storedAttachment as any).data).toEqual(mockAttachmentDataBase64);

    // Assert the rule was stored correctly
    const [ruleVaultId, ruleDocs, ruleSection] = mockVaultRepository.put.mock.calls[1];
    const storedRule = ruleDocs[0] as Record<string, any>;
    const expectedRuleKey = buildConsentRuleStorageKey({
      subjectId: mockSubjectId,
      sector: mockSector,
      target: mockActorIdentifier,
      decision: 'permit',
      purpose: mockClaims[ClaimConsent.purpose] as string,
    });
    const expectedRuleId = hashConsentRuleId(expectedRuleKey);
    expect(ruleVaultId).toEqual(tenantVaultId);
    expect(ruleSection).toEqual(getIndividualSectionId(mockSubjectId, 'rules'));
    expect(storedRule.id).toEqual(expectedRuleId);
    const [subjectRuleVaultId, subjectRuleDocs, subjectRuleSection] = mockVaultRepository.put.mock.calls[2];
    expect(subjectRuleVaultId).toEqual(tenantVaultId);
    expect(subjectRuleDocs[0]).toEqual(storedRule);
    expect(subjectRuleSection).toContain('individual_consents_');
    expect(getClaimValue(storedRule, ClaimConsent.attachmentId)).toEqual(mockAttachmentHash);
    expect(getClaimValue(storedRule, ClaimConsent.attachmentData)).toBeUndefined();
  });

  it('should project one accepted consent rule to one blockchain write when the adapter supports it', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-consentaccess-1' });

    await consentManager.process(mockJobRequest);

    expect(mockBlockchainAdapter.registerConsentAccessBundle).toHaveBeenCalledTimes(1);
    const consentAccessCall = (mockBlockchainAdapter.registerConsentAccessBundle as jest.Mock).mock.calls[0][0];
    const expectedPayload = buildConsentRulePrimaryDocument([
      {
        ...mockEntry,
        resource: {
          ...mockEntry.resource,
          meta: {
            claims: mockClaims,
          },
        },
      },
    ]);
    expect(consentAccessCall.channel).toEqual(`${mockSector}-${getJurisdictionGroup(mockJurisdiction)}`);
    expect(consentAccessCall.chaincode).toEqual('consentaccess-sc');
    expect(consentAccessCall.assetId).toEqual(consentAccessCall.payload.data[0].id);
    expect(consentAccessCall.payload).toEqual({
      status: deriveConsentRuleBlockchainStatus(mockClaims as unknown as Record<string, unknown>),
      data: [consentAccessCall.payload.data[0]],
    });
  });

  it('should perform one blockchain write per derived atomic rule', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-consentaccess-1' });

    const multiRuleClaims: ConsentRule = {
      ...mockClaims,
      [ClaimConsent.actorIdentifier]: 'mailto:doctor@acme-id.org,mailto:nurse@acme-id.org',
      [ClaimConsent.purpose]: 'treatment,research',
    };

    const multiRuleEntry: BundleEntryRequest = {
      ...mockEntry,
      resource: {
        ...mockEntry.resource,
        meta: {
          claims: multiRuleClaims,
        },
      },
    };
    const multiRuleJob: JobRequest = {
      ...mockJobRequest,
      content: {
        ...mockDecodedMessage,
        body: {
          ...mockBundleJsonApi,
          data: [multiRuleEntry],
        },
      },
    };

    await consentManager.process(multiRuleJob);

    const expectedPayload = buildConsentRulePrimaryDocument([multiRuleEntry]);
    expect(mockBlockchainAdapter.registerConsentAccessBundle).toHaveBeenCalledTimes(expectedPayload.data.length);

    const writeCalls = (mockBlockchainAdapter.registerConsentAccessBundle as jest.Mock).mock.calls.map((call) => call[0]);
    expect(writeCalls.map((call) => call.assetId)).toEqual(writeCalls.map((call) => call.payload.data[0].id));
    expect(writeCalls.map((call) => call.payload.status)).toEqual(
      expectedPayload.data.map(() => deriveConsentRuleBlockchainStatus(multiRuleClaims as unknown as Record<string, unknown>)),
    );
  });

  it.each([
    ['ES,CA', 'ES', 'CA'],
    ['did:web:clinic-a.example.invalid,did:web:clinic-b.example.invalid', 'did:web:clinic-a.example.invalid', 'did:web:clinic-b.example.invalid'],
    ['doctor-a@example.invalid,doctor-b@example.invalid', 'doctor-a@example.invalid', 'doctor-b@example.invalid'],
  ])('revokes only the removed recipient when replacing %s with %s', async (oldTargets, retained, removed) => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1 });
    const original = { ...mockClaims, [ClaimConsent.actorIdentifier]: oldTargets };
    const request = structuredClone(mockJobRequest);
    const entry = (request.content!.body as BundleJsonApi<BundleEntryRequest>).data[0];
    entry.resource!.meta!.claims = original;
    const oldStorageId = hashConsentRuleId(buildConsentRuleStorageKey({
      subjectId: mockSubjectId, sector: mockSector, target: oldTargets,
      decision: String(original[ClaimConsent.decision]), purpose: String(original[ClaimConsent.purpose]),
    }));
    const writeLedger = mockBlockchainAdapter.registerConsentAccessBundle as jest.Mock;
    const created = await consentManager.process(request);
    expect((created.body as BundleJsonApi<BundleEntryResponse>).data[0].response?.status).toBe('201');
    const previousIds = writeLedger.mock.calls.map(([write]) => write.assetId);
    const stored = mockVaultRepository.put.mock.calls.flatMap(([, rows]) => rows).find(row => row.id === oldStorageId);
    expect(stored).toBeDefined();
    mockVaultRepository.listContainersInSection.mockResolvedValue([stored!]);
    writeLedger.mockClear();
    entry.resource!.meta!.claims = { ...original, [ClaimConsent.actorIdentifier]: retained };
    await consentManager.process(request);

    const writes = writeLedger.mock.calls.map(([write]) => write);
    const retainedIds = writes.filter(write => write.payload.status === 'active').map(write => write.assetId);
    expect(retainedIds.length).toBeGreaterThan(0);
    expect(previousIds).toEqual(expect.arrayContaining(retainedIds));
    expect(previousIds).toHaveLength(2 * retainedIds.length);
    expect(writes.filter(write => write.payload.status === 'revoked').map(write => write.assetId)).toEqual(
      previousIds.filter(id => !retainedIds.includes(id)),
    );
    expect(mockVaultRepository.delete).toHaveBeenCalledWith(getTenantVaultId(mockSector, mockTenantId), oldStorageId, getIndividualSectionId(mockSubjectId, 'rules'));
  });

  it('should revoke and later reactivate the same blockchain rule id when Consent.period-end changes', async () => {
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    mockVaultRepository.put.mockResolvedValue(true);
    mockBlockchainAdapter.registerConsentAccessBundle = jest.fn().mockResolvedValue({ accepted: 1, txId: 'tx-consentaccess-lifecycle' });

    const activeClaims: ConsentRule = {
      ...mockClaims,
      [ClaimConsent.actorIdentifier]: 'mailto:doctor.oncall@example.org',
      [ClaimConsent.actorRole]: 'ISCO-08|2211',
      [ClaimConsent.purpose]: 'ETREAT',
      [ClaimConsent.action]: 'LOINC|60591-5',
    };
    const revokedClaims: ConsentRule = {
      ...activeClaims,
      [ClaimConsent.periodEnd]: '2026-06-01T00:00:00Z',
    };

    const activeEntry: BundleEntryRequest = {
      ...mockEntry,
      resource: { ...mockEntry.resource, meta: { claims: activeClaims } },
    };
    const revokedEntry: BundleEntryRequest = {
      ...mockEntry,
      resource: { ...mockEntry.resource, meta: { claims: revokedClaims } },
    };

    const activeJob: JobRequest = {
      ...mockJobRequest,
      content: { ...mockDecodedMessage, body: { ...mockBundleJsonApi, data: [activeEntry] } },
    };
    const revokedJob: JobRequest = {
      ...mockJobRequest,
      content: { ...mockDecodedMessage, body: { ...mockBundleJsonApi, data: [revokedEntry] } },
    };

    await consentManager.process(activeJob);
    await consentManager.process(revokedJob);
    await consentManager.process(activeJob);

    const lifecycleCalls = (mockBlockchainAdapter.registerConsentAccessBundle as jest.Mock).mock.calls.map((call) => call[0]);

    const canonicalClaims = {
      ...activeClaims,
      [ClaimConsent.actorRole]: expandConsentActorRoles(
        String(activeClaims[ClaimConsent.actorRole]),
        'auto',
      ).join(','),
    };
    const canonicalAssetId = buildConsentRulePrimaryDocument([{
      ...activeEntry,
      resource: { ...activeEntry.resource, meta: { claims: canonicalClaims } },
    }]).data[0].id;

    expect(lifecycleCalls).toHaveLength(3);
    expect(new Set(lifecycleCalls.map((call) => call.assetId)).size).toBe(1);
    expect(lifecycleCalls[0].assetId).toBe(canonicalAssetId);
    expect(lifecycleCalls.map((call) => call.payload.status)).toEqual(['active', 'revoked', 'active']);
  });

  it('should return a 400 error if a required claim is missing', async () => {
    // Arrange
    mockVaultRepository.vaultExists.mockResolvedValue(true);
    const invalidJob = JSON.parse(JSON.stringify(mockJobRequest));
    delete invalidJob.content.body.data[0].resource.meta.claims[ClaimConsent.decision];

    // Act
    const jobResponse = await consentManager.process(invalidJob);

    // Assert
    const responseEntry = (jobResponse.body as BundleJsonApi).data[0] as ErrorEntry;
    expect(responseEntry.response.status).toEqual('400');
    const outcome = responseEntry.response.outcome as OperationOutcome;
    expect(outcome.issue[0].diagnostics).toContain(`Missing required claim: ${ClaimConsent.decision}`);
    expect(mockVaultRepository.put).not.toHaveBeenCalled();
  });

  it('should return a 404 error if the individual vault does not exist', async () => {
    // Arrange
    mockVaultRepository.vaultExists.mockResolvedValue(false);

    // Act
    const jobResponse = await consentManager.process(mockJobRequest);

    // Assert
    const responseEntry = (jobResponse.body as BundleJsonApi).data[0] as ErrorEntry;
    expect(responseEntry.response.status).toEqual('404');
    const outcome = responseEntry.response.outcome as OperationOutcome;
    expect(outcome.issue[0].diagnostics).toContain(`Tenant vault not found: ${getTenantVaultId(mockSector, mockTenantId)}`);
    expect(mockVaultRepository.put).not.toHaveBeenCalled();
  });
});
