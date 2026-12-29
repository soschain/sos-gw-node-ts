// Flow contract: maintain encrypted subject links, delete only the controller's exact authority-scoped link, preserve exact-match compatibility and keep external EHR evidence behind registered transport authorization.
import { describe, expect, it, jest } from '@jest/globals';
import { HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { buildSubjectIdentityBundleEntry, SUBJECT_IDENTITY_DISCOVERY_PURPOSE_CLAIM } from 'sos-data-utils-ts/subject-identity';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { SUBJECT_SCOPED_IDENTIFIER_EXAMPLE } from '../../../api-examples/subject-index.examples';
import { SubjectIdentityManager } from '../../../managers/SubjectIdentityManager';

/**
 * Teaching goal:
 *
 * Exercise the complete private-identity collection boundary. `Subject` is
 * the collection operation, while each stored Bundle entry remains Person or
 * Animal and points through `sameAs` to one public unified card.
 */
describe('SubjectIdentityManager', () => {
  const tenantVaultId = 'health-care_VATES-G02793479';
  const collectionName = 'tenant_collection';
  const cardId = 'urn:vetchain:card:animal:luna';
  const input = {
    subjectKind: 'animal',
    cardId,
    codingSystem: 'urn:iso:std:iso:11784-11785',
    jurisdiction: '',
    codeValue: '981020000123456',
    additionalClaims: {
      'org.schema.Animal.birthDate': '2020-02-02',
    },
  } as const;
  const entry = buildSubjectIdentityBundleEntry({ ...input, discoveryPurposes: [HealthcareConsentPurposes.EmergencyTreatment] });

  function fixture() {
    const encrypted = new Map<string, unknown>();
    const repository: any = {
      query: jest.fn(async () => [{ id: 'authorized-card' }]),
      put: jest.fn(async () => true),
      get: jest.fn(async () => undefined),
      getContainersInSection: jest.fn(async () => []),
      delete: jest.fn(async () => true),
    };
    const kms: any = {
      protectConfidentialData: jest.fn(async (doc: any) => {
        encrypted.set(doc.id, doc.content);
        return { id: doc.id, sequence: 0, status: 'active', jwe: { ciphertext: 'encrypted' } };
      }),
      unprotectConfidentialData: jest.fn(async (doc: any) => encrypted.get(doc.id) || doc.content),
      getPublicVerificationKey: jest.fn(async () => ({ kid: 'did:web:gw.example#vc-sign-1' })),
      createCompactJws: jest.fn(async (payload: object) => (
        `eyJ0eXAiOiJzZCtqd3QifQ.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.signature`
      )),
    };
    const tenants: any = {
      getCollectionName: jest.fn(async () => collectionName),
      getTenantDid: jest.fn(async () => 'did:web:gw.example'),
    };
    const ledger: any = {
      upsert: jest.fn(async () => undefined),
      delete: jest.fn(async () => undefined),
    };
    return { repository, kms, tenants, ledger, manager: new SubjectIdentityManager(repository, kms, tenants, ledger) };
  }

  it('encrypts an Animal identity and publishes only its provider-routable opaque alias', async () => {
    const { manager, repository, kms, ledger } = fixture();

    // Step 1. Write one semantic identity through the Subject collection.
    const response = await manager.process(job('_batch', { resourceType: 'Bundle', type: 'batch', data: [entry] }));

    // Step 2. The complete entry is protected before tenant persistence.
    expect(kms.protectConfidentialData).toHaveBeenCalledTimes(2);
    expect(kms.protectConfidentialData).toHaveBeenNthCalledWith(1, expect.objectContaining({
      id: entry.id,
      content: expect.objectContaining({ resource: expect.objectContaining({ resourceType: 'Animal' }) }),
    }), tenantVaultId);
    expect(kms.protectConfidentialData).toHaveBeenNthCalledWith(2, expect.objectContaining({
      id: entry.id,
      content: { cardId },
    }), tenantVaultId);
    expect(repository.put).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(repository.put.mock.calls)).not.toContain('981020000123456');

    // Step 3. Fabric receives only the opaque alias; its adapter adds the provider DID.
    expect(ledger.upsert).toHaveBeenCalledWith({ assetId: entry.id });
    expect(JSON.stringify(ledger.upsert.mock.calls)).not.toContain(cardId);
    expect(JSON.stringify(ledger.upsert.mock.calls)).not.toContain('981020000123456');
    expect((response.body as any).data[0].resource.resourceType).toBe('Animal');
  });

  it('links a private identifier without advertising discovery until the controller opts in', async () => {
    const { manager, ledger } = fixture();
    await manager.process(job('_batch', { data: [buildSubjectIdentityBundleEntry(input)] }));
    expect(ledger.upsert).not.toHaveBeenCalled();
  });

  it('does not let a holder of a scoped read grant set the controller discovery choice', async () => {
    const { manager, ledger } = fixture();
    const request = job('_batch', { data: [entry] });
    request.content.meta.bearer.jwt.payload = {
      sub: 'did:web:reader.example', scope: `organization/Composition.r?${new URLSearchParams({ subject: cardId })}`,
    };
    await expect(manager.process(request)).rejects.toThrow(/cannot manage this Subject collection/);
    expect(ledger.upsert).not.toHaveBeenCalled();
  });

  it('preserves the choice on an older client update and permits an explicit withdrawal', async () => {
    const { manager, ledger, repository } = fixture();
    repository.get.mockResolvedValue({ id: entry.id, status: 'active', content: entry });
    ledger.resolveProvider = jest.fn(async () => ({ indexProviderDid: 'did:web:gw.example' }));
    const oldClient = await manager.process(job('_batch', { data: [buildSubjectIdentityBundleEntry(input)] }));
    expect((oldClient.body as any).data[0].resource.meta.claims[SUBJECT_IDENTITY_DISCOVERY_PURPOSE_CLAIM])
      .toBe(HealthcareConsentPurposes.EmergencyTreatment);
    await manager.process(job('_batch', { data: [buildSubjectIdentityBundleEntry({ ...input, discoveryPurposes: [] })] }));
    expect(ledger.delete).toHaveBeenCalledWith({ assetId: entry.id });
  });

  it('reads every identity associated with one exact public card', async () => {
    const { manager, repository } = fixture();
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);

    const response = await manager.process(job('_search', parameters({ card: cardId })));

    expect((response.body as any).data).toHaveLength(1);
    expect((response.body as any).data[0].resource.meta.claims['org.schema.Animal.sameAs']).toBe(cardId);
  });

  it('deletes current vault and Fabric resolution using an opaque asset id', async () => {
    const { manager, repository, ledger } = fixture();

    const response = await manager.process(job('_delete', parameters({
      card: cardId,
      'coding-system': 'urn:iso:std:iso:11784-11785',
      jurisdiction: '',
      'code-value': '981020000123456',
    })));

    expect(repository.delete).toHaveBeenCalledWith(collectionName, entry.id, expect.any(String));
    expect(repository.delete).toHaveBeenCalledWith(collectionName, entry.id, expect.stringContaining('match-index'));
    expect(repository.delete).toHaveBeenCalledTimes(2);
    expect(ledger.delete).toHaveBeenCalledWith(expect.objectContaining({ assetId: entry.id }));
    expect((response.body as any).data[0].response.status).toBe('204');
  });

  describe('controller deletion of an authority-scoped identifier', () => {
    const { system, codingSystem, jurisdiction, value } = SUBJECT_SCOPED_IDENTIFIER_EXAMPLE;
    const identifier = {
      subjectKind: 'person',
      cardId,
      codingSystem, jurisdiction, codeValue: value, identifierSystem: system,
    } as const;
    const scopedEntry = buildSubjectIdentityBundleEntry(identifier);
    const deletion = {
      card: cardId,
      'coding-system': identifier.codingSystem,
      jurisdiction: identifier.jurisdiction,
      'code-value': identifier.codeValue,
      'identifier-system': identifier.identifierSystem,
    };

    it('removes only the exact qualified key and can retry if ledger removal fails', async () => {
      const { manager, repository, kms, ledger } = fixture();
      repository.get.mockResolvedValue({ status: 'active', jwe: {} });
      kms.unprotectConfidentialData.mockResolvedValue({ cardId });
      ledger.delete.mockRejectedValueOnce(new Error('synthetic ledger interruption'));
      await expect(manager.process(job('_delete', parameters(deletion)))).rejects.toThrow(/ledger interruption/);
      expect(repository.delete).not.toHaveBeenCalled();

      const response = await manager.process(job('_delete', parameters(deletion)));
      expect(ledger.delete).toHaveBeenLastCalledWith({ assetId: scopedEntry.id });
      expect(repository.delete).toHaveBeenCalledTimes(2);
      expect(repository.delete).toHaveBeenCalledWith(collectionName, scopedEntry.id, expect.stringContaining('match-index'));
      expect((response.body as any).data[0].response.status).toBe('204');
    });

    it('rejects a different card assignment before removing anything', async () => {
      const { manager, repository, ledger } = fixture();
      repository.get.mockResolvedValue({ status: 'active', content: { cardId: REPOSITORY_SAFE_EXAMPLES.didWeb } });
      await expect(manager.process(job('_delete', parameters(deletion)))).rejects.toThrow(/cannot manage this Subject/);
      expect(repository.delete).not.toHaveBeenCalled();
      expect(ledger.delete).not.toHaveBeenCalled();
    });

    it('does not accept a scoped clinical read grant as authority to delete the link', async () => {
      const { manager, repository, ledger } = fixture();
      repository.query.mockResolvedValue([]);
      const request = job('_delete', parameters(deletion));
      request.content.meta.bearer.jwt.payload = {
        sub: REPOSITORY_SAFE_EXAMPLES.didWeb,
        scope: `organization/Composition.r?${new URLSearchParams({ subject: cardId })}`,
      };
      await expect(manager.process(request)).rejects.toThrow(/cannot manage this Subject/);
      expect(repository.delete).not.toHaveBeenCalled();
      expect(ledger.delete).not.toHaveBeenCalled();
    });

    it('does not trim a qualified identifier or treat a blank authority as a legacy request', async () => {
      const { manager, repository, ledger } = fixture();
      await expect(manager.process(job('_delete', parameters({ ...deletion, 'identifier-system': '' })))).rejects.toThrow();
      await expect(manager.process(job('_delete', parameters({ ...deletion, 'code-value': ` ${identifier.codeValue}` })))).rejects.toThrow();
      expect(repository.delete).not.toHaveBeenCalled();
      expect(ledger.delete).not.toHaveBeenCalled();
    });

    it('deletes an exact qualified value that legacy normalization would change', async () => {
      const { manager, repository } = fixture();
      const codeValue = 'Chart-Ａ｜0123';
      const link = buildSubjectIdentityBundleEntry({ ...identifier, codeValue });
      repository.get.mockResolvedValue({ status: 'active', content: { cardId } });
      await manager.process(job('_delete', parameters({ ...deletion, 'code-value': codeValue })));
      expect(repository.delete).toHaveBeenCalledWith(collectionName, link.id, expect.stringContaining('match-index'));
    });
  });

  it('matches an exact microchip through PDQm without receiving a caller-supplied hash', async () => {
    const { manager, repository } = fixture();
    repository.get.mockResolvedValue({
      id: entry.id,
      content: { cardId },
    });
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);

    const response = await manager.process(job('$match', matchParameters({
      system: 'urn:iso:std:iso:11784-11785',
      value: '981020000123456',
    }), 'Patient'));

    expect(repository.get).toHaveBeenCalledWith(collectionName, entry.id, expect.any(String));
    expect(JSON.stringify((response.body as any))).not.toContain(entry.id);
    const match = (response.body as { entry: { fullUrl: string; resource: { id: string } }[] }).entry[0]!;
    expect(match.resource.id).toMatch(/^[a-f0-9-]{36}$/u);
    expect(match.fullUrl).toBe(`urn:uuid:${match.resource.id}`);
    expect(response.body).toEqual(expect.objectContaining({
      resourceType: 'Bundle',
      type: 'searchset',
      total: 1,
      entry: [expect.objectContaining({
        resource: expect.objectContaining({
          resourceType: 'Patient',
          identifier: [{ system: 'urn:ietf:rfc:3986', value: cardId }],
        }),
        search: expect.objectContaining({ mode: 'match', score: 1 }),
      })],
    }));
  });

  it('resolves the provider-private identity pointer only for its current linked identifier', async () => {
    const { manager, repository, kms } = fixture();
    const pointer = { id: entry.id, status: 'active', jwe: { ciphertext: 'synthetic' } };
    repository.get.mockResolvedValueOnce(pointer).mockResolvedValueOnce({ id: entry.id, status: 'active', content: entry });
    kms.unprotectConfidentialData.mockResolvedValue({ cardId });

    await expect(manager.findCurrentIdentityCard(tenantVaultId, entry.id!, HealthcareConsentPurposes.EmergencyTreatment)).resolves.toBe(cardId);
    expect(kms.unprotectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({ id: entry.id }), tenantVaultId);

    repository.get.mockResolvedValueOnce(pointer).mockResolvedValueOnce({ id: entry.id, status: 'active', content: entry });
    await expect(manager.findCurrentIdentityCard(tenantVaultId, entry.id!, HealthcareConsentPurposes.Treatment)).resolves.toBeUndefined();

    repository.get.mockResolvedValueOnce(pointer).mockResolvedValueOnce(undefined);
    await expect(manager.findCurrentIdentityCard(tenantVaultId, entry.id!, HealthcareConsentPurposes.EmergencyTreatment)).resolves.toBeUndefined();

    repository.get.mockResolvedValue({ id: entry.id, status: 'inactive', content: { cardId } });
    await expect(manager.findCurrentIdentityCard(tenantVaultId, entry.id!, HealthcareConsentPurposes.EmergencyTreatment)).resolves.toBeUndefined();
  });

  it('matches an exact public card without hashing it or reading the private identifier index', async () => {
    const { manager, repository } = fixture();
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);

    const response = await manager.process(job('$match', matchParameters({
      system: 'urn:ietf:rfc:3986',
      value: cardId,
    }), 'Patient'));

    expect(repository.get).not.toHaveBeenCalled();
    expect((response.body as any).total).toBe(1);
  });

  it('returns an empty PDQm searchset for an unknown exact identifier', async () => {
    const { manager } = fixture();
    const response = await manager.process(job('$match', matchParameters({
      system: 'urn:iso:std:iso:11784-11785',
      value: '981020000123456',
    }), 'Patient'));
    expect(response.body).toEqual({ resourceType: 'Bundle', type: 'searchset', total: 0 });
  });

  it('does not fall back to the ordinary exact-match contract when launch evidence has no registered authority', async () => {
    const { manager, repository } = fixture();
    const request = job('$match', matchParameters({ system: input.codingSystem, value: input.codeValue }), 'Patient');
    request.content.ehrLaunch = { identity: { issuer: 'https://ehr.example', subject: 'synthetic-professional' } };
    await expect(manager.process(request)).rejects.toThrow('Patient $match EHR launch is not authorized.');
    expect(repository.get).not.toHaveBeenCalled();
  });

  it('accepts the asynchronous DIDComm batch envelope for POST Patient/$match', async () => {
    const { manager, repository } = fixture();
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);

    const response = await manager.process(job('$match', {
      resourceType: 'Bundle',
      type: 'batch',
      data: [{
        request: { method: 'POST', url: 'Patient/$match' },
        resource: matchParameters({ system: 'urn:ietf:rfc:3986', value: cardId }),
      }],
    }, 'Patient'));

    expect((response.body as any).total).toBe(1);
  });

  it('accepts omitted count and rejects non-certain Patient/$match requests', async () => {
    const { manager } = fixture();
    const withoutCount = matchParameters({ system: 'urn:ietf:rfc:3986', value: cardId });
    withoutCount.parameter = withoutCount.parameter.filter((item: any) => item.name !== 'count');
    const response = await manager.process(job('$match', withoutCount, 'Patient'));
    expect((response.body as any).type).toBe('searchset');

    const ambiguous = matchParameters({ system: 'urn:ietf:rfc:3986', value: cardId });
    ambiguous.parameter.find((item: any) => item.name === 'onlyCertainMatches')!.valueBoolean = false;
    await expect(manager.process(job('$match', ambiguous, 'Patient'))).rejects.toThrow(/onlyCertainMatches=true/);
  });

  it('issues a request-bound Antifraud SD-JWT containing seeds but neither final salts nor attribute values', async () => {
    const { manager, repository, kms } = fixture();
    repository.get.mockResolvedValue({ id: entry.id, content: { cardId } });
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);
    const thid = '6ba7b810-9dad-41d1-80b4-00c04fd430c8';

    // Step 1. The requester sends its DIDComm thid again as Parameters.id and
    // supplies ResourceType-first flat claims already known to it.
    const response = await manager.process(job('$hashed-claims-issue', {
      resourceType: 'Parameters',
      id: thid,
      parameter: [
        { name: 'Animal.identifier.additionalType', valueString: 'urn:iso:std:iso:11784-11785' },
        { name: 'Animal.identifier.jurisdiction', valueString: '' },
        { name: 'Animal.identifier.value', valueString: '981020000123456' },
        { name: 'Animal.birthDate', valueString: '2020-02-02' },
      ],
    }, 'Animal', thid));

    // Step 2. The tenant signs a zero-disclosure SD-JWT. Canonical URN claims
    // carry only seeds; the verified input values and final salts are absent.
    const signedPayload = kms.createCompactJws.mock.calls[0][0];
    expect(signedPayload).toEqual(expect.objectContaining({
      iss: 'did:web:gw.example',
      aud: 'did:web:portal.example',
      _sd_alg: 'sha-384',
      _sd: expect.arrayContaining([expect.any(String)]),
      'urn:cds-ES:v1:identity:animal:org.schema:Animal.birthDate': expect.any(String),
    }));
    expect(JSON.stringify(signedPayload)).not.toContain('2020-02-02');
    expect(JSON.stringify(signedPayload)).not.toContain('981020000123456');
    expect(kms.createCompactJws).toHaveBeenCalledWith(
      signedPayload,
      'did:web:gw.example#vc-sign-1',
      tenantVaultId,
      'vc_sign',
      { typ: 'sd+jwt' },
    );
    expect(response.body).toEqual({
      resourceType: 'Parameters',
      id: thid,
      parameter: [{ name: 'verifiableCredential', valueString: expect.stringMatching(/~$/) }],
    });
  });

  it('refuses to sign when Parameters.id differs from thid or a supplied claim differs from issuer evidence', async () => {
    const { manager, repository, kms } = fixture();
    repository.get.mockResolvedValue({ id: entry.id, content: { cardId } });
    repository.getContainersInSection.mockResolvedValue([{ id: entry.id, content: entry }]);
    const thid = '6ba7b810-9dad-41d1-80b4-00c04fd430c8';
    const requested = {
      resourceType: 'Parameters',
      id: thid,
      parameter: [
        { name: 'Animal.identifier.additionalType', valueString: 'urn:iso:std:iso:11784-11785' },
        { name: 'Animal.identifier.jurisdiction', valueString: '' },
        { name: 'Animal.identifier.value', valueString: '981020000123456' },
        { name: 'Animal.birthDate', valueString: '2019-01-01' },
      ],
    };

    await expect(manager.process(job('$hashed-claims-issue', {
      ...requested,
      id: '67e55044-10b1-426f-9247-bb680e5fe0c8',
    }, 'Animal', thid))).rejects.toThrow(/Parameters.id must equal/i);
    await expect(manager.process(job('$hashed-claims-issue', requested, 'Animal', thid)))
      .rejects.toThrow(/do not match issuer evidence/i);
    expect(kms.createCompactJws).not.toHaveBeenCalled();
  });

  it('rejects the obsolete SubjectIdentifier pseudo-resource', async () => {
    const { manager } = fixture();
    await expect(manager.process(job('_batch', {
      resourceType: 'Bundle',
      type: 'batch',
      data: [{ resource: { resourceType: 'SubjectIdentifier', subjectDid: cardId } }],
    }))).rejects.toThrow(/Person, Animal or Place/);
  });

  function job(
    action: '_batch' | '_search' | '_delete' | '$match' | '$hashed-claims-issue',
    body: unknown,
    resourceType: 'Subject' | 'Patient' | 'Person' | 'Animal' = 'Subject',
    thid = `subject-${action}`,
  ): any {
    return {
      tenantId: 'VATES-G02793479',
      sector: 'health-care',
      jurisdiction: 'ES',
      section: 'individual',
      format: 'org.schema',
      resourceType,
      action,
      content: {
        thid,
        iss: 'did:web:portal.example',
        aud: 'did:web:gw.example',
        body,
        meta: { bearer: { jwt: { payload: { email: 'controller@example.org' } } } },
      },
    };
  }

  function matchParameters(identifier: { system: string; value: string }) {
    return {
      resourceType: 'Parameters',
      parameter: [
        {
          name: 'resource',
          resource: { resourceType: 'Patient', identifier: [identifier] },
        },
        { name: 'onlyCertainMatches', valueBoolean: true },
        { name: 'count', valueInteger: 1 },
      ],
    };
  }

  function parameters(values: Record<string, string>) {
    return {
      resourceType: 'Parameters',
      parameter: Object.entries(values).map(([name, valueString]) => ({ name, valueString })),
    };
  }
});
