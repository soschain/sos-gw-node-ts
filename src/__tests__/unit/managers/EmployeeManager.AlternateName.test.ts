// Flow contract: the authenticated active employee changes only their own presentation alias without rewriting workforce or identity claims.
import { expect, it, jest } from '@jest/globals';
import { mock } from 'jest-mock-extended';
import { SchemaOrgPersonClaim as Person } from 'antifraud-data-utils-ts/schema-org-claims';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import { EmployeeManager } from '../../../managers/EmployeeManager';
import type { IVaultRepository } from '../../../database/repositories/vault/vault.repository';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { computeJwkThumbprint, toBaseJwk } from '../../../gdc-backend-utils-node/jwk-thumbprint';

async function harness() {
  const repository = mock<IVaultRepository>();
  const kms = mock<IKmsService>();
  kms.unprotectConfidentialData.mockImplementation(async document => document.content as never);
  kms.protectConfidentialData.mockImplementation(async document => document);
  const employeeDid = safe.didWeb + ':employee:synthetic';
  const tenantDid = safe.didWeb + ':health-care';
  const clientId = 'test-registered-client';
  const key = { kty: 'EC', crv: 'P-384', x: 'test-x', y: 'test-y', kid: 'test-key' } as const;
  const fingerprint = await computeJwkThumbprint(toBaseJwk(key));
  const employee = { id: safe.resourceUuid, type: 'Person', status: 'active', claims: {
    [Person.Identifier]: employeeDid, [Person.GivenName]: safe.individualGivenName,
  }};
  const employeeDoc = { id: employee.id, sequence: 0, content: employee };
  const deviceDoc = { id: clientId, sequence: 0, status: 'active', content: {
    clientId, subjectId: employee.id, jwks: { keys: [key] },
  }};
  let storedAlias: unknown;
  repository.get.mockImplementation(async (_collection, id) => {
    if (id === employee.id) return employeeDoc as never;
    if (id === clientId) return deviceDoc as never;
    return storedAlias as never;
  });
  repository.put.mockImplementation(async (_collection, documents) => {
    storedAlias = documents[0];
    return true;
  });
  const manager = new EmployeeManager(repository, kms, {
    getTenantIdentifierUrn: jest.fn(async () => tenantDid),
    getCollectionName: jest.fn(async () => safe.tenantId),
    getDidDocument: jest.fn(async () => ({ id: tenantDid, controller: [] }) as never),
  }, {} as never, {} as never);
  const job = (claims: Record<string, string>, issuer = employeeDid, method: 'GET' | 'PATCH' = 'PATCH') => ({
    action: '_batch', tenantId: safe.tenantId, sector: 'health-care',
    contentType: 'application/x-www-form-urlencoded',
    authenticatedTransport: { kind: 'registered-didcomm', actorDid: issuer,
      signedClientId: clientId, signingKeyId: key.kid, signingKeyThumbprint: fingerprint },
    content: { iss: issuer, thid: safe.resourceUuid, client_id: clientId, meta: {
      bearer: { jwt: { payload: { sub: issuer } } },
      jws: { protected: { kid: issuer + '#test-key' } },
    }, body: { data: [{ type: 'Employee-form-v1.0', request: { method },
      resource: { resourceType: 'Employee', meta: { claims } },
    }] } },
  }) as unknown as JobRequest;
  return { manager, employee, repository, kms, job, deviceDoc };
}

it('writes and returns only the self-chosen alias', async () => {
  const { manager, employee, repository, kms, job } = await harness();
  const result = await manager.process(job({ [Person.AlternateName]: safe.secondContactGivenName }));
  expect(result.body).toMatchObject({ data: [{ resource: { meta: { claims: {
    [Person.AlternateName]: safe.secondContactGivenName,
  } } }, response: { status: '200' } }] });
  expect(kms.protectConfidentialData).toHaveBeenCalledWith(expect.objectContaining({
    content: { claims: { [Person.AlternateName]: safe.secondContactGivenName } },
  }), expect.any(String));
  expect(employee.claims[Person.GivenName]).toBe(safe.individualGivenName);
  expect(repository.put).toHaveBeenCalledTimes(1);
  const reopened = await manager.process(job({}, undefined, 'GET'));
  expect(reopened.body).toMatchObject({ data: [{ resource: { meta: { claims: {
    [Person.AlternateName]: safe.secondContactGivenName,
  } } }, response: { status: '200' } }] });
  expect(JSON.stringify(reopened.body)).not.toContain(Person.GivenName);
});

it('rejects protected fields and another employee before persistence', async () => {
  const { manager, repository, job } = await harness();
  await manager.process(job({ [Person.AlternateName]: safe.secondContactGivenName, [Person.GivenName]: safe.firstContactGivenName }));
  await manager.process(job({ [Person.AlternateName]: safe.secondContactGivenName }, safe.didWeb + ':other'));
  expect(repository.put).not.toHaveBeenCalled();
});

it('rejects a revoked registration before writing', async () => {
  const { manager, repository, job, deviceDoc } = await harness();
  deviceDoc.status = 'revoked';
  const result = await manager.process(job({ [Person.AlternateName]: safe.secondContactGivenName }));
  expect(result.body).toMatchObject({ data: [{ response: { status: '403' } }] });
  expect(repository.put).not.toHaveBeenCalled();
});
