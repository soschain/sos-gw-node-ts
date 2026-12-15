// Flow contract: a signed reply must name the current registered individual controller's verified client and key. The controller's protected licence resolves the exact donor in the home index, and the organization selection resolves through the local tenant registry.
import { beforeEach, expect, it, jest } from '@jest/globals';
import { HealthcareActorRoleCodes, HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles';
import { SecureIdTypesIndividual } from 'sos-data-utils-ts/identity-identifiers';
import { buildIndividualDidWeb, buildIndividualMemberDidWeb, buildSecureIdValueIndividual, buildSecureIdValueMember } from 'sos-data-utils-ts/hosted-did';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import { deriveDeterministicEcJwkPair } from '../../utils/deterministic-jwt-fixtures';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { computeJwkThumbprint, toBaseJwk } from '../../../gdc-backend-utils-node/jwk-thumbprint';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { LICENSE_USER_CLASS_INDIVIDUAL } from '../../../constants/domain';
import { individualMemberAssurance, registeredIndividualControllerMethods } from '../../../services/registered-individual-member-authority';
import { getEnvSectionId } from '../../../utils/section-env';
import { getTenantVaultId } from '../../../utils/tenant';
import { requireAppointmentInboxAuthority, requireAppointmentReplyAuthority } from '../../../utils/appointment-scheduling-authority';

const recipientProvider = examples.subjectCardProviders.humanIndexDid;
const organizationDid = examples.didWeb;
const sector = 'health-care';
const homeVault = getTenantVaultId(sector, 'recipient-index');
const clinicVault = getTenantVaultId(sector, 'collection-centre');
const clientId: string = examples.resourceUuid;
const licenseId = examples.demoOrganizationUuids.healthCare;
const subjectId = examples.demoOrganizationUuids.publicSafety;
const subjectDid = buildIndividualDidWeb({
  providerDidWeb: recipientProvider, secureIdTypeIndividual: SecureIdTypesIndividual.Uuid,
  secureIdValueIndividual: buildSecureIdValueIndividual({ secureIdTypeIndividual: SecureIdTypesIndividual.Uuid, privateIdValueIndividual: subjectId }),
});
const actorDid = buildIndividualMemberDidWeb({
  individualDidWeb: subjectDid, roleType: HealthcareActorRoles.Controller.split('|')[0], roleValue: HealthcareActorRoleCodes.Controller,
  memberId: buildSecureIdValueMember({ secureIdTypeMember: SecureIdTypesIndividual.Phone, privateIdValueMember: examples.phoneE164 }),
});
const signingKey = deriveDeterministicEcJwkPair({ seed: clientId, purpose: subjectId }).publicJwk;
const repository = new VaultMemRepository();
const kms = { unprotectConfidentialData: async (document: any) => document.jwe?.payload } as unknown as IKmsService;
const registry = {
  getTenantDid: async (vaultId: string) => vaultId === homeVault ? recipientProvider : organizationDid,
  getTenantJurisdiction: async () => 'CA',
  findTenantVaultIdByDid: async (did: string) => did === organizationDid ? clinicVault : undefined,
  isTenantOperational: async () => true,
};
const resolveSubject = jest.fn(async (_input: unknown) => ({ kind: 'person' as const, reference: subjectDid }));

beforeEach(async () => {
  repository.clear();
  resolveSubject.mockClear();
  await repository.put(homeVault, [{
    id: clientId, sequence: 1, status: 'active', jwe: { payload: {
      clientId, actorDid, profileDid: actorDid, authorizedSubjectDid: subjectDid, licenseId,
      authenticatedSubject: 'registered-donor', authenticatedTelephone: examples.phoneE164,
      jwks: { keys: [signingKey] },
    } },
  }], getEnvSectionId('device-profiles'));
  await repository.put(homeVault, [{
    id: licenseId, sequence: 1, status: 'active', jwe: { payload: {
      id: licenseId, status: 'active', userClass: LICENSE_USER_CLASS_INDIVIDUAL, exp: Math.floor(Date.now() / 1000) + 3600,
      issuedToRole: HealthcareActorRoles.Controller, issuedToPhone: examples.phoneE164, authorizedSubjectDid: subjectDid,
      subjectId, deviceBindings: [{ clientId, status: 'active' }],
    } },
  }], getEnvSectionId('device-licenses'));
});

async function request() {
  return {
    organizationDid, vaultRepository: repository, kmsService: kms, tenantManager: registry, resolveSubject,
    job: {
      tenantId: 'recipient-index', jurisdiction: 'CA', sector, action: '_respond', format: 'org.hl7.fhir.api',
      section: 'individual', resourceType: 'Appointment',
      authenticatedTransport: { kind: 'registered-didcomm', actorDid, signedClientId: clientId, signingKeyId: signingKey.kid,
        signingKeyThumbprint: await computeJwkThumbprint(toBaseJwk(signingKey)) },
      content: { iss: actorDid, aud: recipientProvider, client_id: clientId, thid: 'signed-donor-reply',
        meta: { bearer: { jwt: { payload: {
          iss: recipientProvider, sub: actorDid, client_id: clientId, exp: Math.floor(Date.now() / 1000) + 3600,
          acr: individualMemberAssurance, amr: registeredIndividualControllerMethods,
        } } } },
      },
    },
  };
}

it('derives the exact donor and destination from current protected records', async () => {
  await expect(requireAppointmentReplyAuthority(await request() as any)).resolves.toEqual({
    vaultId: clinicVault, organizationReference: 'Organization/collection-centre', subjectReference: subjectDid,
  });
  expect(resolveSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid, licensedId: subjectId });
});

it('rejects a rotated key, mismatched token client, or inactive licence before resolving the subject', async () => {
  const valid = await request();
  const foreignKey = { ...valid.job.authenticatedTransport, signingKeyThumbprint: 'no-longer-registered' };
  await expect(requireAppointmentReplyAuthority({ ...valid, job: { ...valid.job, authenticatedTransport: foreignKey } } as any)).rejects.toThrow(/authority/i);
  const mismatch = await request();
  mismatch.job.content.meta.bearer.jwt.payload.client_id = licenseId;
  await expect(requireAppointmentReplyAuthority(mismatch as any)).rejects.toThrow(/authority/i);
  await repository.put(homeVault, [{ id: licenseId, sequence: 2, status: 'inactive' }], getEnvSectionId('device-licenses'));
  await expect(requireAppointmentReplyAuthority(valid as any)).rejects.toThrow(/authority/i);
  expect(resolveSubject).not.toHaveBeenCalled();
});

it('resolves a signed appointment search only to the current licensed home subject', async () => {
  const submitted = await request();
  const search = { ...submitted, job: { ...submitted.job, action: '_search' } };
  await expect(requireAppointmentInboxAuthority(search as any)).resolves.toEqual({ vaultId: homeVault, subjectReference: subjectDid });
  expect(resolveSubject).toHaveBeenCalledWith({ vaultId: homeVault, subjectDid, licensedId: subjectId });
  resolveSubject.mockClear();
  await expect(requireAppointmentInboxAuthority({ ...search, job: {
    ...search.job, authenticatedTransport: undefined,
  } } as any)).rejects.toThrow(/authority/i);
  expect(resolveSubject).not.toHaveBeenCalled();
});
