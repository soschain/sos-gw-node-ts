import { normalizeUuid } from 'antifraud-data-utils-ts/organization-identity';
import { SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { EmergencyProfessionalRoles } from 'sos-data-utils-ts/emergency-professional-roles';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { normalizeCodeSystemAndValue } from './normalize-codeAndSystem';
import { parseProfessionalDidIdentity } from './professional-did-identity';
import { hasActiveProfessionalIdentityAndLicense } from './professional-license';
import { getEnvSectionId } from './section-env';

type Occupation = {
  id: string;
  type?: string;
  employeeId?: string;
  meta?: { claims?: Record<string, unknown> };
};

/** Resolves an operational PractitionerRole from workforce records and a current registered seat. */
export async function resolveEmergencyResponderOccupation(input: {
  tenantVaultId: string;
  employeeCollectionName: string;
  organizationDid: string;
  role: string;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  selection: { occupationId: string } | { employeeId: string; actorDid: string; clientId: string };
}): Promise<string | undefined> {
  const { selection, vaultRepository, employeeCollectionName } = input;
  const role = normalizeCodeSystemAndValue(input.role);
  if (!Object.values(EmergencyProfessionalRoles).some(item => normalizeCodeSystemAndValue(item.claim) === role)) return;
  const section = getEnvSectionId('employees');
  const occupationRecords = 'occupationId' in selection
    ? [await vaultRepository.get<Occupation>(employeeCollectionName, selection.occupationId, section)]
    : await vaultRepository.getContainersInSection<Occupation>(employeeCollectionName, section);
  const rows = occupationRecords.filter((row): row is Occupation => row?.type === 'Occupation'
    && normalizeCodeSystemAndValue(String(row.meta?.claims?.[SchemaOrgPersonClaim.HasOccupation] ?? '')) === role
    && ('occupationId' in selection || normalizeUuid(row.employeeId) === selection.employeeId));
  if (rows.length !== 1) return;
  const employeeId = normalizeUuid(rows[0].employeeId);
  const occupationId = normalizeUuid(rows[0].id);
  if (!employeeId || !occupationId) return;

  let actorDids: readonly string[];
  if ('actorDid' in selection) {
    actorDids = [selection.actorDid];
  } else {
    const document = await vaultRepository.get<ConfidentialStorageDoc>(employeeCollectionName, rows[0].employeeId!, section);
    if (!document) return;
    const employee = await input.kmsService.unprotectConfidentialData<{
      didDocument?: { id?: string; alsoKnownAs?: string[] }; claims?: Record<string, unknown>;
    }>(document, input.tenantVaultId);
    actorDids = [String(employee.claims?.[SchemaOrgPersonClaim.Identifier] ?? ''),
      ...employee.didDocument?.alsoKnownAs ?? []];
  }
  const identity = actorDids.map(parseProfessionalDidIdentity).find(candidate => candidate?.membershipMarker === 'employee'
    && candidate.organizationDid === input.organizationDid && normalizeCodeSystemAndValue(candidate.role) === role);
  if (!identity) return;
  const active = await hasActiveProfessionalIdentityAndLicense({
    ...input, employeeId, identity, registeredDevice: 'clientId' in selection ? { clientId: selection.clientId } : {},
  });
  if (active) return `urn:uuid:${occupationId}`;
}
