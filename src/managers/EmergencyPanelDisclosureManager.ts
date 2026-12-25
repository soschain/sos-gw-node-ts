import { v5 as uuidv5 } from 'uuid';
import { ClaimConsent, ConsentDecisions, ConsentStatuses, FhirCodeSystems, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { EmergencyProfessionalRoles, type EmergencyProfessionalRoleId } from 'sos-data-utils-ts/emergency-professional-roles';
import { isIso3166CountryCode, isIso3166SubdivisionForCountry } from 'sos-data-utils-ts/iso-jurisdictions';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { buildClaimsOnlyResource, claimsOnlyContent, flatClaimsToIndexedAttributes, readClaimsOnlyContent, type FlatClaims } from '../utils/fhir-flat-claims';
import { emergencyPanelResponseId, type EmergencyPanelManager, type EmergencyPanelScope } from './EmergencyPanelManager';

const sectionId = 'emergency-panel-consents';
const dataReference = 'Consent.provision.data[0].reference.reference';
const dataMeaning = 'Consent.provision.data[0].meaning';
const indexed = new Set<string>([ClaimConsent.action, ClaimConsent.actorIdentifier, ClaimConsent.actorRole]);

export type EmergencyPanelAudience = Readonly<{
  organizationDid: string;
  jurisdiction: string;
  role: EmergencyProfessionalRoleId;
}>;

/** Server projection from the current authorized incident assignment. */
export type VerifiedEmergencyPanelAssignment = Readonly<{
  id: string; subject: string; active: boolean; audience: EmergencyPanelAudience;
}>;

type GrantProtection = Pick<IKmsService, 'protectAttributesNameAndValue' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
type ApprovedPanels = Pick<EmergencyPanelManager, 'publish' | 'readApproved'>;

export class EmergencyPanelDisclosureManager {
  constructor(private readonly vault: IVaultRepository, private readonly kms: GrantProtection, private readonly panels: ApprovedPanels) {}

  async approve(scope: EmergencyPanelScope, audience: EmergencyPanelAudience, revision: number) {
    const binding = consentBinding(scope, audience);
    await this.panels.publish(scope, revision);
    const claims: FlatClaims = {
      ...binding.claims,
      [ClaimConsent.status]: [ConsentStatuses.Active],
      [ClaimConsent.decision]: [ConsentDecisions.Permit],
      [dataMeaning]: ['instance'],
      [dataReference]: [`${panelReference(scope)}${revision}`],
    };
    return this.update(scope, binding.id, async () => claims);
  }

  async withdraw(scope: EmergencyPanelScope, audience: EmergencyPanelAudience) {
    const { id } = consentBinding(scope, audience);
    return this.update(scope, id, async current => {
      if (!current) return undefined;
      const claims = await this.readClaims(scope, current);
      return { ...claims, [ClaimConsent.status]: [ConsentStatuses.Inactive], [ClaimConsent.decision]: [ConsentDecisions.Deny] };
    });
  }

  async readForAssignedResponder(scope: EmergencyPanelScope, audience: EmergencyPanelAudience, assignment: VerifiedEmergencyPanelAssignment) {
    if (!assignment.active || !assignment.id || /\s/u.test(assignment.id) || assignment.subject !== scope.subject
      || assignment.audience.organizationDid !== audience.organizationDid || assignment.audience.role !== audience.role
      || assignment.audience.jurisdiction !== audience.jurisdiction) return undefined;
    const { id, claims: expected } = consentBinding(scope, audience);
    const consent = await this.vault.get<ConfidentialStorageDoc>(scope.collectionName, id, sectionId);
    if (!consent) return undefined;
    const claims = await this.readClaims(scope, consent);
    if (claims[ClaimConsent.status]?.[0] !== ConsentStatuses.Active
      || claims[ClaimConsent.decision]?.[0] !== ConsentDecisions.Permit || claims[dataMeaning]?.[0] !== 'instance'
      || Object.entries(expected).some(([name, values]) => claims[name]?.length !== values.length
        || values.some((value, index) => claims[name][index] !== value))) return undefined;
    const prefix = panelReference(scope);
    const reference = claims[dataReference]?.[0];
    const revision = reference?.startsWith(prefix) ? Number(reference.slice(prefix.length)) : Number.NaN;
    if (!Number.isSafeInteger(revision) || revision < 1 || reference !== `${prefix}${revision}`) return undefined;
    const panel = await this.panels.readApproved(scope, revision);
    const current = await this.vault.get<ConfidentialStorageDoc>(scope.collectionName, id, sectionId);
    return current?.sequence === consent.sequence ? panel : undefined;
  }

  private async update(scope: EmergencyPanelScope, documentId: string,
    change: (previous: ConfidentialStorageDoc | undefined) => Promise<FlatClaims | undefined>) {
    const address = { sectionId, documentId };
    return this.vault.transactVaultDocuments<ConfidentialStorageDoc, {
      revision: number; resource: ReturnType<typeof buildClaimsOnlyResource>;
    } | undefined>(scope.collectionName, [address], async transaction => {
      const current = transaction.read(address);
      const claims = await change(current);
      if (!claims) return;
      const attributes = flatClaimsToIndexedAttributes(claims, indexed).map(attribute => ({ ...attribute, type: 'string' }));
      const protectedAttributes = await this.kms.protectAttributesNameAndValue(attributes, scope.vaultId);
      const revision = (current?.sequence ?? 0) + 1;
      transaction.write(address, await this.kms.protectConfidentialData({
        id: documentId,
        sequence: revision,
        status: EntityLifecycleStatus.Active,
        content: claimsOnlyContent(claims),
        indexed: { attributes: protectedAttributes },
      }, scope.vaultId));
      return { revision, resource: buildClaimsOnlyResource('Consent', documentId, claims) };
    });
  }

  private async readClaims(scope: EmergencyPanelScope, consent: ConfidentialStorageDoc) {
    const claims = readClaimsOnlyContent(await this.kms.unprotectConfidentialData<unknown>(consent, scope.vaultId));
    if (!claims) throw new ManagerError('Stored emergency consent requires an explicit migration.', IssueType.Invalid);
    return claims;
  }
}

function panelReference(scope: EmergencyPanelScope): string {
  return `QuestionnaireResponse/${emergencyPanelResponseId(scope)}/_history/`;
}

function consentBinding(scope: EmergencyPanelScope, audience: EmergencyPanelAudience): { id: string; claims: FlatClaims } {
  const { organizationDid, jurisdiction, role } = audience;
  const occupation = Object.hasOwn(EmergencyProfessionalRoles, role) ? EmergencyProfessionalRoles[role] : undefined;
  const country = isIso3166CountryCode(jurisdiction);
  if (!organizationDid.startsWith('did:web:') || /\s/u.test(organizationDid) || !occupation
    || (!country && !isIso3166SubdivisionForCountry(jurisdiction, jurisdiction.slice(0, 2)))) {
    throw new ManagerError('Emergency panel audience is invalid.', IssueType.Invalid);
  }
  const target = country ? `urn:iso:3166:${jurisdiction}` : `urn:iso:3166-2:${jurisdiction}`;
  const id = uuidv5(JSON.stringify([sectionId, emergencyPanelResponseId(scope), organizationDid, target, occupation.claim]), uuidv5.URL);
  return { id, claims: {
    [ClaimConsent.identifier]: [`urn:uuid:${id}`],
    [ClaimConsent.subject]: [scope.subject],
    [ClaimConsent.action]: [`${FhirCodeSystems.Loinc}|${scope.panelCode}`],
    [ClaimConsent.actorIdentifier]: [organizationDid, target],
    [ClaimConsent.actorRole]: [occupation.claim],
    [ClaimConsent.purpose]: [HealthcareConsentPurposes.EmergencyTreatment],
    [ClaimConsent.resourceType]: ['QuestionnaireResponse'],
  } };
}
