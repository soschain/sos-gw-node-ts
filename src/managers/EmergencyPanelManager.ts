import { v5 as uuidv5 } from 'uuid';
import { ConditionClinicalStatuses, ConditionVerificationStatuses } from 'fhir-data-utils-ts';
import { CompositionAttesterModes, CompositionClaim, ConditionClaim, QuestionnaireResponseClaim } from 'fhir-data-utils-ts/claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import {
  decodeEmergencyDiagnosisSelection,
  decodeEmergencySupportAnswers,
  emergencyActiveDiagnosesPanel,
} from 'sos-data-utils-ts/emergency-questionnaire';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { FhirResourceTypeDataCollections } from 'sos-data-utils-ts/gateway-data-collections';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { getClaimValue, normalizeContextualizedClaims } from '../utils/claims';
import { extractTokenCode } from '../utils/fhir-data-utils';
import { getIndividualSectionId } from '../utils/individual-sections';
import {
  buildClaimsOnlyResource,
  claimsOnlyContent,
  flatClaimsToIndexedAttributes,
  readClaimsOnlyContent,
  requireClaimsOnlyResourceShape,
  type FlatClaims,
} from '../utils/fhir-flat-claims';

export const emergencyPanelResourceType = 'QuestionnaireResponse';
const sectionId = 'emergency-questionnaire-responses';
const approvedSectionId = 'approved-emergency-questionnaire-responses';
const indexedClaims = new Set([QuestionnaireResponseClaim.Questionnaire]);
const activeDiagnosisStatuses: ReadonlySet<string> = new Set([
  ConditionClinicalStatuses.Active, ConditionClinicalStatuses.Relapse, ConditionClinicalStatuses.Recurrence,
]);

/** Issued by the authorization boundary for an exact card and its owning provider vault. */
export type EmergencyPanelScope = Readonly<{
  vaultId: string;
  collectionName: string;
  subject: string;
  panelCode: string;
}>;

export function emergencyPanelResponseId(scope: EmergencyPanelScope): string {
  return uuidv5(JSON.stringify([sectionId, scope.vaultId, scope.subject, scope.panelCode]), uuidv5.URL);
}

type EmergencyPanelProtection = Pick<IKmsService,
  'protectAttributesNameAndValue' | 'protectConfidentialData' | 'unprotectConfidentialData'>;

export class EmergencyPanelManager {
  constructor(private readonly repository: IVaultRepository, private readonly kms: EmergencyPanelProtection) {}

  async read(scope: EmergencyPanelScope) {
    const id = emergencyPanelResponseId(scope);
    const record = await this.repository.get<ConfidentialStorageDoc>(scope.collectionName, id, sectionId);
    if (!record) return undefined;
    const claims = await this.readStoredClaims(scope, record);
    return { revision: record.sequence, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims) };
  }

  /** The caller must pass the revision from the current responder grant. */
  async readApproved(scope: EmergencyPanelScope, revision: number) {
    const id = emergencyPanelResponseId(scope);
    const address = approvedAddress(id, revision);
    const record = await this.repository.get<ConfidentialStorageDoc>(scope.collectionName, address.documentId, address.sectionId);
    if (!record) return undefined;
    if (record.sequence !== revision) throw new ManagerError('Approved panel revision is invalid.', IssueType.Invalid);
    const claims = await this.readStoredClaims(scope, record);
    await this.requireCurrentDiagnoses(scope, claims);
    return { revision, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims) };
  }

  async publish(scope: EmergencyPanelScope, revision: number) {
    const id = emergencyPanelResponseId(scope);
    const draftAddress = { sectionId, documentId: id };
    const snapshotAddress = approvedAddress(id, revision);
    await this.repository.transactVaultDocuments<ConfidentialStorageDoc, void>(scope.collectionName,
      [draftAddress, snapshotAddress], async transaction => {
        const draft = transaction.read(draftAddress);
        if (!draft || draft.sequence !== revision) {
          throw new ManagerError('Emergency panel revision changed.', IssueType.Conflict);
        }
        const claims = await this.readStoredClaims(scope, draft);
        await this.requireCurrentDiagnoses(scope, claims);
        if (!transaction.read(snapshotAddress)) {
          transaction.write(snapshotAddress, await this.protect(scope, snapshotAddress.documentId, revision, claims));
        }
      });
  }

  async save(scope: EmergencyPanelScope, revision: number, resource: unknown) {
    requireClaimsOnlyResourceShape(resource, emergencyPanelResourceType, 'Emergency panel');
    const id = emergencyPanelResponseId(scope);
    if (resource.id !== id || !Number.isSafeInteger(revision) || revision < 0 || revision >= Number.MAX_SAFE_INTEGER) {
      throw new ManagerError('Emergency panel identifier or revision is invalid.', IssueType.Invalid);
    }
    const claims = readClaimsOnlyContent({ claims: resource.meta.claims });
    if (!claims) throw new ManagerError('Emergency panel flat claims are required.', IssueType.Invalid);
    validatePanelClaims(scope, claims);
    await this.requireCurrentDiagnoses(scope, claims);
    const address = { sectionId, documentId: id };
    return this.repository.transactVaultDocuments<ConfidentialStorageDoc, {
      revision: number;
      resource: ReturnType<typeof buildClaimsOnlyResource>;
    }>(scope.collectionName, [address], async transaction => {
      const current = transaction.read(address);
      if (current) await this.readStoredClaims(scope, current);
      if ((current?.sequence ?? 0) !== revision) {
        throw new ManagerError('Emergency panel revision changed.', IssueType.Conflict);
      }
      const nextRevision = revision + 1;
      transaction.write(address, await this.protect(scope, id, nextRevision, claims));
      return { revision: nextRevision, resource: buildClaimsOnlyResource(emergencyPanelResourceType, id, claims) };
    });
  }

  private async protect(scope: EmergencyPanelScope, id: string, revision: number, claims: FlatClaims) {
    const attributes = flatClaimsToIndexedAttributes(claims, indexedClaims).map(attribute => ({ ...attribute, type: 'string' }));
    const protectedAttributes = await this.kms.protectAttributesNameAndValue(attributes, scope.vaultId);
    return this.kms.protectConfidentialData({
      id,
      status: EntityLifecycleStatus.Active,
      sequence: revision,
      content: claimsOnlyContent(claims),
      indexed: { attributes: protectedAttributes },
    }, scope.vaultId);
  }

  private async readStoredClaims(scope: EmergencyPanelScope, record: ConfidentialStorageDoc) {
    const content = await this.kms.unprotectConfidentialData<unknown>(record, scope.vaultId);
    const claims = readClaimsOnlyContent(content);
    if (!claims || !Number.isSafeInteger(record.sequence) || record.sequence < 1) {
      throw new ManagerError('Stored emergency panel requires an explicit migration.', IssueType.Invalid);
    }
    validatePanelClaims(scope, claims);
    return claims;
  }

  private async requireCurrentDiagnoses(scope: EmergencyPanelScope, claims: FlatClaims) {
    if (scope.panelCode !== emergencyActiveDiagnosesPanel.code) return;
    const references = decodeEmergencyDiagnosisSelection(scope.subject, scalarClaims(claims));
    const conditionSection = getIndividualSectionId(scope.subject, FhirResourceTypeDataCollections.Condition);
    for (const reference of references) {
      const id = reference.slice('Condition/'.length);
      const record = await this.repository.get(scope.vaultId, id, conditionSection);
      const condition = record && normalizeContextualizedClaims(record);
      const read = (key: string) => String(condition ? getClaimValue(condition, key) ?? '' : '');
      const modes = read(CompositionClaim.AttesterMode).split(',');
      const attesters = read(CompositionClaim.Attester).split(',');
      const professionalAttestation = modes.some((mode, index) => mode.trim() === CompositionAttesterModes.Professional && attesters[index]?.trim());
      if (!condition || read(ConditionClaim.Subject) !== scope.subject || !read(ConditionClaim.Code)
        || extractTokenCode(read(ConditionClaim.VerificationStatus)) !== ConditionVerificationStatuses.Confirmed
        || !activeDiagnosisStatuses.has(extractTokenCode(read(ConditionClaim.ClinicalStatus))) || !professionalAttestation) {
        throw new ManagerError('Active diagnoses must reference a confirmed clinical record on the selected card.', IssueType.Forbidden);
      }
    }
  }
}

function approvedAddress(id: string, revision: number) {
  if (!Number.isSafeInteger(revision) || revision < 1) {
    throw new ManagerError('Approved panel revision is invalid.', IssueType.Invalid);
  }
  return { sectionId: approvedSectionId, documentId: uuidv5(JSON.stringify([id, revision]), uuidv5.URL) };
}

function validatePanelClaims(scope: EmergencyPanelScope, claims: FlatClaims) {
  const flattened = scalarClaims(claims);
  try {
    if (scope.panelCode === emergencyActiveDiagnosesPanel.code) {
      decodeEmergencyDiagnosisSelection(scope.subject, flattened);
    } else {
      decodeEmergencySupportAnswers(scope.panelCode, scope.subject, flattened);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'emergency_support_invalid';
    throw new ManagerError(message, IssueType.Invalid);
  }
}

function scalarClaims(claims: FlatClaims) {
  const entries = Object.entries(claims);
  if (entries.some(([, values]) => values.length !== 1)) {
    throw new ManagerError('Emergency panel claims must have one value per indexed path.', IssueType.Invalid);
  }
  return Object.fromEntries(entries.map(([name, [value]]) => [name, value]));
}
