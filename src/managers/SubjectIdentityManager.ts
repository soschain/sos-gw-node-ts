import { randomUUID } from 'node:crypto';
import type { BundleEntry } from 'sos-data-utils-ts/bundle-contract';
import type { JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { IDecodedDidcommPayload } from 'sos-data-utils-ts/confidential-job';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import {
  buildSubjectIdentifierAssetId,
  buildSubjectIdentifierToken,
  readSubjectIdentityBundleEntry,
  SUBJECT_IDENTITY_DISCOVERY_PURPOSE_CLAIM,
} from 'sos-data-utils-ts/subject-identity';
import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ITenantsManager } from './ITenantsManager';
import type { IJobProcessor } from './registry';
import { getTenantVaultId } from '../utils/tenant';
import { getIndividualSectionId } from '../utils/individual-sections';
import { getEnvSectionId } from '../utils/section-env';
import { SUBJECT_SECTION_INDIVIDUAL } from '../constants/domain';
import { normalizeIndexedEmail, normalizeIndexedPhone } from '../utils/indexed-contact';
import type { RegisteredDidcommTransportEvidence } from '../utils/individual-registration-admission';
import {
  type AntifraudAttributeValue,
  buildAntifraudRequestBoundCommitments,
} from '../utils/antifraud-request-bound-sd-jwt';

const SUBJECT_IDENTITIES_SECTION = 'subject-identities';
const SUBJECT_MATCH_INDEX_SECTION = getEnvSectionId('subject-identity-match-index');
const INDIVIDUAL_DIRECTORY_SECTION = getEnvSectionId(SUBJECT_SECTION_INDIVIDUAL);
const URI_IDENTIFIER_SYSTEM = 'urn:ietf:rfc:3986';

export type SubjectIdentityLedgerPort = Readonly<{
  upsert(input: Readonly<{
    assetId: string;
  }>): Promise<void>;
  delete(input: Readonly<{ assetId: string }>): Promise<void>;
  resolveProvider?(assetId: string): Promise<{ indexProviderDid: string } | undefined>;
}>;

export type RegisteredEhrPatientRequest = Readonly<{
  tenantVaultId: string;
  recipient: string;
  identifier: { system: string; value: string };
  launch: unknown;
  transport: RegisteredDidcommTransportEvidence;
}>;

/**
 * Encrypted collection manager for identities associated with public cards.
 *
 * `Subject` is only the operation/collection name. Bundle entries remain
 * semantic `Person`, `Animal` or future `Place` resources. Complete claims are
 * encrypted in the tenant vault; only the derived asset id and public
 * card/provider pointer may cross the optional Fabric port.
 */
export class SubjectIdentityManager implements IJobProcessor {
  constructor(
    private readonly vaultRepository: IVaultRepository,
    private readonly kmsService: IKmsService,
    private readonly tenantsManager: Pick<ITenantsManager, 'getCollectionName' | 'getTenantDid'>,
    private readonly ledger?: SubjectIdentityLedgerPort,
    private readonly resolveEhrPatient?: (input: RegisteredEhrPatientRequest) => Promise<string | undefined>,
  ) {}

  /** Internal provider lookup for the same opaque key used by the encrypted identity link. */
  async findCurrentIdentityCard(tenantVaultId: string, assetId: string, purpose: string): Promise<string | undefined> {
    const collection = await this.tenantsManager.getCollectionName(tenantVaultId);
    if (!collection) throw new Error('subject_identity_vault_unavailable');
    const pointer = await this.vaultRepository.get<ConfidentialStorageDoc>(collection, assetId, SUBJECT_MATCH_INDEX_SECTION);
    if (pointer?.status !== 'active') return undefined;
    const { cardId } = pointer.content ?? await this.kmsService.unprotectConfidentialData<{ cardId: string }>(pointer, tenantVaultId);
    if (typeof cardId !== 'string' || !cardId) throw new Error('subject_identity_pointer_invalid');
    const doc = await this.vaultRepository.get<ConfidentialStorageDoc>(
      collection, assetId, getIndividualSectionId(cardId, SUBJECT_IDENTITIES_SECTION),
    );
    if (doc?.status !== 'active') return undefined;
    const entry = await this.readIdentityDocument(doc, tenantVaultId);
    const link = readSubjectIdentityBundleEntry(entry);
    if (link.assetId !== assetId || link.cardId !== cardId) throw new Error('subject_identity_link_conflict');
    return link.discoveryPurposes?.some(allowed => allowed === purpose) ? cardId : undefined;
  }

  async process(job: JobRequest): Promise<IDecodedDidcommPayload> {
    const thid = String(job.content?.thid || '').trim();
    if (!thid || !job.tenantId || !job.sector) {
      throw new ManagerError('Missing Subject collection routing data.', IssueType.Required);
    }
    const tenantVaultId = getTenantVaultId(job.sector, job.tenantId);
    const collectionName = await this.tenantsManager.getCollectionName(tenantVaultId);
    if (!collectionName) throw new ManagerError(`Tenant not found: ${tenantVaultId}`, IssueType.NotFound);
    const body = (job.content?.body || {}) as any;

    if (job.action === '$hashed-claims-issue') {
      return this.issueHashedClaims(job, collectionName, tenantVaultId, body);
    }

    if (job.action === '$match') {
      return this.matchPatient(job, collectionName, tenantVaultId, body);
    }

    let entries: BundleEntry[];
    let responseStatus = '200';
    if (job.action === '_batch') {
      const submitted = this.readEntries(body);
      if (submitted.length === 0) throw new ManagerError('Subject _batch requires at least one Person, Animal or Place entry.', IssueType.Required);
      entries = [];
      for (const entry of submitted) {
        const association = readSubjectIdentityBundleEntry(entry);
        const changingDiscovery = association.discoveryPurposes !== undefined;
        await this.assertControllerAccess(job, collectionName, association.cardId, !changingDiscovery);
        const identitySection = getIndividualSectionId(association.cardId, SUBJECT_IDENTITIES_SECTION);
        const previous = association.discoveryPurposes === undefined
          ? await this.vaultRepository.get<ConfidentialStorageDoc>(collectionName, association.assetId, identitySection)
          : undefined;
        const previousEntry = previous?.status === 'active' ? await this.readIdentityDocument(previous, tenantVaultId) : undefined;
        const discovery = association.discoveryPurposes
          ?? (previousEntry && readSubjectIdentityBundleEntry(previousEntry).discoveryPurposes);
        const now = new Date().toISOString();
        const storedEntry: BundleEntry = {
          ...entry,
          id: association.assetId,
          fullUrl: association.assetId,
          resource: {
            ...entry.resource,
            id: association.assetId,
            meta: {
              ...(entry.resource?.meta || {}),
              lastUpdated: now,
              claims: {
                ...entry.resource?.meta?.claims,
                ...(discovery === undefined ? {} : { [SUBJECT_IDENTITY_DISCOVERY_PURPOSE_CLAIM]: discovery.join(',') }),
              },
            },
          },
        };
        const confidential: ConfidentialStorageDoc = {
          id: association.assetId,
          sequence: 0,
          status: 'active',
          content: storedEntry as any,
        };
        const protectedDoc = await this.kmsService.protectConfidentialData(confidential, tenantVaultId);
        await this.vaultRepository.put(
          collectionName,
          [protectedDoc],
          identitySection,
        );
        const protectedMatchPointer = await this.kmsService.protectConfidentialData({
          id: association.assetId,
          sequence: 0,
          status: 'active',
          content: { cardId: association.cardId },
        }, tenantVaultId);
        await this.vaultRepository.put(collectionName, [protectedMatchPointer], SUBJECT_MATCH_INDEX_SECTION);
        if (discovery?.length) await this.ledger?.upsert({ assetId: association.assetId });
        else if (changingDiscovery) await this.removeDiscoveryAlias(association.assetId);
        entries.push({ ...storedEntry, response: { status: '201' } });
      }
      responseStatus = '201';
    } else if (job.action === '_search') {
      const cardId = this.readParameter(body, 'card');
      if (!cardId) throw new ManagerError('Subject _search requires the public card parameter.', IssueType.Required);
      await this.assertControllerAccess(job, collectionName, cardId);
      entries = await this.readCardEntries(collectionName, tenantVaultId, cardId);
    } else if (job.action === '_delete') {
      const scoped = this.hasParameter(body, 'identifier-system');
      const read = (name: string) => scoped ? this.readExactParameter(body, name) : this.readParameter(body, name);
      const cardId = read('card');
      const codingSystem = read('coding-system');
      const jurisdiction = read('jurisdiction');
      const codeValue = read('code-value');
      const identifierSystem = scoped ? read('identifier-system') : undefined;
      if (!cardId || !codingSystem || !this.hasParameter(body, 'jurisdiction') || !codeValue) {
        throw new ManagerError(
          'Subject _delete requires card, coding-system, jurisdiction (possibly empty) and code-value.',
          IssueType.Required,
        );
      }
      await this.assertControllerAccess(job, collectionName, cardId, !scoped);
      let assetId: string;
      let supportsIdentifierSystem: boolean;
      const key = { codingSystem, jurisdiction, codeValue, identifierSystem };
      try {
        // Detect older data packages without applying legacy normalization to the chart number.
        supportsIdentifierSystem = !scoped || buildSubjectIdentifierToken({ ...key, codeValue: '0' }).split('|').length === 4;
        assetId = buildSubjectIdentifierAssetId(key);
      } catch {
        throw new ManagerError('Invalid Subject identifier parameters.', IssueType.Invalid);
      }
      if (!supportsIdentifierSystem) {
        throw new ManagerError('Authority-scoped Subject links are unavailable.', IssueType.NotSupported);
      }
      const section = getIndividualSectionId(cardId, SUBJECT_IDENTITIES_SECTION);
      if (!scoped || await this.hasScopedRemovalAuthority(collectionName, tenantVaultId, assetId, cardId, section)) {
        // Keep the encrypted ownership pointer until distributed routing and the identity are removed.
        if (scoped) await this.removeDiscoveryAlias(assetId);
        await this.vaultRepository.delete(collectionName, assetId, section);
        await this.vaultRepository.delete(collectionName, assetId, SUBJECT_MATCH_INDEX_SECTION);
        if (!scoped) await this.removeDiscoveryAlias(assetId);
      }
      entries = [{
        id: assetId,
        type: 'Subject-identity-delete-response-v1.0',
        response: { status: '204' },
      }];
      responseStatus = '204';
    } else {
      throw new ManagerError(`Unsupported Subject collection action: ${job.action}`, IssueType.NotSupported);
    }

    return {
      jti: randomUUID(),
      type: 'subject-identity-response',
      thid,
      iss: String(job.content?.aud || ''),
      aud: String(job.content?.iss || ''),
      exp: Math.floor(Date.now() / 1000) + 300,
      body: {
        resourceType: 'Bundle',
        type: `${job.action}-response`,
        total: entries.length,
        data: entries,
        response: { status: responseStatus },
      } as any,
    };
  }

  private readIdentityDocument(doc: ConfidentialStorageDoc, tenantVaultId: string): Promise<BundleEntry> {
    return doc.content
      ? Promise.resolve(doc.content as BundleEntry)
      : this.kmsService.unprotectConfidentialData<BundleEntry>(doc, tenantVaultId);
  }

  private async hasScopedRemovalAuthority(
    collectionName: string, tenantVaultId: string, assetId: string, cardId: string, section: string,
  ): Promise<boolean> {
    const pointer = await this.vaultRepository.get<ConfidentialStorageDoc>(collectionName, assetId, SUBJECT_MATCH_INDEX_SECTION);
    if (pointer?.status === 'active') {
      const linked = pointer.content ?? await this.kmsService.unprotectConfidentialData<{ cardId: string }>(pointer, tenantVaultId);
      if (linked.cardId !== cardId) {
        throw new ManagerError('The authenticated actor cannot manage this Subject link.', IssueType.Forbidden);
      }
      return true;
    }
    const identity = await this.vaultRepository.get<ConfidentialStorageDoc>(collectionName, assetId, section);
    if (identity?.status !== 'active') return false;
    const link = readSubjectIdentityBundleEntry(await this.readIdentityDocument(identity, tenantVaultId));
    if (link.cardId !== cardId || link.assetId !== assetId) {
      throw new ManagerError('The authenticated actor cannot manage this Subject link.', IssueType.Forbidden);
    }
    return true;
  }

  private async removeDiscoveryAlias(assetId: string): Promise<void> {
    if (!this.ledger) return;
    if (this.ledger.resolveProvider && !await this.ledger.resolveProvider(assetId)) return;
    await this.ledger.delete({ assetId });
  }

  private readEntries(body: any): BundleEntry[] {
    const candidates = body?.data || body?.entry || [];
    return Array.isArray(candidates) ? candidates as BundleEntry[] : [];
  }

  /**
   * Issues the VetChain pilot of the Antifraud request-bound SD-JWT profile.
   *
   * The operation accepts ResourceType-first flat claims in a Parameters body.
   * `Parameters.id` must be the encrypted DIDComm request `thid`. Supplied
   * values are compared with encrypted issuer evidence and never returned.
   * Each canonical attribute-name URN in the signed JWT contains only the seed
   * needed by the requester to reconstruct the undisclosed final salt.
   */
  private async issueHashedClaims(
    job: JobRequest,
    collectionName: string,
    tenantVaultId: string,
    body: any,
  ): Promise<IDecodedDidcommPayload> {
    const thid = String(job.content?.thid || '').trim();
    if (body?.resourceType !== 'Parameters' || String(body.id || '').trim() !== thid) {
      throw new ManagerError('Antifraud Parameters.id must equal the DIDComm thid.', IssueType.Value);
    }
    const resourceType = String(job.resourceType || '').trim();
    const subjectKind = resourceType === 'Animal'
      ? 'animal'
      : resourceType === 'Person'
        ? 'personal'
        : undefined;
    if (!subjectKind) {
      throw new ManagerError('Antifraud hashed claims currently require Person or Animal.', IssueType.NotSupported);
    }
    const context = job.format === 'org.schema' || job.format === 'org.hl7.fhir.api'
      ? job.format
      : undefined;
    if (!context) {
      throw new ManagerError('Antifraud hashed claims require org.schema or org.hl7.fhir.api format.', IssueType.NotSupported);
    }
    const requestedClaims = this.readAntifraudParameters(body, resourceType);
    const byName = new Map(requestedClaims.map(claim => [claim.attributeName, claim.attributeValue]));
    const codingSystem = this.requiredStringClaim(byName, `${resourceType}.identifier.additionalType`);
    const jurisdiction = this.requiredPresentStringClaim(byName, `${resourceType}.identifier.jurisdiction`);
    const codeValue = this.requiredStringClaim(byName, `${resourceType}.identifier.value`);
    const assetId = buildSubjectIdentifierAssetId({ codingSystem, jurisdiction, codeValue });
    const pointerDoc = await this.vaultRepository.get<ConfidentialStorageDoc>(
      collectionName,
      assetId,
      SUBJECT_MATCH_INDEX_SECTION,
    );
    if (!pointerDoc) {
      throw new ManagerError('The requested claims do not match issuer evidence.', IssueType.Forbidden);
    }
    const pointer = pointerDoc.content
      ? pointerDoc.content as any
      : await this.kmsService.unprotectConfidentialData<{ cardId: string }>(pointerDoc, tenantVaultId);
    const cardId = String(pointer?.cardId || '').trim();
    if (!cardId) {
      throw new ManagerError('The requested claims do not match issuer evidence.', IssueType.Forbidden);
    }
    await this.assertControllerAccess(job, collectionName, cardId);
    const entries = await this.readCardEntries(collectionName, tenantVaultId, cardId);
    const evidence = entries.find(candidate => (
      candidate.resource?.resourceType === resourceType
      && String(candidate.resource?.id || candidate.id || '') === assetId
    ));
    const evidenceClaims = evidence?.resource?.meta?.claims || {};
    const matches = requestedClaims.every(({ attributeName, attributeValue }) => (
      Object.is(evidenceClaims[`${context}.${attributeName}`], attributeValue)
    ));
    if (!matches) {
      throw new ManagerError('The requested claims do not match issuer evidence.', IssueType.Forbidden);
    }

    const commitments = buildAntifraudRequestBoundCommitments({
      thid,
      jurisdiction: String(job.jurisdiction || '').trim(),
      subjectKind,
      context,
      claims: requestedClaims,
    });
    const issuerDid = await this.tenantsManager.getTenantDid(tenantVaultId);
    const signingKey = await this.kmsService.getPublicVerificationKey(tenantVaultId, undefined, 'vc_sign');
    if (!issuerDid || !signingKey?.kid) {
      throw new ManagerError('Antifraud issuer signing identity is unavailable.', IssueType.Exception);
    }
    const now = Math.floor(Date.now() / 1000);
    const issuerSignedJwt = await this.kmsService.createCompactJws({
      iss: issuerDid,
      aud: String(job.content?.iss || ''),
      iat: now,
      nbf: now,
      exp: now + 300,
      ...commitments.sdJwtPayload,
    }, signingKey.kid, tenantVaultId, 'vc_sign', { typ: 'sd+jwt' });

    return {
      jti: randomUUID(),
      type: 'antifraud-hashed-claims-issue-response',
      thid,
      iss: issuerDid,
      aud: String(job.content?.iss || ''),
      exp: now + 300,
      body: {
        resourceType: 'Parameters',
        id: thid,
        parameter: [{ name: 'verifiableCredential', valueString: `${issuerSignedJwt}~` }],
      } as any,
    };
  }

  private readAntifraudParameters(body: any, resourceType: string): Array<{
    attributeName: string;
    attributeValue: AntifraudAttributeValue;
  }> {
    if (!Array.isArray(body.parameter) || body.parameter.length === 0) {
      throw new ManagerError('Antifraud Parameters requires at least one flat claim.', IssueType.Required);
    }
    return body.parameter.map((parameter: any) => {
      const attributeName = String(parameter?.name || '').trim();
      if (!attributeName.startsWith(`${resourceType}.`)) {
        throw new ManagerError('Antifraud parameter names must be ResourceType-first flat claims.', IssueType.Value);
      }
      const valueKeys = Object.keys(parameter || {}).filter(key => /^value[A-Z]/.test(key));
      if (valueKeys.length !== 1) {
        throw new ManagerError(`Antifraud flat claim '${attributeName}' requires exactly one value[x].`, IssueType.Structure);
      }
      const attributeValue = parameter[valueKeys[0]];
      if (attributeValue !== null && !['string', 'number', 'boolean'].includes(typeof attributeValue)) {
        throw new ManagerError(`Antifraud flat claim '${attributeName}' must have a scalar value.`, IssueType.Value);
      }
      return { attributeName, attributeValue };
    });
  }

  private requiredStringClaim(
    claims: ReadonlyMap<string, AntifraudAttributeValue>,
    name: string,
  ): string {
    const value = claims.get(name);
    if (typeof value !== 'string' || !value.trim()) {
      throw new ManagerError(`Antifraud Parameters requires '${name}'.`, IssueType.Required);
    }
    return value;
  }

  private requiredPresentStringClaim(
    claims: ReadonlyMap<string, AntifraudAttributeValue>,
    name: string,
  ): string {
    const value = claims.get(name);
    if (typeof value !== 'string') {
      throw new ManagerError(`Antifraud Parameters requires '${name}'.`, IssueType.Required);
    }
    return value;
  }

  private async matchPatient(
    job: JobRequest,
    collectionName: string,
    tenantVaultId: string,
    rawBody: any,
  ): Promise<IDecodedDidcommPayload> {
    const bearer = (job.content as any)?.meta?.bearer?.jwt?.payload;
    if (!bearer || typeof bearer !== 'object') {
      throw new ManagerError('Patient $match requires an authenticated caller.', IssueType.Forbidden);
    }
    const body = this.unwrapMatchParameters(rawBody);
    const resourceParameter = body.parameter?.find?.((item: any) => item?.name === 'resource');
    const patient = resourceParameter?.resource;
    const identifiers = Array.isArray(patient?.identifier) ? patient.identifier : [];
    if (patient?.resourceType !== 'Patient' || identifiers.length !== 1) {
      throw new ManagerError('Patient $match requires exactly one Patient identifier.', IssueType.Required);
    }
    const identifier = identifiers[0];
    const system = String(identifier?.system || '').trim();
    const value = String(identifier?.value || '').trim();
    if (!system || !value) {
      throw new ManagerError('Patient $match identifier requires system and value.', IssueType.Required);
    }
    const onlyCertain = body.parameter?.find?.((item: any) => item?.name === 'onlyCertainMatches')?.valueBoolean;
    if (onlyCertain !== true) {
      throw new ManagerError('Patient $match requires onlyCertainMatches=true.', IssueType.Value);
    }
    let cardId = '';
    const content = job.content as (IDecodedDidcommPayload & { ehrLaunch?: unknown }) | undefined;
    const isEhrLaunch = content && Object.hasOwn(content, 'ehrLaunch');
    if (isEhrLaunch) {
      const transport = (job as JobRequest & { authenticatedTransport?: RegisteredDidcommTransportEvidence }).authenticatedTransport;
      if (!this.resolveEhrPatient || transport?.kind !== 'registered-didcomm') {
        throw new ManagerError('Patient $match EHR launch is not authorized.', IssueType.Forbidden);
      }
      cardId = await this.resolveEhrPatient({
        tenantVaultId, recipient: String(content.aud || ''), identifier: { system, value },
        launch: content.ehrLaunch, transport,
      }) ?? '';
    } else if (system === URI_IDENTIFIER_SYSTEM && /^(?:did|urn|https):\S+$/i.test(value)) {
      cardId = value;
    } else {
      const assetId = buildSubjectIdentifierAssetId({ codingSystem: system, jurisdiction: '', codeValue: value });
      const pointerDoc = await this.vaultRepository.get<ConfidentialStorageDoc>(
        collectionName,
        assetId,
        SUBJECT_MATCH_INDEX_SECTION,
      );
      if (pointerDoc) {
        const pointer = pointerDoc.content
          ? pointerDoc.content as any
          : await this.kmsService.unprotectConfidentialData<{ cardId: string }>(pointerDoc, tenantVaultId);
        cardId = String(pointer?.cardId || '').trim();
      }
    }

    const matched = !!cardId && (isEhrLaunch
      || (await this.readCardEntries(collectionName, tenantVaultId, cardId)).length > 0);
    // The Patient projection has a Bundle-local identity. The card identifier remains the stable lookup result.
    const patientId = matched ? randomUUID() : undefined;
    const entry = patientId ? [{
      fullUrl: `urn:uuid:${patientId}`,
      resource: {
        resourceType: 'Patient',
        id: patientId,
        identifier: [{ system: URI_IDENTIFIER_SYSTEM, value: cardId }],
      },
      search: {
        mode: 'match',
        score: 1,
        extension: [{
          url: 'http://hl7.org/fhir/StructureDefinition/match-grade',
          valueCode: 'certain',
        }],
      },
    }] : [];
    const now = Math.floor(Date.now() / 1000);
    return {
      jti: randomUUID(),
      type: 'patient-match-response',
      thid: String(job.content?.thid || ''),
      iss: String(job.content?.aud || ''),
      aud: String(job.content?.iss || ''),
      exp: now + 300,
      body: {
        resourceType: 'Bundle',
        type: 'searchset',
        total: entry.length,
        ...(entry.length > 0 && { entry }),
      } as any,
    };
  }

  private unwrapMatchParameters(body: any): any {
    if (body?.resourceType === 'Parameters') return body;
    const entries = Array.isArray(body?.data) ? body.data : [];
    if (entries.length !== 1
      || String(entries[0]?.request?.method || '').toUpperCase() !== 'POST'
      || String(entries[0]?.request?.url || '').replace(/^\//, '') !== 'Patient/$match'
      || entries[0]?.resource?.resourceType !== 'Parameters') {
      throw new ManagerError(
        'DIDComm Patient $match requires one POST Patient/$match entry containing Parameters.',
        IssueType.Structure,
      );
    }
    return entries[0].resource;
  }

  private readParameter(body: any, name: string): string {
    if (body?.resourceType !== 'Parameters') return '';
    return String(body.parameter?.find?.((entry: any) => entry?.name === name)?.valueString || '').trim();
  }

  private readExactParameter(body: any, name: string): string {
    const matches = body.parameter.filter((entry: any) => entry?.name === name);
    const value: unknown = matches[0]?.valueString;
    if (matches.length !== 1 || typeof value !== 'string' || value !== value.trim()) {
      throw new ManagerError(`Subject _delete requires one exact ${name} value.`, IssueType.Invalid);
    }
    return value;
  }

  private hasParameter(body: any, name: string): boolean {
    return body?.resourceType === 'Parameters'
      && Array.isArray(body.parameter)
      && body.parameter.some((entry: any) => entry?.name === name);
  }

  private async readCardEntries(
    collectionName: string,
    tenantVaultId: string,
    cardId: string,
  ): Promise<BundleEntry[]> {
    const docs = await this.vaultRepository.getContainersInSection<ConfidentialStorageDoc>(
      collectionName,
      getIndividualSectionId(cardId, SUBJECT_IDENTITIES_SECTION),
    );
    const entries = await Promise.all((docs || []).map(async (doc) => {
      if (doc.content) return doc.content as unknown as BundleEntry;
      return this.kmsService.unprotectConfidentialData<BundleEntry>(doc, tenantVaultId);
    }));
    return entries.sort((left, right) => String(left.id || '').localeCompare(String(right.id || '')));
  }

  private async assertControllerAccess(
    job: JobRequest, collectionName: string, cardId: string, allowScopedCard = true,
  ): Promise<void> {
    const bearer = (job.content as any)?.meta?.bearer?.jwt?.payload || {};
    const scope = String(bearer.scope || '');
    const scopedCards = scope.split(/\s+/).flatMap((token) => {
      const query = token.includes('?') ? token.slice(token.indexOf('?') + 1) : '';
      const params = new URLSearchParams(query);
      return [...params.getAll('subject'), ...params.getAll('patient')];
    });
    if (String(bearer.sub || '').trim() === cardId || (allowScopedCard && scopedCards.includes(cardId))) return;

    const email = normalizeIndexedEmail(bearer.email);
    const phone = normalizeIndexedPhone(bearer.phone_number || bearer.phone);
    const contacts = [
      ...(email ? [{ name: SchemaOrgOrganizationClaim.OwnerEmail, value: email }] : []),
      ...(phone ? [{ name: SchemaOrgOrganizationClaim.OwnerTelephone, value: phone }] : []),
    ];
    for (const contact of contacts) {
      const matches = await this.vaultRepository.query(collectionName, {
        sectionId: INDIVIDUAL_DIRECTORY_SECTION,
        where: [
          { name: SchemaOrgOrganizationClaim.SameAs, value: cardId },
          contact,
        ],
      }, { hydrate: false });
      if (matches.length > 0) return;
    }
    throw new ManagerError('The authenticated actor cannot manage this Subject collection.', IssueType.Forbidden);
  }
}
