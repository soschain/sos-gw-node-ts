import { createHash, randomBytes } from 'node:crypto';
import dicomParser from 'dicom-parser';
import { CodingSystem, IssueType, ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { ImagingStudyClaim } from 'fhir-data-utils-ts/claims';
import { dicomModalitySystem, imagingStudyFlatToFhirR4 } from 'fhir-data-utils-ts/converters';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import { DataCollectionIds } from 'sos-data-utils-ts/gateway-data-collections';
import {
  dicomStudyIdentifierPrefix,
  isDicomUid,
  maxDicomInstanceBytes,
  maxPersonalImagingStudyInstances,
  orderPersonalImagingManifest,
  type DicomInstanceIdentity,
  type PersonalImagingStudyRegistration,
} from 'sos-data-utils-ts/personal-imaging-study-contract';
import { ManagerError } from 'sos-sdk-core-ts/manager-error';
import type { IVaultRepository, VaultDocumentAddress } from '../database/repositories/vault/vault.repository';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ImagingStudyInstanceVault } from '../services/ImagingStudyInstanceVault';
import { getEnvSectionId } from '../utils/section-env';

export type ImagingStudyScope = Readonly<{ collection: string; vaultId: string; subjectDid: string }>;

type StudyInputClaims = Readonly<{ [ImagingStudyClaim.Identifier]: string }>;
type RegisteredClaims = StudyInputClaims & Readonly<{
  [ImagingStudyClaim.Subject]: string;
  [ImagingStudyClaim.Status]: 'available';
  [ImagingStudyClaim.NumberOfSeries]: number;
  [ImagingStudyClaim.NumberOfInstances]: number;
  [ImagingStudyClaim.Started]?: string;
  [ImagingStudyClaim.Modality]?: string;
}>;
type Study = Readonly<{
  claims: StudyInputClaims;
  subjectDid: string;
  studyKey: string;
  manifest: readonly DicomInstanceIdentity[];
}>;
type InstanceMetadata = Readonly<{ instanceNumber?: number; modality?: string; sopClassUid?: string; date?: string; patient?: string }>;
type ParsedInstance = { identity: DicomInstanceIdentity; metadata: InstanceMetadata & { sopClassUid: string; modality: string } };
type Receipt = Readonly<{ blobRef: string; digest: string; metadata: InstanceMetadata }>;
type Options = Readonly<{
  repository: IVaultRepository;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData' | 'protectAttributesNameAndValue'>;
  instances: ImagingStudyInstanceVault;
}>;


function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new ManagerError('Invalid ImagingStudy input.', IssueType.Invalid);
  }
  return value as Record<string, unknown>;
}

function readImportInput(resource: unknown, manifest: unknown) {
  const imagingStudy = record(resource);
  const meta = record(imagingStudy.meta);
  const claims = record(meta.claims);
  const identifier = claims[ImagingStudyClaim.Identifier];
  if (imagingStudy.resourceType !== ResourceTypesFhirR4.ImagingStudy || Object.keys(imagingStudy).length !== 2
    || Object.keys(meta).length !== 1 || Object.keys(claims).length !== 1
    || typeof identifier !== 'string' || !identifier.startsWith(dicomStudyIdentifierPrefix)
    || !isDicomUid(identifier.slice(dicomStudyIdentifierPrefix.length))
    || !Array.isArray(manifest) || !manifest.length || manifest.length > maxPersonalImagingStudyInstances) {
    throw new ManagerError('Expected ImagingStudy identifier claims and a bounded instance manifest.', IssueType.Invalid);
  }
  const studyUid = identifier.slice(dicomStudyIdentifierPrefix.length);
  const identities = manifest.map(input => {
    const { studyUid: declaredStudyUid, seriesUid, instanceUid } = record(input);
    if (declaredStudyUid !== studyUid || !isDicomUid(seriesUid) || !isDicomUid(instanceUid)) {
      throw new ManagerError('Invalid or mismatched DICOM instance in manifest.', IssueType.Invalid);
    }
    return { studyUid, seriesUid, instanceUid };
  });
  if (new Set(identities.map(value => value.instanceUid)).size !== identities.length) {
    throw new ManagerError('A DICOM instance may appear only once in an import manifest.', IssueType.Invalid);
  }
  return { claims: { [ImagingStudyClaim.Identifier]: identifier }, studyUid, manifest: orderPersonalImagingManifest(identities) };
}

const hash = (value: string | Uint8Array) => createHash('sha256').update(value).digest('base64url');
const uploadAddress = (documentId: string) => ({ sectionId: getEnvSectionId('imaging-study-imports'), documentId });
const receiptAddress = (studyId: string, instanceId: string) => ({
  sectionId: getEnvSectionId('imaging-study-instance-receipts'), documentId: hash(JSON.stringify([studyId, instanceId])),
});
const studyAddress = (documentId: string) => ({ sectionId: getEnvSectionId(DataCollectionIds.imagingStudies), documentId });
const asResource = (id: string, claims: RegisteredClaims) => ({
  id, resourceType: ResourceTypesFhirR4.ImagingStudy, meta: { claims },
});

/** Uses the subject and collection already authorized by the gateway entry point. */
export class ImagingStudyImportManager {
  constructor(private readonly options: Options) {}

  private async protect(scope: ImagingStudyScope, id: string, content: Record<string, unknown>, indexed?: ConfidentialStorageDoc['indexed']) {
    const protectedDoc = await this.options.kms.protectConfidentialData({
      id, status: EntityLifecycleStatus.Active, sequence: 0, content, ...(indexed && { indexed }),
    }, scope.vaultId);
    if (!protectedDoc.jwe || protectedDoc.content !== undefined) throw new Error('ImagingStudy protection failed.');
    return protectedDoc;
  }

  private async open<T>(scope: ImagingStudyScope, address: VaultDocumentAddress, doc?: ConfidentialStorageDoc) {
    const stored = doc ?? await this.options.repository.get<ConfidentialStorageDoc>(scope.collection, address.documentId, address.sectionId);
    if (!stored) return undefined;
    if (stored.id !== address.documentId || stored.status !== EntityLifecycleStatus.Active || stored.content !== undefined || !stored.jwe) {
      throw new Error('Invalid ImagingStudy confidential record.');
    }
    return this.options.kms.unprotectConfidentialData<T>(stored, scope.vaultId);
  }

  private async loadStudy(scope: ImagingStudyScope, id: string): Promise<Study> {
    if (!/^[A-Za-z0-9_-]{43}$/u.test(id)) throw new ManagerError('Invalid ImagingStudy identifier.', IssueType.Invalid);
    const study = await this.open<Study>(scope, uploadAddress(id));
    if (!study || study.subjectDid !== scope.subjectDid) throw new ManagerError('ImagingStudy not found.', IssueType.NotFound);
    return study;
  }

  private studyId(scope: ImagingStudyScope, studyUid: string) {
    if (!isDicomUid(studyUid)) throw new ManagerError('Invalid DICOM study UID.', IssueType.Invalid);
    return this.options.kms.getHmacBase64Url(JSON.stringify(['ImagingStudy', scope.subjectDid, studyUid]), scope.vaultId);
  }

  private async receipts(scope: ImagingStudyScope, id: string, manifest: Study['manifest']) {
    const result: Array<{ identity: DicomInstanceIdentity; receipt: Receipt }> = [];
    for (let offset = 0; offset < manifest.length; offset += 32) {
      const present = await Promise.all(manifest.slice(offset, offset + 32).map(async identity => ({
        identity, receipt: await this.open<Receipt>(scope, receiptAddress(id, identity.instanceUid)),
      })));
      for (const item of present) if (item.receipt) result.push({ identity: item.identity, receipt: item.receipt });
    }
    return result;
  }

  async start(scope: ImagingStudyScope, resource: unknown, manifest: unknown) {
    const input = readImportInput(resource, manifest);
    const id = await this.studyId(scope, input.studyUid);
    const address = uploadAddress(id);
    const studyKey = randomBytes(32);
    let created: boolean;
    try {
      const protectedDoc = await this.protect(scope, id, {
        claims: input.claims, subjectDid: scope.subjectDid, manifest: input.manifest, studyKey: studyKey.toString('base64url'),
      });
      created = await this.options.repository.transactVaultDocuments<ConfidentialStorageDoc, boolean>(scope.collection, [address], async tx => {
        const previous = tx.read(address);
        if (!previous) {
          tx.write(address, protectedDoc);
          return true;
        }
        const current = await this.open<Study>(scope, address, previous);
        if (current?.subjectDid !== scope.subjectDid
          || JSON.stringify(orderPersonalImagingManifest(current.manifest)) !== JSON.stringify(input.manifest)) {
          throw new ManagerError('An import with a different manifest already exists.', IssueType.Conflict);
        }
        return false;
      });
    } finally {
      studyKey.fill(0);
    }
    return created ? { id, received: [], complete: false } : this.status(scope, id);
  }

  async status(scope: ImagingStudyScope, id: string) {
    const study = await this.loadStudy(scope, id);
    const [received, registration] = await Promise.all([
      this.receipts(scope, id, study.manifest),
      this.open<{ claims: RegisteredClaims }>(scope, studyAddress(id)),
    ]);
    return { id, received: received.map(item => item.identity.instanceUid), complete: !!registration };
  }

  async storeInstance(scope: ImagingStudyScope, id: string, identity: Pick<DicomInstanceIdentity, 'seriesUid' | 'instanceUid'>, bytes: Uint8Array): Promise<void> {
    const parsed = this.parseInstance(bytes);
    if (parsed.identity.instanceUid !== identity.instanceUid || parsed.identity.seriesUid !== identity.seriesUid) {
      throw new ManagerError('DICOM instance does not match the requested instance.', IssueType.Invalid);
    }
    await this.storeParsedInstance(scope, id, parsed, bytes);
  }

  async storeDicom(scope: ImagingStudyScope, studyUid: string, bytes: Uint8Array) {
    const parsed = this.parseInstance(bytes);
    if (parsed.identity.studyUid !== studyUid) throw new ManagerError('DICOM instance does not match the requested study.', IssueType.Invalid);
    await this.storeParsedInstance(scope, await this.studyId(scope, studyUid), parsed, bytes);
    return { instanceUid: parsed.identity.instanceUid, sopClassUid: parsed.metadata.sopClassUid };
  }

  private async storeParsedInstance(scope: ImagingStudyScope, id: string, { identity, metadata }: ParsedInstance, bytes: Uint8Array) {
    const study = await this.loadStudy(scope, id);
    const expected = study.manifest.some(item => item.instanceUid === identity.instanceUid
      && item.seriesUid === identity.seriesUid && item.studyUid === identity.studyUid);
    if (!expected) {
      throw new ManagerError('DICOM instance does not match the import manifest.', IssueType.Invalid);
    }
    const address = receiptAddress(id, identity.instanceUid);
    const digest = hash(bytes);
    const previous = await this.open<Receipt>(scope, address);
    if (previous) {
      if (previous.digest !== digest) throw new ManagerError('The DICOM instance already exists with different bytes.', IssueType.Conflict);
      return;
    }
    const studyKey = Buffer.from(study.studyKey, 'base64url');
    let blobRef: string;
    try {
      blobRef = await this.options.instances.store(studyKey, {
        vaultId: scope.vaultId, studyId: id, instanceId: identity.instanceUid,
      }, bytes);
    } finally {
      studyKey.fill(0);
    }
    const receipt = await this.protect(scope, address.documentId, { blobRef, digest, metadata });
    const result = await this.options.repository.transactVaultDocuments<ConfidentialStorageDoc, 'stored' | 'duplicate' | 'conflict'>(
      scope.collection, [address], async tx => {
        const winner = tx.read(address);
        if (winner) {
          const committed = await this.open<Receipt>(scope, address, winner);
          return committed?.digest === digest ? 'duplicate' : 'conflict';
        }
        tx.write(address, receipt);
        return 'stored';
      },
    );
    if (result !== 'stored') await this.options.instances.discard(blobRef);
    if (result === 'conflict') throw new ManagerError('The DICOM instance already exists with different bytes.', IssueType.Conflict);
  }

  private parseInstance(bytes: Uint8Array): ParsedInstance {
    if (!bytes.length || bytes.length > maxDicomInstanceBytes) {
      throw new ManagerError('Invalid DICOM instance size.', IssueType.Invalid);
    }
    try {
      const parsed = dicomParser.parseDicom(bytes, { untilTag: 'x7fe00010' });
      const studyUid = parsed.string('x0020000d');
      const seriesUid = parsed.string('x0020000e');
      const instanceUid = parsed.string('x00080018');
      const sopClassUid = parsed.string('x00080016');
      const modality = parsed.string('x00080060');
      if (isDicomUid(studyUid) && isDicomUid(seriesUid) && isDicomUid(instanceUid) && isDicomUid(sopClassUid)
        && modality && /^[A-Z0-9_]{1,16}$/u.test(modality) && parsed.elements.x7fe00010) {
        const instanceNumber = parsed.intString('x00200013');
        const date = parsed.string('x00080020');
        const patientId = parsed.string('x00100020')?.trim();
        const issuer = parsed.string('x00100021')?.trim();
        return { identity: { studyUid, seriesUid, instanceUid }, metadata: {
          sopClassUid, modality, ...(Number.isSafeInteger(instanceNumber) && { instanceNumber }),
          ...(date && /^\d{8}$/u.test(date) && { date: date.replace(/^(\d{4})(\d{2})(\d{2})$/u, '$1-$2-$3') }),
          ...(patientId && { patient: hash(JSON.stringify([issuer ?? '', patientId])) }),
        } };
      }
    } catch {
      // The parser can include original DICOM data in its errors.
    }
    throw new ManagerError('The uploaded DICOM does not match its declared image instance.', IssueType.Invalid);
  }

  private async prepareRegistration(scope: ImagingStudyScope, { id, studyUid }: PersonalImagingStudyRegistration) {
    const study = await this.loadStudy(scope, id);
    if (study.claims[ImagingStudyClaim.Identifier] !== `${dicomStudyIdentifierPrefix}${studyUid}`) {
      throw new ManagerError('Registration does not match the imported study.', IssueType.Invalid);
    }
    const address = studyAddress(id);
    const current = await this.open<{ claims: RegisteredClaims }>(scope, address);
    if (current) return { address, resource: asResource(id, current.claims), record: undefined };
    const receipts = await this.receipts(scope, id, study.manifest);
    if (receipts.length !== study.manifest.length) {
      throw new ManagerError('The ImagingStudy still has missing instances.', IssueType.Conflict);
    }
    const patients = new Set(receipts.flatMap(({ receipt }) => receipt.metadata.patient ?? []));
    if (patients.size > 1) throw new ManagerError('The DICOM study has inconsistent patient identifiers.', IssueType.Conflict);
    const dates = new Set(receipts.flatMap(({ receipt }) => receipt.metadata.date ?? []));
    const modalities = [...new Set(receipts.flatMap(({ receipt }) => receipt.metadata.modality ?? []))].sort();
    const claims: RegisteredClaims = {
      ...study.claims,
      [ImagingStudyClaim.Subject]: scope.subjectDid,
      [ImagingStudyClaim.Status]: 'available',
      [ImagingStudyClaim.NumberOfInstances]: study.manifest.length,
      [ImagingStudyClaim.NumberOfSeries]: new Set(study.manifest.map(item => item.seriesUid)).size,
      ...(dates.size === 1 && { [ImagingStudyClaim.Started]: [...dates][0] }),
      ...(modalities.length && {
        [ImagingStudyClaim.Modality]: modalities.map(code => `${dicomModalitySystem}|${code}`).join(','),
      }),
    };
    await this.projectFhir(scope, id, study, claims, receipts);
    const attributes = await this.options.kms.protectAttributesNameAndValue([
      { name: ImagingStudyClaim.Subject, value: claims[ImagingStudyClaim.Subject], type: 'string' },
      { name: ImagingStudyClaim.Identifier, value: claims[ImagingStudyClaim.Identifier], type: 'string' },
    ], scope.vaultId);
    if (attributes.length !== 2 || attributes.some(item => !item.name || !item.value)) throw new Error('ImagingStudy index protection failed.');
    const registered = await this.protect(scope, id, { claims }, { attributes });
    return { address, resource: asResource(id, claims), record: registered };
  }

  async register(scope: ImagingStudyScope, studies: readonly PersonalImagingStudyRegistration[]) {
    const registrations: Awaited<ReturnType<ImagingStudyImportManager['prepareRegistration']>>[] = [];
    for (const study of studies) registrations.push(await this.prepareRegistration(scope, study));
    const writes = registrations.filter(registration => registration.record);
    if (writes.length) {
      await this.options.repository.transactVaultDocuments<ConfidentialStorageDoc, void>(
        scope.collection, writes.map(write => write.address), async tx => {
          for (const write of writes) if (write.record && !tx.read(write.address)) tx.write(write.address, write.record);
        },
      );
    }
    return registrations.map(registration => registration.resource);
  }

  async readInstance(scope: ImagingStudyScope, id: string, instanceUid: string) {
    const study = await this.loadStudy(scope, id);
    if (!study.manifest.some(item => item.instanceUid === instanceUid)
      || !await this.open<{ claims: RegisteredClaims }>(scope, studyAddress(id))) {
      throw new ManagerError('DICOM instance not found.', IssueType.NotFound);
    }
    const receipt = await this.open<Receipt>(scope, receiptAddress(id, instanceUid));
    if (!receipt) throw new Error('The registered imaging manifest has a missing receipt.');
    return this.readStoredInstance(scope, id, study, instanceUid, receipt);
  }

  private async readStoredInstance(scope: ImagingStudyScope, id: string, study: Study, instanceUid: string, receipt: Receipt) {
    const studyKey = Buffer.from(study.studyKey, 'base64url');
    try {
      return await this.options.instances.read(studyKey, { vaultId: scope.vaultId, studyId: id, instanceId: instanceUid }, receipt.blobRef);
    } finally {
      studyKey.fill(0);
    }
  }

  async readDicom(scope: ImagingStudyScope, studyUid: string, seriesUid: string, instanceUid: string) {
    const id = await this.studyId(scope, studyUid);
    const study = await this.loadStudy(scope, id);
    if (!study.manifest.some(instance => instance.seriesUid === seriesUid && instance.instanceUid === instanceUid)) {
      throw new ManagerError('DICOM instance not found.', IssueType.NotFound);
    }
    return this.readInstance(scope, id, instanceUid);
  }

  private async projectFhir(scope: ImagingStudyScope, id: string, study: Study, claims: RegisteredClaims,
    receipts: ReadonlyArray<{ identity: DicomInstanceIdentity; receipt: Receipt }>,
  ) {
    const instances = [];
    for (const { identity, receipt } of receipts) {
      let { metadata } = receipt;
      if (!metadata.sopClassUid || !metadata.modality) {
        // Older sealed receipts carried the original bytes without these projection fields.
        const bytes = await this.readStoredInstance(scope, id, study, identity.instanceUid, receipt);
        const original = this.parseInstance(bytes);
        if (original.identity.studyUid !== identity.studyUid || original.identity.seriesUid !== identity.seriesUid
          || original.identity.instanceUid !== identity.instanceUid || hash(bytes) !== receipt.digest) {
          throw new ManagerError('DICOM original does not match its receipt.', IssueType.Conflict);
        }
        metadata = original.metadata;
      }
      if (!metadata.sopClassUid || !metadata.modality) throw new ManagerError('Incomplete DICOM projection metadata.', IssueType.Conflict);
      instances.push({ ...identity, sopClassUid: metadata.sopClassUid, modality: metadata.modality, instanceNumber: metadata.instanceNumber });
    }
    const flat = {
      ...claims,
      [ImagingStudyClaim.NumberOfSeries]: String(claims[ImagingStudyClaim.NumberOfSeries]),
      [ImagingStudyClaim.NumberOfInstances]: String(claims[ImagingStudyClaim.NumberOfInstances]),
    };
    try {
      return {
        ...imagingStudyFlatToFhirR4(flat, instances),
        id: Buffer.from(id, 'base64url').toString('hex'),
        subject: { type: ResourceTypesFhirR4.Patient, identifier: { system: CodingSystem.uuid, value: scope.subjectDid } },
      };
    }
    catch { throw new ManagerError('DICOM series metadata cannot be projected to FHIR R4.', IssueType.Conflict); }
  }

  async readStudy(scope: ImagingStudyScope, id: string) {
    const study = await this.loadStudy(scope, id);
    const registered = await this.open<{ claims: RegisteredClaims }>(scope, studyAddress(id));
    if (!registered || registered.claims[ImagingStudyClaim.Subject] !== scope.subjectDid) {
      throw new ManagerError('ImagingStudy not found.', IssueType.NotFound);
    }
    const receipts = await this.receipts(scope, id, study.manifest);
    if (receipts.length !== study.manifest.length) throw new Error('The registered imaging manifest has a missing receipt.');
    const manifest = receipts.map(({ identity, receipt }) => ({
      ...identity, ...(receipt.metadata.instanceNumber !== undefined && { instanceNumber: receipt.metadata.instanceNumber }),
    }));
    const fhirR4 = await this.projectFhir(scope, id, study, registered.claims, receipts);
    return { resource: asResource(id, registered.claims), manifest, fhirR4 };
  }

  async list(scope: ImagingStudyScope, after?: string) {
    if (after !== undefined && !/^[A-Za-z0-9_-]{43}$/u.test(after)) {
      throw new ManagerError('Invalid ImagingStudy cursor.', IssueType.Invalid);
    }
    const [subject] = await this.options.kms.protectAttributesNameAndValue([
      { name: ImagingStudyClaim.Subject, value: scope.subjectDid, type: 'string' },
    ], scope.vaultId);
    if (!subject?.name || !subject.value) throw new Error('ImagingStudy index protection failed.');
    const limit = 50;
    const sectionId = studyAddress('').sectionId;
    const rows = await this.options.repository.query(scope.collection, { sectionId, where: [subject] }, { page: { limit, after } });
    const resources = await Promise.all(rows.map(async (row: ConfidentialStorageDoc) => {
      const registered = await this.open<{ claims: RegisteredClaims }>(scope, studyAddress(row.id), row);
      if (!registered || registered.claims[ImagingStudyClaim.Subject] !== scope.subjectDid) throw new Error('Invalid ImagingStudy subject index.');
      return asResource(row.id, registered.claims);
    }));
    return { resources, next: rows.length === limit ? rows.at(-1)?.id : undefined };
  }
}
