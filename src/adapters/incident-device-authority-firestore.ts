import { randomUUID } from 'node:crypto';
import type { Firestore } from '@google-cloud/firestore';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type {
  IncidentDeviceReadAudit, IncidentDeviceReadGrant, IncidentDeviceReadScope,
} from '../services/IncidentDeviceReadService';
import { getTenantVaultId } from '../utils/tenant';

type DeviceGrant = Readonly<{
  sourceId: string;
  patientId: string;
  deviceId: string;
  measuredSince: string;
  validUntil: string;
}>;

type StoredGrant = Readonly<{
  target: IncidentDeviceReadScope;
  revision: string;
  grant: DeviceGrant;
}>;

type Options = Readonly<{
  namespace: string;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
  getCustodianAccessToken(grant: DeviceGrant, scope: IncidentDeviceReadScope): Promise<string | undefined>;
  now?: () => number;
}>;

function binding(scope: IncidentDeviceReadScope): string {
  const keys = [scope.tenantId, scope.jurisdiction, scope.sector, scope.incidentId, scope.responderDid, scope.subjectDid];
  if (!keys.every(key => typeof key === 'string' && key.trim() && key.length < 1024)) {
    throw new TypeError('Invalid incident device grant scope.');
  }
  return JSON.stringify(keys);
}

function scopeSnapshot(scope: IncidentDeviceReadScope): IncidentDeviceReadScope {
  const { tenantId, jurisdiction, sector, incidentId, responderDid, subjectDid } = scope;
  return Object.freeze({ tenantId, jurisdiction, sector, incidentId, responderDid, subjectDid });
}

function validGrant(grant: DeviceGrant, now: number): boolean {
  const fhirId = /^[A-Za-z0-9.-]{1,64}$/u;
  return typeof grant.sourceId === 'string' && /^[A-Za-z0-9._-]{1,128}$/u.test(grant.sourceId)
    && typeof grant.patientId === 'string' && typeof grant.deviceId === 'string'
    && fhirId.test(grant.patientId) && fhirId.test(grant.deviceId)
    && !['.', '..'].includes(grant.patientId) && !['.', '..'].includes(grant.deviceId)
    && typeof grant.measuredSince === 'string' && typeof grant.validUntil === 'string'
    && Date.parse(grant.measuredSince) <= now && Date.parse(grant.validUntil) > now;
}

/** Persists a server-adjudicated grant. The caller owns the incident and Consent decisions. */
export class IncidentDeviceAuthorityFirestore {
  private readonly now: () => number;

  constructor(private readonly firestore: Pick<Firestore, 'collection' | 'runTransaction'>, private readonly options: Options) {
    if (!/^[a-z][a-z0-9-]{0,90}$/u.test(options.namespace)) throw new TypeError('Invalid incident device authority namespace.');
    this.now = options.now ?? Date.now;
  }

  /** A current revision is required for every replacement, including one after withdrawal. */
  async replaceGrant(scope: IncidentDeviceReadScope, expectedRevision: string | null, grant: DeviceGrant): Promise<string | undefined> {
    const context = await this.context(scope);
    const { sourceId, patientId, deviceId, measuredSince, validUntil } = grant;
    const clean = { sourceId, patientId, deviceId, measuredSince, validUntil };
    if (!validGrant(clean, this.now())) throw new TypeError('Invalid incident device grant.');
    const revision = randomUUID();
    const content = { target: context.scope, revision, grant: clean };
    const protectedGrant = await this.options.kms.protectConfidentialData({
      id: context.reference.id, status: EntityLifecycleStatus.Active, sequence: 0, versionId: revision, content,
    }, context.vaultId);
    return this.firestore.runTransaction(async tx => {
      const snapshot = await tx.get(context.reference);
      const current = snapshot.data() as ConfidentialStorageDoc | undefined;
      if ((snapshot.exists ? current?.versionId : null) !== expectedRevision || !validGrant(clean, this.now())) return undefined;
      tx.set(context.reference, { ...protectedGrant, sequence: (current?.sequence ?? -1) + 1 });
      return revision;
    });
  }

  async revokeGrant(scope: IncidentDeviceReadScope, expectedRevision: string): Promise<string | undefined> {
    const { reference } = await this.context(scope);
    const next = randomUUID();
    return this.firestore.runTransaction(async tx => {
      const current = (await tx.get(reference)).data() as ConfidentialStorageDoc | undefined;
      if (!current || current.status !== EntityLifecycleStatus.Active || current.versionId !== expectedRevision) return undefined;
      tx.set(reference, { id: reference.id, status: EntityLifecycleStatus.Inactive,
        sequence: current.sequence + 1, versionId: next });
      return next;
    });
  }

  async resolveAuthorization(scope: IncidentDeviceReadScope): Promise<IncidentDeviceReadGrant | undefined> {
    const context = await this.context(scope);
    const current = await this.currentGrant((await context.reference.get()).data() as ConfidentialStorageDoc | undefined, context);
    if (!current) return undefined;
    const { sourceId, patientId, deviceId, measuredSince, validUntil } = current.grant;
    const accessToken = await this.options.getCustodianAccessToken(current.grant, context.scope);
    if (typeof accessToken !== 'string' || !accessToken.trim() || Date.parse(validUntil) <= this.now()) return undefined;
    return { request: context.scope, grantId: context.reference.id, revision: current.revision, validUntil, sourceId,
      access: { accessToken, patientId, deviceId, measuredSince } };
  }

  async authorizeAndRecordDisclosure(input: IncidentDeviceReadAudit): Promise<boolean> {
    const { grantId, revision, sourceId, observationId } = input;
    const context = await this.context(input.request);
    if (grantId !== context.reference.id) return false;
    const audit = this.firestore.collection(`${this.options.namespace}-audits`).doc();
    return this.firestore.runTransaction(async tx => {
      const document = (await tx.get(context.reference)).data() as ConfidentialStorageDoc | undefined;
      if (document?.versionId !== revision) return false;
      const current = await this.currentGrant(document, context);
      if (!current || current.grant.sourceId !== sourceId) return false;
      const checkedAt = this.now();
      const content = { request: context.scope, grantId, revision, sourceId,
        ...(observationId === undefined ? {} : { observationId }), checkedAt: new Date(checkedAt).toISOString() };
      const encrypted = await this.options.kms.protectConfidentialData({
        id: audit.id, status: EntityLifecycleStatus.Active, sequence: 0, content,
      }, context.vaultId);
      if (Date.parse(current.grant.validUntil) <= this.now()) return false;
      tx.create(audit, encrypted);
      return true;
    });
  }

  private async context(input: IncidentDeviceReadScope) {
    const scope = scopeSnapshot(input);
    const key = binding(scope);
    const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
    const grantId = await this.options.kms.getHmacBase64Url(`incident-device-grant:${key}`, vaultId);
    const reference = this.firestore.collection(`${this.options.namespace}-grants`).doc(grantId);
    return { scope, key, vaultId, reference };
  }

  private async currentGrant(document: ConfidentialStorageDoc | undefined, context: {
    key: string; vaultId: string; reference: { id: string };
  }): Promise<StoredGrant | undefined> {
    if (document?.status !== EntityLifecycleStatus.Active || document.id !== context.reference.id) return undefined;
    const stored = await this.options.kms.unprotectConfidentialData<StoredGrant>(document, context.vaultId);
    if (stored.revision !== document.versionId || binding(stored.target) !== context.key || !validGrant(stored.grant, this.now())) return undefined;
    return stored;
  }
}
