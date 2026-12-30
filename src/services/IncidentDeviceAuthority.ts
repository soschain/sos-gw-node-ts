import { randomUUID } from 'node:crypto';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import type {
  IncidentDeviceReadAudit, IncidentDeviceReadGrant, IncidentDeviceReadScope,
} from './IncidentDeviceReadService';
import { getTenantVaultId } from '../utils/tenant';
import { isCurrentIncidentDeviceReading, type PreparedIncidentDeviceReading } from './IncidentDeviceVaultSource';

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

export type IncidentDeviceAuthorityOptions = Readonly<{
  namespace: string;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
  /** null selects an in-process source; undefined leaves the read unauthorized. */
  getCustodianAccessToken(grant: DeviceGrant, scope: IncidentDeviceReadScope): Promise<string | null | undefined>;
  now?: () => number;
}>;

export type IncidentDeviceAuthorityKey = Readonly<{ vaultId: string; grantId: string }>;

type AuthorityWrite = (kind: 'grant' | 'audit', record: ConfidentialStorageDoc) => Promise<void> | void;

export interface IncidentDeviceAuthorityStore {
  read(key: IncidentDeviceAuthorityKey): Promise<ConfidentialStorageDoc | undefined>;
  transact<T>(
    key: IncidentDeviceAuthorityKey,
    operation: (current: ConfidentialStorageDoc | undefined, write: AuthorityWrite) => Promise<T>,
    auditId?: string,
  ): Promise<T>;
  storeAuthorizedReading(
    key: IncidentDeviceAuthorityKey,
    reading: PreparedIncidentDeviceReading,
    authorize: (current: ConfidentialStorageDoc | undefined) => Promise<boolean>,
  ): Promise<boolean>;
}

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
export class IncidentDeviceAuthority {
  private readonly now: () => number;

  constructor(private readonly store: IncidentDeviceAuthorityStore, private readonly options: IncidentDeviceAuthorityOptions) {
    if (!/^[a-z][a-z0-9-]{0,90}$/u.test(options.namespace)) throw new TypeError('Invalid incident device authority namespace.');
    this.now = options.now ?? Date.now;
  }

  async currentRevision(scope: IncidentDeviceReadScope): Promise<string | null> {
    const context = await this.context(scope);
    const current = await this.store.read(context);
    if (!current) return null;
    if (current.id !== context.grantId || !current.versionId) throw new Error('Invalid incident device grant revision.');
    return current.versionId;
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
      id: context.grantId, status: EntityLifecycleStatus.Active, sequence: 0, versionId: revision, content,
    }, context.vaultId);
    return this.store.transact(context, async (current, write) => {
      if ((current ? current.versionId : null) !== expectedRevision || !validGrant(clean, this.now())) return undefined;
      await write('grant', { ...protectedGrant, sequence: (current?.sequence ?? -1) + 1 });
      return revision;
    });
  }

  async revokeGrant(scope: IncidentDeviceReadScope, expectedRevision: string): Promise<string | undefined> {
    const context = await this.context(scope);
    const next = randomUUID();
    return this.store.transact(context, async (current, write) => {
      if (!current || current.status !== EntityLifecycleStatus.Active || current.versionId !== expectedRevision) return undefined;
      await write('grant', { id: context.grantId, status: EntityLifecycleStatus.Inactive,
        sequence: current.sequence + 1, versionId: next });
      return next;
    });
  }

  async resolveAuthorization(scope: IncidentDeviceReadScope): Promise<IncidentDeviceReadGrant | undefined> {
    const context = await this.context(scope);
    const current = await this.currentGrant(await this.store.read(context), context);
    if (!current) return undefined;
    const { sourceId, patientId, deviceId, measuredSince, validUntil } = current.grant;
    const accessToken = await this.options.getCustodianAccessToken(current.grant, context.scope);
    if ((accessToken !== null && (typeof accessToken !== 'string' || !accessToken.trim()))
      || Date.parse(validUntil) <= this.now()) return undefined;
    return { request: context.scope, grantId: context.grantId, revision: current.revision, validUntil, sourceId,
      access: { ...(accessToken !== null && { accessToken }), patientId, deviceId, measuredSince } };
  }

  async recordAuthorizedReading(
    expected: IncidentDeviceReadGrant,
    startsAt: string,
    reading: PreparedIncidentDeviceReading,
  ): Promise<boolean> {
    const context = await this.context(expected.request);
    if (context.grantId !== expected.grantId) return false;
    return this.store.storeAuthorizedReading(context, reading, async document => {
      if (document?.versionId !== expected.revision) return false;
      const current = await this.currentGrant(document, context);
      if (!current || current.grant.sourceId !== expected.sourceId || current.grant.validUntil !== expected.validUntil
        || current.grant.patientId !== expected.access.patientId || current.grant.deviceId !== expected.access.deviceId) return false;
      const now = this.now();
      return Date.parse(current.grant.validUntil) > now
        && reading.measuredAt >= Math.max(Date.parse(startsAt), Date.parse(current.grant.measuredSince))
        && isCurrentIncidentDeviceReading(reading.measuredAt, now);
    });
  }

  async authorizeAndRecordDisclosure(input: IncidentDeviceReadAudit): Promise<boolean> {
    const { grantId, revision, sourceId, observationId } = input;
    const context = await this.context(input.request);
    if (grantId !== context.grantId) return false;
    const auditId = randomUUID();
    return this.store.transact(context, async (document, write) => {
      if (document?.versionId !== revision) return false;
      const current = await this.currentGrant(document, context);
      if (!current || current.grant.sourceId !== sourceId) return false;
      const checkedAt = this.now();
      const content = { request: context.scope, grantId, revision, sourceId,
        ...(observationId === undefined ? {} : { observationId }), checkedAt: new Date(checkedAt).toISOString() };
      const encrypted = await this.options.kms.protectConfidentialData({
        id: auditId, status: EntityLifecycleStatus.Active, sequence: 0, content,
      }, context.vaultId);
      if (Date.parse(current.grant.validUntil) <= this.now()) return false;
      await write('audit', encrypted);
      return true;
    }, auditId);
  }

  private async context(input: IncidentDeviceReadScope) {
    const scope = scopeSnapshot(input);
    const key = binding(scope);
    const vaultId = getTenantVaultId(scope.sector, scope.tenantId);
    const grantId = await this.options.kms.getHmacBase64Url(`incident-device-grant:${key}`, vaultId);
    return { scope, key, vaultId, grantId };
  }

  private async currentGrant(document: ConfidentialStorageDoc | undefined, context: {
    key: string; vaultId: string; grantId: string;
  }): Promise<StoredGrant | undefined> {
    if (document?.status !== EntityLifecycleStatus.Active || document.id !== context.grantId) return undefined;
    const stored = await this.options.kms.unprotectConfidentialData<StoredGrant>(document, context.vaultId);
    if (stored.revision !== document.versionId || binding(stored.target) !== context.key || !validGrant(stored.grant, this.now())) return undefined;
    return stored;
  }
}
