import { ObservationClaim, type VitalSignObservationGraph } from 'fhir-data-utils-ts/vital-sign-observations';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository, VaultDocumentAddress } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { getEnvSectionId } from '../utils/section-env';
import { checkedIncidentHeartRate, normalizeIncidentHeartRateClaims, type IncidentDeviceBinding } from './incident-device-heart-rate';

type Options = Readonly<{
  repository: Pick<IVaultRepository, 'put' | 'getContainersInSection'>;
  vaultId: string;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
  clock?: () => Date;
}>;

const minute = 60_000;
const readingWindow = 2 * minute;
const section = 'incident-device-readings';

export type PreparedIncidentDeviceReading = Readonly<{
  address: VaultDocumentAddress;
  document: ConfidentialStorageDoc;
  measuredAt: number;
}>;

export function isCurrentIncidentDeviceReading(measuredAt: number, now: number): boolean {
  return measuredAt >= now - readingWindow && measuredAt <= now;
}

/** A source bound to the verified tenant vault. Callers authorize the exact device association. */
export class IncidentDeviceVaultSource {
  private readonly clock: () => Date;

  constructor(private readonly options: Options) {
    this.clock = options.clock ?? (() => new Date());
  }

  async record(binding: IncidentDeviceBinding, reading: VitalSignObservationGraph): Promise<void> {
    const { address, document } = await this.prepareRecord(binding, reading);
    if (!await this.options.repository.put(this.options.vaultId, [document], address.sectionId)) {
      throw new Error('The incident device reading could not be stored.');
    }
  }

  async prepareRecord(binding: IncidentDeviceBinding, reading: VitalSignObservationGraph): Promise<PreparedIncidentDeviceReading> {
    const { vaultId, kms } = this.options;
    const now = this.clock().getTime();
    const { claims } = checkedIncidentHeartRate(reading, binding, now - readingWindow, now).primary;
    const measuredAt = Date.parse(claims[ObservationClaim.EffectiveDateTime]);
    const bucket = Math.floor(measuredAt / minute);
    const [sectionId, id] = await Promise.all([
      this.sectionId(binding, bucket),
      kms.getHmacBase64Url(JSON.stringify([section, 'reading', claims]), vaultId),
    ]);
    const document = await kms.protectConfidentialData({
      id, status: EntityLifecycleStatus.Active, sequence: 0, content: { claims },
    }, vaultId);
    return { address: { sectionId, documentId: id }, document, measuredAt };
  }

  async readLatest(access: IncidentDeviceBinding & { measuredSince: string }): Promise<VitalSignObservationGraph | undefined> {
    const { repository, vaultId, kms } = this.options;
    const now = this.clock().getTime();
    const floor = Math.max(now - readingWindow, Date.parse(access.measuredSince));
    if (!Number.isFinite(floor) || floor > now) return undefined;

    for (let bucket = Math.floor(now / minute); bucket >= Math.floor(floor / minute); bucket--) {
      const sectionId = await this.sectionId(access, bucket);
      const documents = await repository.getContainersInSection<ConfidentialStorageDoc>(vaultId, sectionId);
      let latest: VitalSignObservationGraph | undefined;
      let latestTime = -Infinity;
      let latestId = '';
      for (const document of documents) {
        if (document.status !== EntityLifecycleStatus.Active) continue;
        if (document.content !== undefined || !document.jwe) throw new Error('Invalid protected incident device reading.');
        const stored = await kms.unprotectConfidentialData<{ claims: Record<string, unknown> }>(document, vaultId);
        const timestamp = stored?.claims?.[ObservationClaim.EffectiveDateTime];
        const timestampMs = typeof timestamp === 'string' ? Date.parse(timestamp) : NaN;
        if (!Number.isFinite(timestampMs) || Math.floor(timestampMs / minute) !== bucket) {
          throw new Error('Invalid incident device reading time.');
        }
        if (timestampMs < floor || timestampMs > now) continue;
        const reading = normalizeIncidentHeartRateClaims(stored.claims, access, floor, now);
        if (timestampMs > latestTime || (timestampMs === latestTime && document.id > latestId)) {
          latest = reading;
          latestTime = timestampMs;
          latestId = document.id;
        }
      }
      if (latest) return latest;
    }

    return undefined;
  }

  private async sectionId(binding: IncidentDeviceBinding, minuteBucket: number): Promise<string> {
    const { kms, vaultId } = this.options;
    const key = await kms.getHmacBase64Url(JSON.stringify([
      section, 'bucket', binding.patientId, binding.deviceId, minuteBucket,
    ]), vaultId);
    return getEnvSectionId(`${section}_${key}`);
  }
}
