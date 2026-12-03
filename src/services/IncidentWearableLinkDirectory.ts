import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import {
  buildMobilityDeviceLink, buildMobilityDeviceProfile, MobilityDeviceInterfaceKind, type MobilityDeviceLink,
} from 'sos-data-utils-ts/location-proximity';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import { EntityLifecycleStatus } from '../gdc-backend-utils-node/models/enums';
import { getEnvSectionId } from '../utils/section-env';
import { getTenantVaultId } from '../utils/tenant';
import type { IncidentDeviceReadScope } from './IncidentDeviceReadService';

type CardScope = Pick<IncidentDeviceReadScope, 'tenantId' | 'jurisdiction' | 'sector' | 'subjectDid'>;
type Options = Readonly<{
  repository: Pick<IVaultRepository, 'get' | 'put'>;
  kms: Pick<IKmsService, 'getHmacBase64Url' | 'protectConfidentialData' | 'unprotectConfidentialData'>;
  clock?: () => Date;
}>;
type WearableRecord = Readonly<{
  link: MobilityDeviceLink;
  profile: ReturnType<typeof buildMobilityDeviceProfile>;
}>;

const section = 'incident-wearable-links';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

/** Private links use the card's index vault and a stable device reference without browser radio identifiers. */
export class IncidentWearableLinkDirectory {
  private readonly clock: () => Date;

  constructor(private readonly options: Options) {
    this.clock = options.clock ?? (() => new Date());
  }

  /** The trusted index enrollment supplies the verified card and registered unit. */
  async attach(scope: CardScope, unit: Readonly<{ deviceId: string; label: string }>): Promise<MobilityDeviceLink> {
    const existing = await this.resolve(scope, unit.deviceId);
    if (existing) return existing;
    const { kms, repository } = this.options;
    const context = await this.context(scope, unit.deviceId);
    const reference = `urn:uuid:${unit.deviceId}`;
    const profile = buildMobilityDeviceProfile({
      identifier: reference, identifierValue: unit.deviceId, name: unit.label,
    }, [{ key: 'heart-rate', kind: MobilityDeviceInterfaceKind.Bluetooth }]);
    const link = buildMobilityDeviceLink({
      deviceReference: reference, target: { kind: 'person', reference: scope.subjectDid },
      effectiveFrom: this.clock().toISOString(),
    });
    const content: WearableRecord = { link, profile };
    const document = await kms.protectConfidentialData({
      id: context.id, status: EntityLifecycleStatus.Active, sequence: 0, content,
    }, context.vaultId);
    if (!await repository.put(context.vaultId, [document], context.sectionId)) {
      throw new Error('The wearable link could not be stored.');
    }
    return link;
  }

  async resolve(scope: CardScope, deviceId: string): Promise<MobilityDeviceLink | undefined> {
    if (!uuid.test(deviceId)) return undefined;
    const { kms, repository } = this.options;
    const { id, vaultId, sectionId } = await this.context(scope, deviceId);
    const document = await repository.get<ConfidentialStorageDoc>(vaultId, id, sectionId);
    if (document?.status !== EntityLifecycleStatus.Active) return undefined;
    if (document.id !== id || !document.jwe || document.content !== undefined) throw new Error('Invalid protected wearable link.');
    const { link } = await kms.unprotectConfidentialData<WearableRecord>(document, vaultId);
    const now = this.clock().getTime();
    if (link.deviceReference !== `urn:uuid:${deviceId}` || link.target.kind !== 'person' || link.target.reference !== scope.subjectDid
      || !(Date.parse(link.effectiveFrom) <= now) || (link.effectiveUntil && !(Date.parse(link.effectiveUntil) > now))) return undefined;
    return link;
  }

  private async context(scope: CardScope, deviceId: string) {
    const { tenantId, jurisdiction, sector, subjectDid } = scope;
    const vaultId = getTenantVaultId(sector, tenantId);
    const id = await this.options.kms.getHmacBase64Url(JSON.stringify([section, jurisdiction, subjectDid, deviceId]), vaultId);
    return { id, vaultId, sectionId: getEnvSectionId(section) };
  }
}
