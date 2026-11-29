import {
  buildPublicHealthStatisticsProjection,
  type PublicHealthStatisticsProjection,
} from 'fhir-data-utils-ts/public-health-statistics';
import {
  PublicHealthStatisticsCollectionPurposes,
  type PublicHealthStatisticsCollectionPurpose,
} from 'sos-data-utils-ts/public-health-statistics-policy';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { getJurisdictionGroup } from '../utils/jurisdiction';
import type { PublicHealthStatisticLedgerMapping } from '../utils/public-health-statistics';
import { getEnvSectionId } from '../utils/section-env';

export type StatisticsCollectionOptions = Readonly<{
  repository: IVaultRepository;
  collection: string;
  countryZones?: Readonly<Record<string, string>>;
}>;

type StatisticsRecord = Readonly<{ id: string; projection: PublicHealthStatisticsProjection }>;

const allowedPurposes = new Set<string>(Object.values(PublicHealthStatisticsCollectionPurposes));

function sectionFor(purpose: PublicHealthStatisticsCollectionPurpose, zone: string): string {
  if (!allowedPurposes.has(purpose) || !/^[a-z][a-z0-9]{0,15}$/.test(zone)) {
    throw new TypeError('Invalid statistical purpose or zone.');
  }
  return getEnvSectionId(`${purpose}-${zone}`);
}

/** Additional zones are assigned by the host, independent of Fabric channel names. */
export function parseStatisticsCountryZones(raw?: string): Readonly<Record<string, string>> {
  if (!raw?.trim()) return {};
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TypeError('Statistical country zones must map country codes to zones.');
  }
  const entries = Object.entries(parsed);
  if (entries.some(([country, zone]) => !/^[A-Z]{2}$/.test(country)
    || typeof zone !== 'string' || !/^[a-z][a-z0-9]{0,15}$/.test(zone))) {
    throw new TypeError('Invalid statistical country or zone.');
  }
  return Object.freeze(Object.fromEntries(entries));
}

export class PublicHealthStatisticsCollection {
  constructor(private readonly options: StatisticsCollectionOptions) {}

  async register(mappings: readonly PublicHealthStatisticLedgerMapping[]): Promise<{ accepted: number }> {
    const batches = new Map<string, StatisticsRecord[]>();
    for (const { statisticId, contribution } of mappings) {
      const { projection } = contribution;
      const safeProjection = buildPublicHealthStatisticsProjection({
        subjectKind: projection.subjectKind,
        section: projection.section,
        codingSystem: projection.codingSystem,
        code: projection.code,
        jurisdiction: projection.jurisdiction,
        occurredOn: projection.occurredOn,
        speciesTaxonomyId: projection.demographics?.speciesTaxonomyId,
        ageBand: projection.demographics?.ageBand,
        sex: projection.demographics?.sex,
      });
      const country = safeProjection.jurisdiction.split('-')[0];
      const zone = this.options.countryZones?.[country]
        ?? (['CA', 'US', 'MX'].includes(country) ? 'na' : getJurisdictionGroup(country));
      const section = sectionFor(contribution.collectionPurpose, zone);
      const rows = batches.get(section) || [];
      rows.push({ id: statisticId, projection: safeProjection });
      batches.set(section, rows);
    }
    for (const [section, rows] of batches) {
      if (!await this.options.repository.put(this.options.collection, rows, section)) {
        throw new Error('Statistics collection write failed.');
      }
    }
    return { accepted: mappings.length };
  }

  /** Server-side read for one selected zone; event rows never leave the service. */
  async summarize(input: Readonly<{
    purpose: PublicHealthStatisticsCollectionPurpose;
    zone: string;
    subjectKind: PublicHealthStatisticsProjection['subjectKind'];
    speciesTaxonomyId?: string;
  }>) {
    const section = sectionFor(input.purpose, input.zone);
    const records = await this.options.repository.getContainersInSection<StatisticsRecord>(this.options.collection, section);
    const counts = new Map<string, {
      occurredOn: string;
      section: string;
      code: string;
      codingSystem: string;
      speciesTaxonomyId?: string;
      count: number;
    }>();
    for (const { projection } of records) {
      const speciesTaxonomyId = projection.demographics?.speciesTaxonomyId;
      if (projection.subjectKind !== input.subjectKind
        || (input.speciesTaxonomyId && input.speciesTaxonomyId !== speciesTaxonomyId)) continue;
      const { occurredOn, section: reportSection, code, codingSystem } = projection;
      const key = JSON.stringify([occurredOn, reportSection, codingSystem, code, speciesTaxonomyId]);
      const previous = counts.get(key);
      counts.set(key, {
        occurredOn, section: reportSection, code, codingSystem,
        ...(speciesTaxonomyId ? { speciesTaxonomyId } : {}),
        count: (previous?.count ?? 0) + 1,
      });
    }
    return [...counts.values()];
  }
}
