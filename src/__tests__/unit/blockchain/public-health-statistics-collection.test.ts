// Flow contract: the Demo Gateway persists approved statistical events by reporting purpose and zone, retains species for grouping, and exposes no individual or clinical identity.
import { PublicHealthStatisticsContributionPaths, PublicHealthStatisticsCollectionPurposes } from 'sos-data-utils-ts/public-health-statistics-policy';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { jest } from '@jest/globals';
import { BlockchainAdapterMulti } from '../../../adapters/BlockchainAdapterMulti';
import { BlockchainAdapterMem } from '../../../adapters/BlockchainAdapterMem';
import { PublicHealthStatisticsCollection } from '../../../services/PublicHealthStatisticsCollection';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import { buildPublicHealthStatisticLedgerMapping } from '../../../utils/public-health-statistics';
import { getEnvSectionId } from '../../../utils/section-env';

const collection = REPOSITORY_SAFE_EXAMPLES.organizationBusinessNumber;
const purpose = PublicHealthStatisticsCollectionPurposes.ClinicalStatistics;

function animalReport(jurisdiction: string, speciesTaxonomyId: string) {
  return buildPublicHealthStatisticLedgerMapping({
    path: PublicHealthStatisticsContributionPaths.ClinicalCertification,
    authority: { qualifiedCreator: true, attachmentPresent: true, reviewAttested: true },
    evidence: {
      subjectKind: 'animal', section: 'http://loinc.org|11450-4',
      codingSystem: 'http://snomed.info/sct', code: '386661006',
      occurredOn: '2026-10-23', jurisdiction, speciesTaxonomyId,
    },
  });
}

describe('Demo public health statistics collection', () => {
  it('requires off-chain storage for human network statistics and leaves animal reports on Fabric', async () => {
    const repository = new VaultMemRepository();
    const humanStatistics = new PublicHealthStatisticsCollection({ repository, collection });
    const discoveryAdapter = new BlockchainAdapterMem();
    const registerOnFabric = jest.fn(async () => ({ accepted: 1, txId: 'synthetic-fabric-receipt' }));
    const writeAdapter = {
      discoverDidsByHashes: discoveryAdapter.discoverDidsByHashes.bind(discoveryAdapter),
      registerPublicHealthStatistics: registerOnFabric,
    };
    const human = buildPublicHealthStatisticLedgerMapping({
      path: PublicHealthStatisticsContributionPaths.ClinicalCertification,
      authority: { qualifiedCreator: true, attachmentPresent: true, reviewAttested: true },
      evidence: {
        ...animalReport('CA-BC', '9615').contribution.projection,
        subjectKind: 'human',
        demographics: undefined,
      },
    });
    const animal = animalReport('CA-BC', '9615');
    const unconfigured = new BlockchainAdapterMulti({ discoveryAdapter, writeAdapter });
    const configured = new BlockchainAdapterMulti({ discoveryAdapter, writeAdapter, humanStatistics });

    expect(await unconfigured.registerPublicHealthStatistics([human], 'health-care-na-research', 'artifact-sc'))
      .toEqual({ accepted: 0 });
    expect(await configured.registerPublicHealthStatistics([human], 'health-care-na-research', 'artifact-sc'))
      .toEqual({ accepted: 1 });
    expect(registerOnFabric).not.toHaveBeenCalled();
    expect(await humanStatistics.summarize({ purpose, zone: 'na', subjectKind: 'human' }))
      .toEqual([expect.objectContaining({ count: 1 })]);
    expect(await configured.registerPublicHealthStatistics([human, animal], 'health-care-na-research', 'artifact-sc'))
      .toEqual({ accepted: 0 });
    expect(await configured.registerPublicHealthStatistics([animal], 'animal-care-na-research', 'artifact-sc'))
      .toEqual({ accepted: 1, txId: 'synthetic-fabric-receipt' });
    expect(registerOnFabric).toHaveBeenCalledTimes(1);
    expect(registerOnFabric).toHaveBeenCalledWith([animal], 'animal-care-na-research', 'artifact-sc');
  });

  it('does not issue a simulated receipt without a configured collection', async () => {
    const mapping = animalReport('CA-BC', '9615');
    await expect(new BlockchainAdapterMem().registerPublicHealthStatistics(
      [mapping], 'animal-care-local-research', 'artifact-sc',
    )).resolves.toEqual({ accepted: 0 });
  });

  it('retains reports across adapters sharing the vault and groups them by zone', async () => {
    const repository = new VaultMemRepository();
    const options = { repository, collection, countryZones: { AU: 'apac' } };
    const writer: BlockchainAdapterMem = new BlockchainAdapterMem(options);
    const northAmerica = animalReport('CA-BC', '9615');
    const europe = animalReport('ES-MD', '9685');
    const apac = animalReport('AU-NSW', '9615');

    await expect(writer.registerPublicHealthStatistics([northAmerica, europe, apac], 'animal-care-local-research', 'artifact-sc'))
      .resolves.toEqual({ accepted: 3 });

    const read = (zone: string) => repository.getContainersInSection(
      collection, getEnvSectionId(`${purpose}-${zone}`),
    );
    expect(await read('na')).toMatchObject([{ id: northAmerica.statisticId, projection: { demographics: { speciesTaxonomyId: '9615' } } }]);
    expect(await read('eu')).toMatchObject([{ id: europe.statisticId, projection: { demographics: { speciesTaxonomyId: '9685' } } }]);
    expect(await read('apac')).toMatchObject([{ id: apac.statisticId }]);
    expect(JSON.stringify(await read('na'))).not.toMatch(/subjectDid|organizationDid|sourceVersionId|authority|attachment/);
    const retry: BlockchainAdapterMem = new BlockchainAdapterMem(options);
    await retry.registerPublicHealthStatistics([northAmerica], 'animal-care-local-research', 'artifact-sc');
    expect(await read('na')).toHaveLength(1);
    const statistics = new PublicHealthStatisticsCollection(options);
    const summary = await statistics.summarize({ purpose, zone: 'na', subjectKind: 'animal', speciesTaxonomyId: '9615' });
    expect(summary).toEqual([{
      count: 1, speciesTaxonomyId: '9615', occurredOn: '2026-10-23',
      section: 'http://loinc.org|11450-4', codingSystem: 'http://snomed.info/sct', code: '386661006',
    }]);
    expect(await statistics.summarize({ purpose, zone: 'eu', subjectKind: 'animal', speciesTaxonomyId: '9615' })).toEqual([]);
  });
});
