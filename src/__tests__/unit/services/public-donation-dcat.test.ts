// Flow contract: a verified collection service advertises only its matching public donation topics, and the catalogue exposes discovery links without publication contents.
import { BloodDonationServiceType } from 'fhir-data-utils-ts/terminology-models';
import { humanDonationNotificationTopics } from 'sos-data-utils-ts/public-notifications';
import { REPOSITORY_SAFE_EXAMPLES as examples } from 'sos-data-utils-ts/repository-privacy';
import * as authority from '../../../services/PublishedDonationServiceAuthority';

describe('public donation DCAT', () => {
  const jurisdiction = 'CA-BC';
  const plasma = humanDonationNotificationTopics(jurisdiction).find((topic) => topic.label === 'Plasma')!;
  const catalogue = {
    catalogueUrl: new URL('/catalog.jsonld', examples.httpsBaseUrl).href,
    endpointUrl: new URL('/api/public-notifications/search', examples.httpsBaseUrl).href,
    issuerDid: examples.didWeb,
    jurisdiction,
  };

  it('links only eligible datasets to the public discovery service and exact publisher', () => {
    const { datasets, services } = authority.projectDonationNoticeDcat(catalogue, new Set([BloodDonationServiceType.Plasma]));
    expect(datasets).toEqual([expect.objectContaining({
      '@type': 'dcat:Dataset', 'dcterms:identifier': plasma.datasetName,
      'dcterms:publisher': { '@id': examples.didWeb }, 'dcterms:spatial': jurisdiction,
    })]);
    expect(services).toEqual([expect.objectContaining({
      '@type': 'dcat:DataService', 'dcat:endpointURL': catalogue.endpointUrl,
      'dcat:servesDataset': [{ '@id': datasets[0]['@id'] }],
    })]);
    expect(datasets[0]['dcat:distribution']).toEqual([expect.objectContaining({
      'dcat:accessService': { '@id': services[0]['@id'] },
    })]);
  });

  it('omits publication catalogues with no eligible collection service or supported regional topic', () => {
    expect(authority.projectDonationNoticeDcat(catalogue, new Set())).toEqual({ datasets: [], services: [] });
    expect(authority.projectDonationNoticeDcat({...catalogue, jurisdiction: 'CA'},
      new Set([BloodDonationServiceType.Plasma]))).toEqual({ datasets: [], services: [] });
  });
});
