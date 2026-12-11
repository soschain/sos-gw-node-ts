// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Verification bypasses belong only to the explicitly selected local demo.
// Neither a memory ledger nor a staging deployment grants identity or access.
import { ClearingHouseService } from '../../../services/ClearingHouseService';
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy';

describe('Clearing House verification profiles', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it.each(['test', 'test-network', 'network'])('rejects stub in a non-demo %s profile', async network => {
    process.env.NODE_ENV = network === 'network' ? 'production' : 'test';
    process.env.DEPLOYMENT_ENV = network === 'network' ? 'production' : 'staging';
    process.env.NETWORK_MODE = network;
    process.env.SECURITY_MODE = 'strict';
    process.env.CLEARING_HOUSE_MODE = 'stub';
    // Malformed input deliberately checks that a profile cannot grant verification.
    await expect(new ClearingHouseService().verifyVpToken({ vpToken: '', acrValues: [] }))
      .rejects.toThrow(/demo|stub|verif/i);
  });

  it('requires a current consent check for emergency requests in the Demo profile', async () => {
    Object.assign(process.env, { NODE_ENV: 'test', DEPLOYMENT_ENV: 'local', NETWORK_MODE: 'test',
      SECURITY_MODE: 'demo', CLEARING_HOUSE_MODE: 'stub' });
    await expect(new ClearingHouseService().verifyVpToken({ vpToken: '', acrValues: [],
      emergencyGrant: { incidentId: example.resourceUuid, consentId: example.wearableUuid } }))
      .rejects.toThrow(/emergency|consent/i);
  });
});
