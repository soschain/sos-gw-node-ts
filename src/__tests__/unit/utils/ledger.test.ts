/**
 * Flow contract: natural persons route to the global human plane while legal
 * organizations and organization-scoped employee records route to an explicit
 * regional identity plane and fail closed when none is configured. A governed
 * tenant route cannot use a host default or cross the mainland China boundary.
 * A governed network also ignores a legacy host override for personal identity.
 */
import {
  resolveIdentityChannel,
  resolveOrganizationIdentityChannel,
  resolveSubjectIdentityChannel,
} from '../../../utils/ledger';

describe('resolveIdentityChannel', () => {
  const originalNetworkMode = process.env.NETWORK_MODE;
  const originalIdentityChannelDefault = process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT;
  const originalOrganizationIdentityChannelDefault =
    process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT;

  const originalOrganizationIdentityRoutes = process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON;

  afterEach(() => {
    if (originalOrganizationIdentityRoutes === undefined) {
      delete process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON;
    } else {
      process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON = originalOrganizationIdentityRoutes;
    }
    if (originalNetworkMode === undefined) {
      delete process.env.NETWORK_MODE;
    } else {
      process.env.NETWORK_MODE = originalNetworkMode;
    }

    if (originalIdentityChannelDefault === undefined) {
      delete process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT;
    } else {
      process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT = originalIdentityChannelDefault;
    }

    if (originalOrganizationIdentityChannelDefault === undefined) {
      delete process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT;
    } else {
      process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT =
        originalOrganizationIdentityChannelDefault;
    }
  });

  it('returns the explicit identity channel override when configured', () => {
    process.env.NETWORK_MODE = 'local-network';
    process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT = 'identity-override';

    expect(resolveIdentityChannel('ES')).toBe('identity-override');
  });

  it('returns identity-local for local-network when no explicit override exists', () => {
    process.env.NETWORK_MODE = 'local-network';
    delete process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT;

    expect(resolveIdentityChannel('ES')).toBe('identity-local');
  });

  it('uses global human identity outside local-network regardless of jurisdiction', () => {
    process.env.NETWORK_MODE = 'test-network';
    delete process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT;

    expect(resolveIdentityChannel('ES')).toBe('identity-global');
    expect(resolveIdentityChannel('US')).toBe('identity-global');
  });

  it('keeps EU organizations and employees on identity-eu', () => {
    process.env.NETWORK_MODE = 'test-network';
    delete process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT;

    expect(resolveOrganizationIdentityChannel('ES')).toBe('identity-eu');
    expect(resolveSubjectIdentityChannel('employee', 'ES')).toBe('identity-eu');
  });

  it('keeps natural persons on identity-global', () => {
    process.env.NETWORK_MODE = 'test-network';
    expect(resolveSubjectIdentityChannel('person', 'ES')).toBe('identity-global');
  });

  it.each(['test-network', 'network'])('keeps personal identity global on governed %s despite a legacy regional override', (mode) => {
    process.env.NETWORK_MODE = mode;
    process.env.LEDGER_IDENTITY_CHANNEL_DEFAULT = 'identity-eu';
    process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON = JSON.stringify({ ES: 'eu', CA: 'na', CN: 'cn' });

    expect(resolveSubjectIdentityChannel('person', 'ES')).toBe('identity-global');
    expect(resolveSubjectIdentityChannel('person', 'CN')).toBe('identity-global');
    expect(resolveSubjectIdentityChannel('employee', 'CA-BC')).toBe('identity-na');
  });

  it('fails closed for an unconfigured non-EU organization region', () => {
    process.env.NETWORK_MODE = 'test-network';
    delete process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT;
    expect(() => resolveOrganizationIdentityChannel('US')).toThrow(
      'Organization identity channel is not configured',
    );
  });

  it('accepts an explicit organization identity channel for another region', () => {
    process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT = 'identity-na';
    expect(resolveOrganizationIdentityChannel('US')).toBe('identity-na');
  });

  it('routes separate tenants in the same host through the configured jurisdiction policy', () => {
    process.env.NETWORK_MODE = 'test-network';
    process.env.LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT = 'identity-eu';
    process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON = JSON.stringify({
      CA: 'na', ES: 'eu', BR: 'latam', KE: 'africa', JP: 'apac', CN: 'cn', IN: 'wsa',
    });
    expect(resolveOrganizationIdentityChannel('ca-bc')).toBe('identity-na');
    expect(resolveOrganizationIdentityChannel('ES-CT')).toBe('identity-eu');
    expect(resolveOrganizationIdentityChannel('JP')).toBe('identity-apac');
    expect(resolveOrganizationIdentityChannel('CN')).toBe('identity-cn');
    expect(resolveSubjectIdentityChannel('employee', 'IN')).toBe('identity-wsa');
    expect(resolveOrganizationIdentityChannel('BR')).toBe('identity-latam');
    expect(resolveOrganizationIdentityChannel('KE')).toBe('identity-africa');
    expect(resolveSubjectIdentityChannel('person', 'CN')).toBe('identity-global');
    expect(() => resolveOrganizationIdentityChannel('ZZ')).toThrow('Organization identity jurisdiction has no governed channel.');
    expect(() => resolveOrganizationIdentityChannel()).toThrow('Organization identity requires a verified jurisdiction.');
  });

  it.each(['{"CN":"apac"}', '{"JP":"cn"}', '{"CA":"identity-na"}', '{"US":"global"}', '{"*":"eu"}', '[]', '{}', 'invalid'])(
    'rejects malformed or cross-region admitted routing %s',
    (policy) => {
      process.env.LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON = policy;
      expect(() => resolveOrganizationIdentityChannel('ES')).toThrow('Invalid governed organization identity routes.');
    },
  );
});
