import { IdentityAuthActions } from 'sos-data-utils-ts/identity-auth-wire-contract';

const canonicalBase = '/host/cds-{jurisdiction}/v1/{sector}/{tenantId}/identity/auth';
const legacyBase = '/{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid';
const migratedIdentityActions = [
  ['Token', IdentityAuthActions.Exchange, IdentityAuthActions.ExchangeResponse],
  ['Device', IdentityAuthActions.Dcr, IdentityAuthActions.DcrResponse],
  ['License', IdentityAuthActions.Issue, IdentityAuthActions.IssueResponse],
  ['Device', IdentityAuthActions.Revoke, IdentityAuthActions.RevokeResponse],
] as const;

/** Advertise transition aliases from the canonical JSDoc, so their wire schemas cannot drift. */
export function addIdentityAuthCompatibilityAliases<T extends object>(spec: T): T {
  type Operation = Record<string, unknown>;
  const paths = (spec as { paths: Record<string, { post?: Operation }> }).paths;
  for (const [resource, submit, poll] of migratedIdentityActions) {
    for (const action of [submit, poll]) {
      const canonicalPath = `${canonicalBase}/${action}`;
      const operation = paths[canonicalPath]?.post;
      if (!operation) throw new Error(`Missing canonical identity contract for ${action}`);
      paths[`${legacyBase}/${resource}/${action}`] = {
        post: { ...structuredClone(operation), deprecated: true, 'x-canonical-path': canonicalPath },
      };
    }
  }
  return spec;
}
