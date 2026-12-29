import { SchemaOrgOrganizationClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import type { ClaimsRecord } from 'sos-data-utils-ts/confidential-storage';
import { parseNetworkMode } from '../../config/server-config';
import { isLocalDemoSecurityMode } from '../../security/runtime-security-policy';
import { resolveOrganizationRouteJurisdiction } from '../../utils/tenant';

export type IcaAdmissionRequest = Readonly<{
  hostDid: string;
  network: string | undefined;
  sector: string;
  controllerDid?: string;
  controllerKeyThumbprint?: string;
  claims: ClaimsRecord;
  applicationProof?: Readonly<{ applicationId: string; pdfSha256: string }>;
}>;

export function createIcaAdmissionClient(
  environment: Readonly<Record<string, string | undefined>>,
  transport: typeof fetch = fetch,
): ((input: IcaAdmissionRequest) => Promise<unknown | undefined>) | undefined {
  const configured = environment.HOST_ADMISSION_ICA_URL?.trim();
  const token = environment.HOST_ADMISSION_ICA_TOKEN?.trim();
  if (!configured && !token) return undefined;
  const endpoint = URL.parse(configured || '');
  if (!token || /\s/.test(token) || endpoint?.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new Error('ICA admission service configuration is invalid');
  }

  const configuredNetwork = parseNetworkMode(environment.NETWORK_MODE, environment.NODE_ENV ?? 'development');
  const localSyntheticAdmission = configuredNetwork === 'test'
    && endpoint.hostname === '127.0.0.1'
    && isLocalDemoSecurityMode(environment);
  const supportsAdmission = configuredNetwork === 'local-network' || configuredNetwork === 'test-network' || localSyntheticAdmission;

  return async ({ hostDid, network, sector, controllerDid, controllerKeyThumbprint, claims, applicationProof }) => {
    const localNetwork = configuredNetwork === 'local-network';
    const jurisdiction = resolveOrganizationRouteJurisdiction(claims);
    const value = String(claims[SchemaOrgOrganizationClaim.IdentifierValue] || '').trim();
    const identifierType = String(claims[SchemaOrgOrganizationClaim.IdentifierType] || '').trim().toUpperCase();
    if (!supportsAdmission || network !== configuredNetwork || !controllerDid || !jurisdiction || !value || !identifierType
      || (localNetwork && !/^urn:ietf:params:oauth:jwk-thumbprint:sha-256:[A-Za-z0-9_-]{43}$/.test(controllerKeyThumbprint || ''))
      || !applicationProof || !/^[a-zA-Z0-9._:-]{1,200}$/.test(applicationProof.applicationId)
      || !/^[a-fA-F0-9]{64}$/.test(applicationProof.pdfSha256)) return undefined;
    const proofReference = `urn:sha256:${applicationProof.pdfSha256.toLowerCase()}`;
    const scheme = jurisdiction.split('-')[0] === 'ES' && identifierType === 'TAX' ? 'NIF' : identifierType;
    try {
      const response = await transport(endpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
        headers: {
          authorization: `Bearer ${token}`, 'content-type': 'application/json',
          'x-admission-actor': controllerDid, 'x-admission-application-id': applicationProof.applicationId,
          ...(localNetwork && controllerKeyThumbprint ? { 'x-admission-controller-key': controllerKeyThumbprint } : {}),
        },
        body: JSON.stringify({
          network, sector, jurisdiction, identifier: { scheme, value },
          proofReference,
        }),
      });
      if (response.status !== 200) return undefined;
      const evidence = await response.json();
      if (evidence?.network !== network || evidence.jurisdiction !== jurisdiction || evidence.sector !== sector
        || evidence.admissionBinding?.hostDid !== hostDid || evidence.admissionBinding.applicationId !== applicationProof.applicationId
        || (localNetwork && evidence.admissionBinding.controllerKeyThumbprint !== controllerKeyThumbprint)
        || evidence.actorReference !== controllerDid || evidence.proof?.submittedReference !== proofReference
        || typeof evidence.proof?.reference !== 'string' || !evidence.proof.reference.trim()
        || !Array.isArray(evidence.checks) || evidence.checks.some((check: unknown) => typeof check !== 'string')) return undefined;
      return evidence;
    } catch {
      return undefined;
    }
  };
}
