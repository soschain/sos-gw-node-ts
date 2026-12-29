import { resolveProfessionalHomeVault } from './resolve-professional-home-vault';
import { verifyRegisteredProfessionalIdentity } from './verify-registered-presentation-identity';
import { loadRegisteredIndividualMemberAuthority, verifyRegisteredIndividualMemberIdentity } from '../services/registered-individual-member-authority';
import { summarizeIndividualMemberIdentityCredential } from 'sos-data-utils-ts/individual-smart';
import { openDeviceLicenseDocument } from '../utils/device-license-storage';
import { LICENSE_USER_CLASS_INDIVIDUAL } from '../constants/domain';
import { assertFabricTargetAllowed } from '../blockchain/fabric/v3/fabric-target-policy';
import { normalizeCodeSystemAndValue } from '../utils/normalize-codeAndSystem';
import { ManageAssetSubjectKeyBinding } from '../blockchain/fabric/v3/manageAssetSubjectKeyBinding';
import { ManageAssetProfessionalAssignment } from '../blockchain/fabric/v3/manageAssetProfessionalAssignment';
import { ManageAsset } from '../blockchain/fabric/v3/manageAsset';
import type { ICryptography } from 'antifraud-data-utils-ts/cryptography';
import type { JSONWebKeySet, JWK } from 'jose';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import type { IKmsService } from '../gdc-backend-utils-node/models/IKmsService';
import type { ICredentialLedgerAdapter } from '../adapters/ICredentialLedgerAdapter';
import { LedgerPresentationVerifier, type VerifiedPresentationIdentity } from '../services/LedgerPresentationVerifier';
import type { ClearingHouseVerificationRequest } from '../services/ClearingHouseService';
import { getTenantVaultIdFromIss } from '../utils/tenant';
import { getEnvSectionId } from '../utils/section-env';
import { tryGetJwkThumbprint } from '../utils/ledger-organization-registration-helpers';
import { ManageAssetCryptographicKey } from '../blockchain/fabric/v3/manageAssetCryptographicKey';
import { CryptographicKeyIdentityChaincode, SubjectKeyBindingIdentityChaincode, resolveSubjectIdentityChannel, resolveOrganizationIdentityChannel, hasGovernedOrganizationIdentityRoutes } from '../utils/ledger';
import type { ITenantsManager } from '../managers/ITenantsManager';

/** Native verifier reads registered holder keys and the authoritative ledger. */
export function buildLocalClearingHouseVerifier(options: {
  network: string;
  ledgerKind: 'memory' | 'fabric';
  tenants: ITenantsManager;
  ledger: ICredentialLedgerAdapter;
  vaultRepository: IVaultRepository;
  kmsService: IKmsService;
  cryptography: ICryptography;
  authorize: (request: ClearingHouseVerificationRequest, identity?: VerifiedPresentationIdentity) => Promise<void>;
}): LedgerPresentationVerifier {
  const trustedIssuer = (issuer: string): { jwks: JSONWebKeySet; channelName?: string; status?: string } => {
    const entries = JSON.parse(process.env.CREDENTIAL_TRUSTED_ISSUERS_JSON || '{}');
    if (!Object.prototype.hasOwnProperty.call(entries, issuer) || !Array.isArray(entries[issuer]?.jwks?.keys)) throw new Error('Credential issuer is not trusted by this host.');
    return entries[issuer];
  };
  const holderVault = async (request: ClearingHouseVerificationRequest): Promise<string> => {
    const recipient = request.tenantVaultId || getTenantVaultIdFromIss(String(request.tenantDid || ''));
    if ((await options.tenants.getDidDocument(recipient))?.id !== request.tenantDid || !await options.tenants.isTenantOperational(recipient)) throw new Error('Verifier tenant does not match an active registration.');
    const home = request.holderVaultId || (request.tokenSubject ? await resolveProfessionalHomeVault(options.tenants, request.tokenSubject, recipient) : recipient);
    if (!await options.tenants.isTenantOperational(home)) throw new Error('Professional home tenant is inactive.');
    return home;
  };
  return new LedgerPresentationVerifier({
    network: options.network,
    ledgerKind: options.ledgerKind,
    ledger: options.ledger,
    cryptography: options.cryptography,
    channelName: options.ledgerKind === 'fabric' && !hasGovernedOrganizationIdentityRoutes()
      ? resolveOrganizationIdentityChannel(process.env.HOST_JURISDICTION) : undefined,
    resolveCredentialStatusChannel: options.ledgerKind === 'fabric' && hasGovernedOrganizationIdentityRoutes()
      ? issuer => {
        const channelName = trustedIssuer(issuer).channelName;
        if (!channelName?.trim()) throw new Error('Issuer credential status channel is not configured.');
        return channelName.trim();
      } : undefined,
    resolveHolderKeys: async (holder, tenantDid, request) => {
      const vaultId = await holderVault(request);
      const document = await options.vaultRepository.get<any>(vaultId, holder, getEnvSectionId('device-profiles'));
      if (!document || document.status !== 'active') throw new Error('Presentation holder has no active registered device.');
      const profile = await options.kmsService.unprotectConfidentialData<any>(document, vaultId);
      if (profile?.clientId !== holder || !Array.isArray(profile?.jwks?.keys)) throw new Error('Presentation holder does not match its registered device.');
      return profile.jwks;
    },
    resolveIssuerKeys: async issuer => trustedIssuer(issuer).jwks,
    assertActiveKey: async (owner: string, key: JWK, request) => {
      if (options.ledgerKind === 'memory') {
        if (options.network !== 'test') throw new Error('Memory key verification is restricted to local test.');
        const thumbprint = tryGetJwkThumbprint(key as any);
        if (!thumbprint) throw new Error('Signing key has no canonical thumbprint.');
        const entries = JSON.parse(process.env.CREDENTIAL_TRUSTED_ISSUERS_JSON || '{}');
        if (Object.prototype.hasOwnProperty.call(entries, owner)) {
          const issuer = trustedIssuer(owner);
          if (issuer.status !== 'active' || !issuer.jwks.keys.some(candidate => tryGetJwkThumbprint(candidate as any) === thumbprint)) throw new Error('Issuer signing key is not currently trusted and active.');
          return;
        }
        const vaultId = await holderVault(request);
        const document = await options.vaultRepository.get<any>(vaultId, owner, getEnvSectionId('device-profiles'));
        if (document?.status !== 'active') throw new Error('Device signing key registration is inactive.');
        const profile = await options.kmsService.unprotectConfidentialData<any>(document, vaultId);
        if (profile?.clientId !== owner || !profile.jwks?.keys?.some((candidate: JWK) => tryGetJwkThumbprint(candidate as any) === thumbprint)) throw new Error('Signing key is not present in the current device registration.');
        return;
      }
      const mspId = String(process.env.LEDGER_MSP_ID || process.env.LEDGER_FABRIC_MSP_ID || '').trim();
      if (!mspId) throw new Error('Signing-key ledger MSP is not configured.');
      const thumbprint = tryGetJwkThumbprint(key as any);
      if (!thumbprint) throw new Error('Signing key has no canonical ledger thumbprint.');
      let channelName: string;
      const issuers = JSON.parse(process.env.CREDENTIAL_TRUSTED_ISSUERS_JSON || '{}');
      if (Object.prototype.hasOwnProperty.call(issuers, owner)) {
        const issuer = trustedIssuer(owner);
        if (issuer.status !== 'active' || !issuer.jwks.keys.some(candidate => tryGetJwkThumbprint(candidate as any) === thumbprint)) throw new Error('Issuer signing key is not currently trusted and active.');
        channelName = String(issuer.channelName || '').trim();
        if (!channelName) throw new Error('Issuer signing-key channel is not configured.');
      } else {
        const vaultId = await holderVault(request);
        const document = await options.vaultRepository.get<any>(vaultId, owner, getEnvSectionId('device-profiles'));
        if (document?.status !== 'active') throw new Error('Device signing key registration is inactive.');
        const profile = await options.kmsService.unprotectConfidentialData<any>(document, vaultId);
        if (profile?.clientId !== owner || !profile.jwks?.keys?.some((candidate: JWK) => tryGetJwkThumbprint(candidate as any) === thumbprint)) throw new Error('Signing key is not present in the current device registration.');
        const licenceDocument = profile.licenseId ? await options.vaultRepository.get<any>(vaultId, profile.licenseId, getEnvSectionId('device-licenses')) : undefined;
        const licence = licenceDocument ? (await openDeviceLicenseDocument(licenceDocument, vaultId, options.kmsService)).license : undefined;
        if (licence?.userClass === LICENSE_USER_CLASS_INDIVIDUAL) {
          // The protected current licence selects the natural-person plane;
          // neither a claimed credential type nor an owner string selects it.
          await loadRegisteredIndividualMemberAuthority({ holder: owner, vaultId, kmsService: options.kmsService, vaultRepository: options.vaultRepository });
          channelName = resolveSubjectIdentityChannel('person', process.env.HOST_JURISDICTION);
        } else {
          const jurisdiction = hasGovernedOrganizationIdentityRoutes()
            ? await options.tenants.getTenantJurisdiction(vaultId) : process.env.HOST_JURISDICTION;
          channelName = resolveOrganizationIdentityChannel(jurisdiction);
        }
      }
      assertFabricTargetAllowed(channelName, CryptographicKeyIdentityChaincode);
      const manager = new ManageAssetCryptographicKey({ chaincodeName: CryptographicKeyIdentityChaincode, channelName });
      const record = await manager.read(mspId, thumbprint) as Record<string, any>;
      if (record?.status !== 'active' || record.thumbprint !== thumbprint || (record.expiresAt != null && record.expiresAt <= Date.now() / 1000)) throw new Error('Signing key is not currently active on Fabric.');
    },
    verifyRegisteredIdentity: async (credential, holder, key, request) => {
      const vaultId = await holderVault(request);
      if (summarizeIndividualMemberIdentityCredential(credential)) {
        const identity = await verifyRegisteredIndividualMemberIdentity({ credential, holder, vaultId,
          kmsService: options.kmsService, vaultRepository: options.vaultRepository });
        if (options.ledgerKind === 'fabric') {
          const { stableActorIdentifier } = await loadRegisteredIndividualMemberAuthority({ holder, vaultId, kmsService: options.kmsService, vaultRepository: options.vaultRepository });
          const mspId = String(process.env.LEDGER_MSP_ID || process.env.LEDGER_FABRIC_MSP_ID || '').trim();
          const keyId = tryGetJwkThumbprint(key as any);
          if (!mspId || !keyId) throw new Error('Personal Fabric key binding is incomplete.');
          const channelName = resolveSubjectIdentityChannel('person', process.env.HOST_JURISDICTION);
          const binding = await new ManageAssetSubjectKeyBinding({ chaincodeName: SubjectKeyBindingIdentityChaincode, channelName })
            .read(mspId, `person_${stableActorIdentifier}__${keyId}`) as Record<string, any>;
          if (binding?.status !== 'active' || binding.subjectType !== 'person' || binding.subjectId !== stableActorIdentifier
            || binding.keyId !== keyId || binding.relationship !== 'person-device-signing') throw new Error('Personal key binding is not currently active on Fabric.');
        }
        for (const scope of request.tokenScope?.split(/\s+/) || []) {
          const queryOffset = scope.indexOf('?');
          const subject = queryOffset < 0 ? null : new URLSearchParams(scope.slice(queryOffset + 1)).get('subject');
          if (subject && subject !== identity.subjectDid) throw new Error('Personal access scope targets another individual.');
        }
        return identity;
      }
      const employeeCollection = await options.tenants.getCollectionName(vaultId);
      if (!employeeCollection) throw new Error('Authoritative employee collection is unavailable.');
      const identity = await verifyRegisteredProfessionalIdentity({ credential, holder, vaultId, employeeCollection,
        kmsService: options.kmsService, vaultRepository: options.vaultRepository });
      if (options.ledgerKind === 'fabric') {
        const mspId = String(process.env.LEDGER_MSP_ID || process.env.LEDGER_FABRIC_MSP_ID || '').trim();
        const keyId = tryGetJwkThumbprint(key as any);
        const expectedLicence = identity.roleLicenseIdentity;
        if (!mspId || !keyId || !identity.employeeUrn || !identity.stableActorIdentifier || !expectedLicence) throw new Error('Professional Fabric identity binding is incomplete.');
        const channelName = resolveOrganizationIdentityChannel(expectedLicence.jurisdiction);
        const binding = await new ManageAssetSubjectKeyBinding({ chaincodeName: SubjectKeyBindingIdentityChaincode, channelName })
          .read(mspId, `employee_${identity.employeeUrn}__${keyId}`) as Record<string, any>;
        if (binding?.status !== 'active' || binding.subjectType !== 'employee' || binding.keyId !== keyId || binding.subjectId !== identity.employeeUrn
          || !binding.professionalAssignmentLink || !binding.employeeLink || !binding.organizationLink) throw new Error('Professional key binding is not currently active on Fabric.');
        const licence = await new ManageAsset('roleLicense', { chaincodeName: 'rolelicense-sc', channelName }).read(mspId, expectedLicence.id) as Record<string, any>;
        if (licence?.status !== 'active' || licence.id !== expectedLicence.id || licence.organizationOfficialId !== expectedLicence.organizationOfficialId
          || licence.jurisdiction !== expectedLicence.jurisdiction || licence.stableContactIdentifier !== identity.stableActorIdentifier
          || normalizeCodeSystemAndValue(licence.licensedRole) !== normalizeCodeSystemAndValue(identity.role)) throw new Error('Professional role licence is not currently active on Fabric.');
        const assignment = await new ManageAssetProfessionalAssignment({ channelName }).read(mspId, binding.professionalAssignmentLink) as Record<string, any>;
        if (assignment?.status !== 'active' || assignment.assignmentLink !== binding.professionalAssignmentLink
          || !binding.employeeLink || assignment.employeeLink !== binding.employeeLink
          || !binding.organizationLink || assignment.organizationLink !== binding.organizationLink
          || normalizeCodeSystemAndValue(assignment.role) !== normalizeCodeSystemAndValue(identity.role)) throw new Error('Professional assignment is not currently active on Fabric.');
      }
      return identity;
    },
    authorize: options.authorize,
  });
}
