# Verify legal identity and fiscal registration

Use the scoped host or tenant base URL and append `/.well-known/` followed by the filename.

| Filename | What the verifier receives |
| --- | --- |
| `vc.json` | The organization's Legal Person declaration, signed by the organization with a detached proof. |
| `self-description.json` | The original participant-signed Gaia-X self-description as credential JSON. Verify its detached proof with the participant's assertion key. |
| `legal-participant.vc.json` | The same Legal Person declaration in a signed JWT. The W3C envelope's top-level `id` contains the JWT after `data:application/vc+jwt,`. |
| `organization.json` | The `OrganizationCredential` identifies the Schema.org `Organization`, gives its legal identifier and carries any evidence included by the issuer. The host may publish a self-signed statement. An ICA-issued credential is published with its original issuer, evidence and proofs. For enrollment by digitally signed PDF, the ICA's evidence records the document digest and the signature and certificate checks. |

## Professional credentials

The application contract distinguishes an organization's legal identity from a professional's employment authorization. A professional `EmployeeCredential` used in SMART presentations uses Schema.org person properties. It identifies the professional by DID, carries the role in `hasOccupation` and can include a normalized email hash in `sameAs`, a hashed telephone and a reference to public signing material. The base projection omits the name and raw contact fields. A stable contact hash is a pseudonymous identifier.

Deliver a professional credential through an authenticated flow scoped to the holder and organization. The public `vc.json` file below is reserved for organization discovery. A public professional DID can supply verification keys. The credential belongs in the holder's protected profile or wallet. For wallet issuance, OpenID4VCI binds the issued credential to the wallet's public key. OpenID4VP lets the holder prove control of that key when presenting the credential. [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html) · [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html)

A professional SMART Health Card is a separate signed FHIR representation of the authorization. It carries an `Organization`, a `Practitioner` and a `PractitionerRole` in a FHIR `Bundle`. Verify its issuer signature and authorization reference. Issuing this representation requires a FHIR projection and signature.

The gateway's existing `/identity/oidc/credential` route issues the legacy Gaia-X `LegalParticipant` credential. It rejects professional and OpenID4VCI configuration requests. The professional wallet flow requires its own holder-authorized issuance from the tenant.

The portal prepares the offer through the professional's unlocked profile at
`/{tenantId}/cds-{jurisdiction}/v1/{sector}/identity/openid/wallet/_authorize`.
The employing tenant serves the offer, issuer metadata, code exchange, nonce
and credential endpoint. The wallet supplies a signature over the tenant's
issuer URL and nonce to prove that it controls the key. The tenant pins the
employee record, actor, registered device and occupation to the offer. It
rechecks the binding and active licence before signing and again before
returning the credential. The SD-JWT binds to the wallet key and carries
the professional occupation as a selective disclosure. The ICA issues
organization credentials for admission to the data space.

Configure `PROFESSIONAL_WALLET_PROFILE_JSON` with `tenantId`, `jurisdiction`,
`sector`, `configurationId` and the profile's `vct` URL. Use the tenant
issuer's HTTPS gateway origin. A local TLS listener may supply the HTTPS
loopback origin through `PROFESSIONAL_WALLET_PUBLIC_ORIGIN`. All hosted
gateway replicas use the same base64url `PROFESSIONAL_WALLET_OFFER_SECRET`
with at least 32 random bytes and the same Firestore database. Enable TTL on
`deleteAfter` in the `wallet-offers-<sha256(hostCollectionName)>` collection
group. Set `credentialSigningAlgorithm` to `ML-DSA-65` for the data-space
wallet profile. `ES256` is the default compatibility profile for existing
wallet integrations. The tenant publishes the configured assertion key in
its DID document. The additional `ES384` issuer option uses the tenant's
P-384 credential key. Provision the chosen ECDSA key before enrolling the
tenant. Current tenant storage supports one ECDSA credential key. On
existing tenants, verify the configured algorithm against that key before
changing the profile. Set `holderProofAlgorithms` to explicitly allow
`ES256`, `ES384`, `Ed25519`, `ML-DSA-44`, or `ML-DSA-65` for SD-JWT VC wallet proofs
with a compatible issuer SDK. The default remains `ES256`. Startup refuses
opt-in algorithms the installed SDK does not support. The issued credential
uses the independently configured tenant algorithm.
The signed profile assertion targets the exact configured gateway
`_authorize` URL.

## Organization signing and the isolated signer pilot

The organization hosted by SOS Gateway is the issuer. The professional binds
the credential request to an authorized wallet. The Gateway checks the
current actor, tenant, authorization and issuance purpose. The issuer key
signs the approved credential. This also applies when the organization issues
a SMART Health Card. The clinical attester and the organization issuer may
have different signing roles in that flow.

The current Gateway deployment design unwraps its runtime protection key at
process startup. It uses that key locally to open protected key material
when required. The EHR client key held by a portal identifies that portal to
an EHR and serves a different purpose.

### OpenBao Transit deployment profile

The professional SD-JWT issuance flow can use OpenBao Transit for the
organization signature. The Gateway authorizes the employee and binds the
holder wallet before requesting the signature. It checks the returned
signature against the pinned issuer public key and rechecks employment
before releasing the credential. A configured remote signer fails closed
when unavailable. SMART Health Cards and other issuer flows require their
own migration evidence.

Use a single Swiss OpenBao endpoint with dedicated Transit mounts and
application identities for each product and environment. The SOS client
requires the mount named for the active network mode. Antifraud can use the
same endpoint with its own mounts and credentials.

| Product | Test Network Transit mount | Production Transit mount |
| --- | --- | --- |
| SOS Gateway | `sos-test-network` | `sos-network` |
| Antifraud Gateway | `antifraud-test-network` | `antifraud-network` |

These names are OpenBao mount names. Fabric channels remain configured
independently by sector, jurisdiction and network. Sharing an instance also
shares its administrative trust and availability boundaries.

For each configured SOS wallet issuer, set
`PROFESSIONAL_WALLET_OPENBAO_JSON` with `origin` (HTTPS), `mount`,
`keyName`, `keyVersion`, `keyId`, `tenantVaultId`, `tenantDid` and
`publicJwk` (the public AKP JWK containing `kty`, `alg` and `pub`).
Set `PROFESSIONAL_WALLET_OPENBAO_TOKEN_FILE` to the absolute path of a
managed token file and set the wallet issuer profile to ML-DSA-65. Give
the token only update permission on the exact Transit sign path and use
dedicated key management credentials for provisioning. Disable key export,
plaintext backups and implicit key creation. Pin the published issuer key
and verify its equality before enabling the gateway. Use wrapped key import
to preserve the issuer identity. Verify after restart and preserve the public
verification history. For existing issuers, importing a copy preserves identity
but leaves the historical private key reachable through its current custody
path. Before calling the migration complete, inventory and migrate the other
writers sharing that credential key, then remove Gateway access to its
historical private copy while retaining the public key for verification. The local contract is exercised by
`node scripts/tests/openbao-wallet-live.mjs`, which uses Docker and synthetic
keys. The AMD EPYC confidential runtime still needs hosted attestation,
restricted secret release and verification with the actual workload identity.

Record the issuer, tenant, approved signing purpose, key location, public key,
expiry, revocation and accepted failover behavior. Verify that every supported
operation uses the intended boundary and that a protected signer outage
cannot silently switch production back to in-process signing. The acceptance
work supports OWASP ASVS 5.0.0 13.3.3 and is tracked in
[SOS-149](https://soschain.atlassian.net/browse/SOS-149).

For OpenID4VP, configure `PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL` with
the protected HTTPS verifier API. If the wallet fetches request objects from
a separate origin, set `PROFESSIONAL_WALLET_PRESENTATION_REQUEST_ORIGIN` to
that HTTPS origin. Enable a reviewed credential with a matching issuer
certificate chain. SOS supports ES256, ES384 and ML-DSA-65 issuer keys.
The verifier must have the authorized relying-party certificate and the
tenant issuer's trust chain. Enable ML-DSA-65 only for a wallet and verifier
that accept the configured issuer and holder algorithms.

The application's backend posts a fresh registered-profile proof to the
tenant wallet `_present` route with the reviewed credential configuration
ID. A successful start returns a wallet request and an opaque Gateway
reference. The next call includes this reference and a fresh proof from the
same profile. The Gateway checks current employment and review, uses the
enrolled wallet key and the server-owned challenge to check the verifier
result, and consumes the transaction before returning a terminal status. The
transaction requests holder binding and the credential type and expires
within five minutes.
The application receives the status and does not receive the external
presentation or its disclosures. See the shared wallet examples in
`docs/openapi-examples/core-flow-examples.json`.

For certificate-backed SD-JWT issuance, set
`PROFESSIONAL_WALLET_ISSUER_CERTIFICATES_JSON` with a leaf-first
`certificateChain` array and a separate `trustAnchor`. Supply each certificate
as standard base64 DER. Have the approved issuer authority certify the public
half of the tenant's `vc_sign` key for the advertised HTTPS hostname. The
Gateway checks the chain to the configured anchor and confirms the leaf still
matches the tenant signing key at authorization and redemption. The SD-JWT
uses the advertised HTTPS issuer URL and carries the leaf and intermediate
certificates in `x5c`. Its expiry cannot outlast the chain. Keep the tenant
private signing key in the existing Gateway key custody and configure verifier
trust independently. When the HTTPS issuer identity changes, obtain a new
offer. [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines the ML-DSA
certificate algorithms. Record external wallet and verifier acceptance for each
profile before deployment. [OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#name-issuer-identification-and-k)

When the host supplies reviewed employer identity, issuer discovery advertises
a separate configuration. The backend selects its exact
`credential_configuration_id` on the same `_authorize` route. The host resolves
the verified employment and registered wallet to a current authorized identity
review. Only approved `givenName`, `familyName` and `name` can appear as
selective disclosures. The employee-managed `alternateName` stays in the
profile. The protected offer pins a digest of the evidence revision, reviewed
values and RFC 7638 thumbprint of the enrolled wallet key. Before and after
signing, the gateway checks current employment and approval against that
digest. The credential endpoint verifies the wallet's possession proof.
Enabling this configuration requires the host's authoritative employee-to-review
and wallet-enrollment mapping.

A separate employer qualification configuration uses the same endpoint. Its
host authority must link the exact registered employee to current protected
qualification evidence and verify the source issuer's proof. The Gateway checks
the qualification is active, assigned to the verified employee and valid at
issuance. It projects the approved Schema.org `EducationalOccupationalCredential`
as a selective `hasCredential` disclosure. The employer's signing key signs
the SD-JWT. The original qualification issuer remains the publisher of the
disclosed qualification. Evidence files, review revisions and internal proof
references remain in their protected stores.

To connect an approved evidence provider at Gateway startup, set
`PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON` privately with the exact `tenantDid`,
HTTPS `endpoint`, receipt `issuer`, pinned public `jwks`, and the enabled
`reviewedIdentity` and/or `reviewedQualification` configuration. Each enabled
entry supplies its `configurationId`, `vct` and optional signing algorithm.
The ordinary wallet issuer profile must also be configured.

The Gateway sends a JSON lookup containing the tenant DID, employee ID,
holder reference, registered client ID, configuration ID and fresh nonce. Its
tenant communication key signs the request digest and exact endpoint audience.
The provider verifies the requesting tenant, checks the current evidence and
enrolled wallet key, and returns a fresh `application/jwt` receipt. The receipt
binds the holder as subject, the tenant as audience and the exact request digest.
It conveys the approved revision, enrolled wallet-key thumbprint and reviewed
payload. The same read happens again at redemption. This integration requires
an independently configured evidence provider that performs those checks.

The credential endpoint forwards the DPoP proof, when supplied, to the wallet
issuer. The authorization-code replay adapter stores each verified external
grant and its issuer nonce atomically in the same Firestore scope used by
pre-authorized offers. Reusing an external grant leaves an unused nonce
available. Configured authorization-server trust and a current employee
approval are separate prerequisites for authorization-code issuance.

Set `PROFESSIONAL_WALLET_AUTHORIZATION_PROVIDER_PATH` to the absolute path
of an approved `.mjs` module mounted read-only by the operator. The module
exports `createWalletAuthorizationCodeProvider()` and supplies
the verification policy, trusted discovery metadata, and the reviewed
credential configuration IDs enabled at this tenant. The policy pins the
authorization-server issuer, key URL, resource audience, credential scope
and access-token signing algorithm. It implements `prepareLaunch(tenant, command)` and
`resolveCommand(verifiedAccess, tenant)`. The first registers the issuance
command with the authorization server. The second resolves a verified token
subject and registered OAuth client to the current tenant wallet approval.
The shared Antifraud Node SDK loads the provider and validates its discovery.
The gateway startup requires the configured tenant wallet issuer and review
authority. The module and its credentials remain in deployment custody. The Gateway passes the resulting command through the same
employment, reviewed-evidence and wallet key checks used at signing.
Supply the host's trusted authorization-server and protected-resource
metadata snapshots with the authorization-code configuration. The issuer
validates them before advertising the external server through discovery.
A wallet launch integration can request `grant_type: authorization_code`
with an enabled reviewed configuration on the existing `_authorize` route.
The Gateway verifies the registered profile, prepares the tenant command,
and returns a standard by-value credential offer after the configured
authorization-server binding supplies opaque issuer state. Portal launch
and hosted authorization exchange require a deployed authority integration.

See the [request examples](./openapi-examples/core-flow-examples.json) under
`PROFESSIONAL_WALLET_REQUESTS`.

### Shared wallet integration

Antifraud SDK Core owns the transport-independent offer and presentation contracts. Its Node adapter calls the issuer and verifier services from an authenticated backend. Its frontend adapter opens a validated wallet offer and resumes the transaction after the wallet returns. An installed app supplies native linking and secure storage adapters for the same flow.

SOS SDK Core supplies the professional credential profile and the organization, active employment and role checks. SOS SDK Node exposes the server operation to the portal backend. The portal and installed app display the same operation and status. The issuer signs with the tenant's credential signing key after confirming eligibility. The holder's signing key remains in the wallet.

## Verify the credential and its evidence

Start at `organization.json`. Read `credentialSubject.identifier` and `credentialSubject.taxID` when present. Check every available entry in `proof` against its `verificationMethod`. A host self-signature establishes who made the statement and protects its contents. Evidence in an ICA-issued credential describes the checks that the ICA attests to. Each additional proof must verify against the credential it signs and be assessed against the authority of its signer.

The gateway retains every endorsement of the host's existing organization
statement. For locally issued JSON, it can add a compatible detached EC
proof alongside a detached ML-DSA-65 assertion over the same contents.
An ICA-issued organization credential keeps its exact published bytes
and original proofs. A change to signed contents requires fresh signatures.

The Gaia-X compact VC-JWT uses the issuer's compatible EC assertion key.
The gateway uses ML-DSA-65 for newly provisioned credential assertion keys,
including employee issuance through the internal credential issuer. A
tenant carrying a historical ML-DSA-44 key needs an additive key migration
before it can publish a new ML-DSA-65 proof. Changing the generation
default does not rotate stored keys.

1. Download either representation of the participant declaration. Resolve its issuer's DID, confirm that its assertion key is authorized, and verify the signature. Decoding the JWT only reveals the claims.
2. If the signed declaration includes a `relatedResource[].id` ending in `/organization.json`, follow that link. Compute a SHA-256 digest of the response bytes before reformatting the JSON, encode the digest in standard Base64, and compare it with `digestSRI` after `sha256-`.
3. Verify the original ICA credential's proof using the ICA issuer's published verification material. Confirm that the ICA is trusted for organization issuance by the data space and check validity and status where available.
4. Compare `credentialSubject["https://schema.org/taxID"]` in the declaration with `credentialSubject.taxID` in the ICA credential. Review the ICA-signed `evidence` to establish what was checked and whether the identifier came from the certificate or the signed document. An auditor with authorized access to the original PDF can independently check its digest and digital signature.

The gateway publishes the signed link when the admitted ICA credential contains evidence and its fiscal identifier matches the participant's configured identifier. The host's self-signed organization statement remains independently verifiable by checking its signature against the host DID.

With the repository dependencies installed, this Node command runs on Windows, macOS and Linux. Pass the full scoped URL before `/.well-known/`. Repeat `--tenant` for each tenant in the verification inventory.

```text
node scripts/verify-organization-publications.mjs --host <host-scoped-base-url> --tenant <tenant-scoped-base-url>
```

The command verifies the JWT envelope, both signed Gaia-X JSON publications, the organization credential and any signed evidence link. Issuer authorization, credential status and the validity of an underlying document are separate audit checks.

For an archived `OrganizationCredential`, pass its exact URL and the trusted ICA origin. This mode verifies the organization's proofs and reports evidence presence. It checks a historical `did:jwt` against the ICA's public assertion key and its JWK thumbprint.

```text
node scripts/verify-organization-publications.mjs --organization <credential-url> --ica <trusted-ica-origin>
```

## Standards and scope

- The [portable credential signature migration](./PORTABLE_CREDENTIAL_SIGNATURE_MIGRATION.md) records the proposed shared card formats, QR sizing and March 2027 verification milestones.
- The ICA evidence for PDF enrollment uses the **OpenID Identity Assurance** evidence model to describe the checks behind the verified claims. The ICA proof authenticates those claims and their evidence. [OpenID Identity Assurance Schema Definition](https://openid.net/specs/openid-ida-verified-claims-1_0.html)
- The signed `relatedResource` binds the Legal Person declaration to the actual ICA credential through its URL and content digest. [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/#integrity-of-related-resources)
- **Gaia-X Loire** describes how a participant signs a Legal Person declaration and obtains a separate Legal Registration Number credential from a Gaia-X Digital Clearing House notary. The data space's ICA credential supports its own legal identity and registration checks. A formal Loire conformity claim requires the separate notary credential and the Gaia-X compliance process. [Gaia-X Loire participant process](https://docs.gaia-x.eu/policy-rules-committee/compliance-document/3.0.0/Process/#1312-process-description)
