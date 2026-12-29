# SOSCHAIN Gateway

SOSChain Gateway is the service that receives requests from applications and
participating organizations. It verifies who is asking, checks their authority
for the requested action and serves or routes the request. For example, a
professional can use a person's Unified Health Card to locate their health
index. The index identifies where relevant documents are held, and the
applicable permission determines what the professional can open.

## How SOSChain protects and exchanges information

### Digital identity and DIDComm messages

A decentralized identifier, or **DID**, gives a person, organization or service
an identifier that can be linked to verification keys. A **DID document**
describes those public keys and how they can be used. The Gateway checks the
sender and the credentials registered for the requested operation. Consent and
the applicable access rules determine what the verified sender can do.

**DIDComm** describes how systems exchange messages using those identities.
For operations that use the Gateway's protected messaging profile, a digital
signature lets the receiver verify who sent the request and whether it changed.
Supported encrypted exchanges use JavaScript Object Signing and Encryption
(JOSE) envelopes. In device enrollment, for example, the Gateway checks that
the signed request identifies the same reply key carried in the encrypted
envelope. It signs and encrypts the reply so the client can verify the provider
and open the reply with the corresponding private key. Some operations return
a reference so the client can retrieve the result when processing finishes.
[DIDComm Messaging](https://identity.foundation/didcomm-messaging/spec/v2.1/) ·
[Gateway API and interoperability](docs/api-and-interoperability.md)

### Financial-grade API security and protected replies

The Gateway's DIDComm profile uses patterns from the Financial-grade API
(FAPI) family. In OAuth, PAR submits authorization parameters over a direct
channel, JAR packages the request in a signed JWT with encryption where the
profile requires it, and JARM protects authorization response parameters.
The Gateway also uses JOSE envelopes for protected application operations.
The inner JWS carries the signature, and the outer JWE protects the signed
payload for the recipient. For protected asynchronous operations, the client
uses the returned correlation reference to retrieve the response. The Gateway
signs the result, encrypts it for the verified reply key and returns it as
`response=<JWE>` on the protected form-encoded path. The client verifies the
Gateway's signature after decrypting the response.
[FAPI Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) ·
[PAR](https://www.rfc-editor.org/rfc/rfc9126) · [JAR](https://www.rfc-editor.org/rfc/rfc9101) ·
[JARM](https://openid.net/specs/oauth-v2-jarm.html) · [Gateway API](docs/api-and-interoperability.md)

### Post-quantum signatures and encryption

**ML-DSA** provides digital signatures designed to resist attacks by quantum
computers. The Gateway provisions ML-DSA-44 keys for communication signatures
and ML-DSA-65 keys for credential assertions. **ML-KEM** establishes the shared
secret used to encrypt a message for its intended recipient. The Gateway's
protected message profile uses ML-KEM-768 for that step. Each operation defines
the keys and algorithms it accepts. A printable vaccination example also shows
how a verifier can check a separately signed post-quantum credential carried
across two QR codes.

X.509 certificate-chain validation follows the certificate issuers to a
trusted root. The Fabric chain generator uses ECDSA for the root, intermediate
authority and host certificates. The Gateway uses its post-quantum keys for
the application-layer profiles above. RFC 9881 specifies ML-DSA identifiers
for X.509 deployments that use those certificates.
[NIST ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) ·
[NIST ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) ·
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) ·
[Organization credential verification](docs/ORGANIZATION_CREDENTIAL_AUDIT.md) ·
[Printable vaccination example](https://github.com/soschain/soschain-info/blob/main/docs/pqc-vaccination-en.html)

### Public catalogues and access to data

**DCAT**, the W3C Data Catalog Vocabulary, gives organizations a common way to
describe datasets, ways to obtain them and services that provide access. SOSChain
publishes host and tenant catalogues in machine-readable JSON-LD. A host
catalogue links to discoverable tenant catalogues. A tenant can publish Schema.org
offerings through a catalogue service or publish a governed health research
dataset with its distribution and access service. Host and tenant discovery
include the Dataspace Protocol version and catalogue request routes. The
access service applies its own permissions before releasing the underlying
data. The public standards guide explains how DCAT 3, DCAT-AP, HealthDCAT-AP,
ETSI EN 304 199, Gaia-X and the European Health Data Space fit together.
[W3C DCAT](https://www.w3.org/TR/vocab-dcat-3/) ·
[Catalogue publication](docs/CATALOGUE_PUBLICATION.md) ·
[Research dataset discovery](#research-dataset-discovery) ·
[European data-space standards](https://github.com/soschain/docs/blob/main/DATA_SPACE_INTEROPERABILITY.md#european-data-space-standards)

## Demo/Test Network invariant

Demo and Test Network execute the same managers through `IVaultRepository`.
All-local uses `VaultMemRepository`; durable Test Network/production selects a
configured Firestore or PostgreSQL adapter. Expo uses SQLite through the same
Confidential Storage contract. Firestore must not create Demo-specific
business behavior.

The CH all-local portal profile requires no Chat, telephone assistant or web
assistant. Those are separate channel gates. Portal audio/video uses a
dedicated RTC provider; invitations, terminal states and optional unanswered
audio are persisted as Communications through the normal GW managers.
The bounded non-production synthetic-card directory also uses the GW adapter,
so Personal and Professional Demo portals discover the same generated card
without starting an assistant service.

SOSCHAIN Gateway derives from **GW CORE**, the open-source gateway infrastructure
developed within the **Global Data Care ecosystem**. Its current runtime uses
independent Antifraud, FHIR and SOS packages:

- [GW CORE source](https://github.com/Global-DataCare/gwtemplate-node-ts)
- [GW CORE v1 documentation](https://github.com/Global-DataCare/gwtemplate-node-ts/tree/main/docs-v1)
- [GW CORE v2 documentation](https://github.com/Global-DataCare/gwtemplate-node-ts/tree/main/docs-v2)

It implements the backend services and integrations required by SOSCHAIN,
building on the [original SOSCHAIN project documentation](https://github.com/soschain/docs).

### Public organization credentials

Use the host base path `/host/cds-{coverage}/{version}/{network}` or the tenant
base path `/{tenantId}/cds-{jurisdiction}/{version}/{sector}`.

- `GET {basePath}/.well-known/organization.json` publishes the organization's
  legal identifier and any evidence included in the signed credential. Its type
  is `OrganizationCredential` and its Schema.org subject is `Organization`.
  The host can sign its own identity statement. When an ICA credential is
  available, the gateway publishes the original with its issuer and proofs.
  For tenants, the route publishes the admitted ICA credential.
- `GET {basePath}/.well-known/self-description.json` returns the stored,
  participant-signed Gaia-X declaration with its original detached proof.
- `GET {basePath}/.well-known/vc.json` returns the participant-signed Gaia-X
  `gx:LegalPerson` as credential JSON with a detached proof.
- `GET {basePath}/.well-known/legal-participant.vc.json` returns the
  participant-signed Gaia-X declaration as a JWT in a W3C
  `EnvelopedVerifiableCredential`. Read the token after
  `data:application/vc+jwt,` in the top-level `id`.
  Older gateway revisions provided the JWT under `proof.id`. Update
  discovery readers to understand both locations before rollout.

When the participant's fiscal identifier matches the admitted ICA credential,
both signed formats link to that credential and include its SHA-256 digest.
See [Verify legal identity and fiscal registration](docs/ORGANIZATION_CREDENTIAL_AUDIT.md)
for the four route contracts, professional credential and SMART Health Card
profiles, audit checks, and Gaia-X Loire reference.

The organization credential describes the legal entity. A hosting service
credential describes the service provided by that entity.

### Commercial catalogue publication

See [Publish and verify your tenant catalogue](docs/CATALOGUE_PUBLICATION.md)
for the portal SDK calls and public readback checks.

An admitted organization controller can submit a signed DIDComm request to
`/{tenantId}/cds-{jurisdiction}/v1/{sector}/organization/org.schema/Catalog/_publish`.
Its `body` is a JSON:API document containing the complete replacement catalogue
for that tenant and sector. Omit the publisher, sector and Demo fields to use
the admission record, or send matching values. The entire document must pass
validation before one protected snapshot is written. The acknowledgement
returns the number of offerings. An incomplete or invalid submission leaves
the current snapshot available.

Use the sibling `Catalog/_upsert` operation with one JSON:API offering or a
batch containing only products or only services. Each entry keeps its own
protected record and overrides a matching imported type and ID in the public
feed. Replacing the imported snapshot preserves these entries.

An operational tenant's public projection is available at
`/{tenantId}/cds-{jurisdiction}/v1/{sector}/dsp/catalog/offerings.json`.
It contains the public offering attributes, seller links and stated prices.
Once an operational tenant publishes an offering, its DCAT catalogue exposes
the feed as a `dcat:DataService`. Product and service entries remain in the
linked Schema.org feed. [DCAT 3 DataService](https://www.w3.org/TR/vocab-dcat-3/#Class:Data_Service)

### Research dataset discovery

The tenant's `/dsp/catalog/dcat.json` and `/dsp/catalog/request` expose
public metadata for HealthDCAT datasets with a published catalogue record.
Linked data services identify the datasets they serve and report their
access rights. The catalogue does not expose research records or grant
data access. Archiving the catalogue record removes its dataset metadata
from discovery while preserving the stored dataset and its provenance.
Host catalogues link to the tenant catalogues of discoverable providers.

### External catalogue data

The publisher's BFF owns publication to the external catalogue. Use the
[catalogue conversion guide](https://github.com/antifraudservices/antifraud-data-utils-ts#ocean-catalogue-exchange)
to project a resolved Ocean DDO into public `Dataset` and `DataService`
entries and prepare the JSON:API body of a DIDComm message.

The commercial `Catalog/_publish` and `Catalog/_upsert` operations above
accept commercial offerings. For a research dataset, use the HealthDCAT
lifecycle and its catalogue record. A generic external `Dataset` or
`DataService` notification requires an explicit receiver mapping. The DSP
`catalog/request` operation reads the public catalogue.

SOSCHAIN is part of an integrated ecosystem that shares HL7 FHIR
interoperability components, SDKs, identity and trust
services, and emergency-response capabilities. This repository contains the
SOSCHAIN-specific gateway; it does not duplicate GW CORE documentation or
claim ownership of the upstream Global Data Care data-space infrastructure.

This public repository starts at **v2.0.0**. Its Git history is intentionally a
clean SOSCHAIN baseline. Earlier GW CORE and product-specific history remains
in its owning repositories and is not part of this public source history.

## Related repositories

| Repository | Responsibility |
| --- | --- |
| [GW CORE](https://github.com/Global-DataCare/gwtemplate-node-ts) | Historical gateway and data-space foundation |
| [antifraud-data-utils-ts](https://github.com/antifraudservices/antifraud-data-utils-ts) | Neutral identity, verification and cryptography contracts |
| [antifraud-sdk-node-ts](https://github.com/antifraudservices/antifraud-sdk-node-ts) | Neutral verification clients |
| [fhir-data-utils-ts](https://github.com/Fundacion-UNID/fhir-data-utils-ts) | Product-neutral HL7 FHIR data utilities |
| [sos-data-utils-ts](https://github.com/soschain/sos-data-utils-ts) | Shared SOS domain data contracts |
| [sos-sdk-core-ts](https://github.com/soschain/sos-sdk-core-ts) | High-level SOS client SDK contracts |
| [sos-sdk-node-ts](https://github.com/soschain/sos-sdk-node-ts) | Node.js SOS SDK and BFF/runtime integrations |
| [SOSCHAIN documentation](https://github.com/soschain/docs) | Documentation for the original SOSCHAIN project |

SDK repositories are integration peers rather than direct application code
owned by this service. The exact installed dependency graph is authoritative in
[`package-lock.json`](package-lock.json).

## What the gateway provides

The Gateway validates canonical inputs and enforces the configured authorization
and persistence rules. Integrators supply context through the published
interfaces. Deployment configuration stays with the operator.

- multi-tenant SOS data ingestion, indexing, search and retrieval;
- claims-first FHIR R4/R5 interoperability and generated OpenAPI contracts;
- asynchronous request and response processing;
- verifiable identity, consent, DID and SMART-on-FHIR integration;
- configurable encrypted persistence, object storage and key custody;
- optional Hyperledger Fabric adapters for governed audit and trust flows;
- separate human and animal emergency profiles over shared infrastructure.

Browser-side role or card selection is never authorization. Production
deployments must validate trusted professional authority and fail closed when
the required identity, consent or subject scope is absent.

## Organization Gateways and individual indexes

An organization's Gateway serves its catalogue and staff roles. A person or
animal can have an index served by another Gateway, even in another
jurisdiction. The hosted index identifies itself to the portal. A printed
card can use a different public domain. Its signed index record connects
the card to the individual that the index serves.

See the [Portal to Gateway contract](docs/101-PORTAL_BFF_CONTRACT.md) for
the responsibilities of each layer and the
[local Fabric guide](docs/LOCAL_FIRST_RELEASE_CONTRACT.md#reusing-a-local-fabric-environment)
for the difference between a readiness check and an accepted portal
journey with ledger readback.

For a white-label example, see how [public Data Space links map to BFF and Gateway capabilities](docs/101-PORTAL_BFF_CONTRACT.md#public-discovery-links-and-bff-capabilities).

### Patient device assignments

- [Clinical assignment and equipment ownership](docs/PATIENT_DEVICE_INTEGRATION.md#gateway-implementation-status)
- [Monitoring service discovery and the optional four-host test](docs/PATIENT_DEVICE_INTEGRATION.md#discovering-monitoring-services)
- [Patient indexes and care organizations on separate hosts](docs/PATIENT_DEVICE_INTEGRATION.md#patient-indexes-and-care-organizations-on-separate-hosts)
- [Controller notices and organization-controlled readings](docs/PATIENT_DEVICE_INTEGRATION.md#monitoring-notices-and-access-to-readings)
- [Requests for record access and break-glass](docs/PATIENT_DEVICE_INTEGRATION.md#access-requests-and-emergency-access)
- [Fabric audit evidence and implant traceability](docs/PATIENT_DEVICE_INTEGRATION.md#ledger-and-clinical-traceability)

The patient's provider stores the assignment history for human and veterinary
care. Existing patient-delegated operations require the exact patient and
action. The Gateway also supports a standalone clinical permission for an
eligible professional to manage their organization's equipment. A device can
have one active patient assignment within its provider. Disassociation
closes the assignment and preserves its history.

The Gateway loads its available inventory from `PATIENT_DEVICE_CATALOG_JSON`.
Each registration supplies the provider DID as `issuer`, the device as a
`urn:uuid` `reference`, and `patientKinds` containing `person`, `animal`,
or both. It can also supply a `name` and a coded `type` as a
`system|code` value. The deployed OpenAPI describes the list, catalogue,
association and disassociation requests under
`DeviceUseStatement/_association`.

For collection imports, the operator binds the sender's authenticated
`did:web` to the device in its `observationSenderDid` setting. The Gateway
checks the sender, device and index provider against that registration.
The sender delivers an R4 collection of vital-sign Observations for one
patient and device through a signed `Communication/_batch`, using the
Medical Devices topic and an inline FHIR JSON attachment. The Gateway
preserves the attachment and the Observation status, and verifies all
capture times against the assignment history before writing readings.
A notification with only an attachment URL records the reference in the
patient index. The provider serves the measurements through its own API.

When the Gateway imports a reading, it resolves the device assignment at
capture time and records the encrypted Observation in that patient's own
index section. Patient-controlled grants can read registered personal devices.
The equipment owner authorizes routine access to its measurements. A valid
Break Glass grant authorizes temporary read access to the patient's monitoring
history, including readings from equipment owned by another organization.
Routine device readings stay off-chain.

To withdraw an incorrectly assigned reading from device history, use the
current revision returned by `Observation/_patient-device`. The withdrawal
requires an Observation update grant for the exact patient and device. The
Gateway preserves the encrypted source and saves an audit receipt.

## Documentation

Start with [the documentation index](docs/README.md):

- [Architecture](docs/architecture.md)
- [Getting started](docs/getting-started.md)
- [API and interoperability](docs/api-and-interoperability.md)
- [NG9-1-1 and EIDO interoperability](docs/NG911_EIDO_INTEROPERABILITY.md)
- [Organization sectors and admission](https://github.com/soschain/sos-data-utils-ts/blob/main/docs/ORGANIZATION_SECTORS.md)
- [Identifier-free public-health statistics](docs/PUBLIC_HEALTH_STATISTICS.md)
- [Uso secundario de códigos clínicos para vigilancia epidemiológica](docs/PUBLIC_HEALTH_STATISTICS_SECONDARY_USE.md)
- [Portal use cases and API migrations](docs/PORTAL_API_TO_GW_CORE.md)
- [Personal wearables, clinic equipment and monitoring](docs/PATIENT_DEVICE_INTEGRATION.md)
- [Security and deployment](docs/security-and-deployment.md) · [OWASP verification evidence](docs/security-and-deployment.md#owasp-verification-for-portal-and-vitals-migrations)
- [Security report and operator deliverables](deliverables/README.md)
- [Upstream projects and history](docs/upstream-and-history.md)

The generated OpenAPI document is `swagger-spec.json`. A running gateway serves
its interactive API documentation under `/api-docs`.

## Quick start

Requirements:

- Latest Node.js 26.x LTS release
- npm with lockfile support

```bash
npm ci
cp env.test.example .env.local-demo
npm run build
npm run api:local-demo
```

The templates contain only non-secret example values. Supply real credentials
through ignored `.env*` files or the deployment secret manager; never commit
them.

Run the public-baseline checks with:

```bash
npm run check:gateway-bootstrap
npm run type-check
npm test
```

## Versioning and releases

`v2.0.0` is the first public SOSCHAIN Gateway baseline. This repository is a
deployable service, not an npm package: `package.json` remains private and
`npm publish` is blocked. Release immutable container images from a validated
`main` commit and deploy them by digest.

See [CHANGELOG.md](CHANGELOG.md) for gateway changes and
[SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

Licensed under the [Apache License 2.0](LICENSE).

[External integration testing](docs/EXTERNAL_INTEGRATION_TESTING.md) covers the local NENA fixture, SMART launches and vendor sandboxes.
