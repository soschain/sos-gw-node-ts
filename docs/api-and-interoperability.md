# API and interoperability

For the proposed emergency dispatch integration, see
[NG9-1-1 and EIDO interoperability](NG911_EIDO_INTEROPERABILITY.md).

The generated OpenAPI contract is the endpoint-level source of truth. Build it
with:

```bash
npm run build:swagger
```

This produces `swagger-spec.json` and generated profiles under
`docs/openapi-profiles/`. Do not hand-maintain a second endpoint inventory in
Markdown.

Routes are scoped by host or tenant, jurisdiction, API version, sector and data
section. Authentication proves the caller; request content identifies the
business subject or participant. Those identities are not interchangeable.

The `resource.meta.claims` field is an SOS/GW extension, not a standard FHIR
element. Standard FHIR exports must materialize valid resources and must not
leak internal claims or storage metadata.

Native FHIR R4 individual summaries retain version-independent HTTP(S) entry
URLs and valid UUID URNs where available. Other entry references receive a
UUID URN within the document. References to those entries resolve to the
projected URLs, while business identifiers remain in their resource fields.

## Gateway request contract and compatibility

Application code calls the high-level SDK for the operation. A frontend can
call a private BFF path. The BFF supplies the verified actor and provider and
uses the SDK to validate, author and submit the Gateway request. Route
assembly, DIDComm packaging, polling and result decoding belong in the
shared SDK. Reuse the existing operation and canonical example before
proposing a new public path.

SDK Node sends activation exchange, licence issuance, device registration and
revocation to the host route scoped to the selected tenant:
`/host/cds-{jurisdiction}/v1/{sector}/{tenantId}/identity/auth/{action}`.
These actions and their corresponding `-response` operations retain the
tenant's existing registered signer, provider audience and licence checks.
A sealed enrollment checkpoint keeps its original thread. A client migrating
from the old tenant identity path resumes by polling the corresponding host
path and never submits a replacement activation or registration. The
generated compatibility profile identifies each old path as deprecated. The
current SMART token and wallet routes are governed by their own contracts.

For a resource batch, use an outer POST and place the method and explicit
target in each entry's `request`. Reuse `BundleEditor`, `BundleReader` or
their shared Communication extensions. SOS operational Bundles use `data[]`.
Native FHIR Bundles use `entry[]` at their explicit FHIR boundary. A clinical
document uses a document Bundle with Composition first. A collection of
independently authorized documents belongs in an outer batch, with an
outcome for each entry. Commands such as DCR, appointment reservation and
notification delivery retain their documented protocol and purpose.

For emergency panels, the controller uses the registered individual
Communication batch to save a revision and manage panel consent. A Healthcare
contributor uses the organization Communication batch with the draft-edit
category. The Gateway verifies the contributor's current organization grant
and the controller's editing consent for the exact card, panel and staff
identity. Saving a draft advances its revision. Responders continue to receive
the revision that the controller approved.

The registered responder uses the organization Communication batch with the
exact card and panel. If the portal supplies a triage Task, it must match the
current assignment. Otherwise the Gateway requires exactly one current
assignment for that responder and card. Disclosure requires an active organization
emergency panel workflow grant, the Task assignment and the controller's
current grant to the responder's organization, occupation and jurisdiction.
Public safety and public health use this same Communication contract.

The public individual clinical index uses `Communication/_batch` and the SDK's
clinical facades. The Gateway resolves internal Composition work and summary
operations after authorization. Retired individual `Composition/_batch` and
`Composition/_batch-response` return HTTP 410 before dispatch. The Digital Twin
Composition batch accepts researcher working selections. Canonical twins are
consent-governed projections; a protected summary can return a document
Bundle beginning with Composition.

The incident wearable capture and latest-reading operations are deprecated.
Existing callers use them during migration. New Vitals work uses the shared
patient-device contracts. Review both portal BFFs together with SDK Core and SDK
Node before adding an endpoint. Personal still uses the incident client for
capture and sharing. Professional still reaches the incident read through the
registered employee client in SDK Node. The Zepp demo relay uses the same
capture operation and is part of this migration. Verify upload, authorized
readback and withdrawal through the shared SDK before retiring the incident
operations. See [patient device integration](PATIENT_DEVICE_INTEGRATION.md).

Review changes to an external method, path, envelope, payload or authorization
scope before implementing them. The review records the SDK owner, existing
callers, generated OpenAPI difference, migration and retirement criteria, and
tests in the affected portal and provider environments. Compatibility adapters
reuse one validation and persistence implementation. Remove an old interface
only at its agreed retirement point. Verify rejection at runtime and remove
the old operation from the advertised profiles and examples.

## Personal DICOM studies

The registered controller opens a short-lived SMART grant pinned to the
selected subject and provider. Every operation checks the current controller
and active subject in that provider. Personal sends the exact subject as
`subject` and an ImagingStudy flat identifier with an instance manifest.
The [shared contract](https://github.com/soschain/sos-data-utils-ts/blob/main/src/personal-imaging-study-contract.ts)
provides the scope builder, route and synthetic example.

1. `POST ImagingStudy/_import` opens or resumes an import and returns the
   verified instance receipts. A different manifest for the same subject and
   Study Instance UID returns a conflict.
2. `POST /{tenantId}/cds-{jurisdiction}/v1/{sector}/dicomWeb/studies/{studyUid}`
   accepts one Part 10 DICOM instance as `multipart/related` or a single
   `application/dicom` body. The Gateway verifies its Study, Series and SOP
   Instance UIDs and returns a DICOM JSON Referenced SOP Sequence after the
   receipt is committed. Repeat the same bytes to recover a lost response.
3. Use the registered encrypted DIDComm `Communication/_batch` and its
   correlated result to register one or more imports. The attachment is a
   claims-first collection of ImagingStudy references. The Gateway checks
   current authority, complete receipts and consistent patient identifiers
   before atomically writing the index records for the batch.
4. `GET ImagingStudy` lists registered studies for the exact subject.
   `GET ImagingStudy/{id}` returns claims and the verified manifest, plus a
   FHIR R4 projection when SOP Class and modality metadata are available.
   The DICOMweb study/series/instance path returns an authorized original as a
   multipart response or as `application/dicom` when explicitly requested.

Each study key is protected by the selected Gateway vault. The blob adapter
receives AES-256-GCM ciphertext bound to the vault, study and instance.
Completed claims and their searchable index are protected independently.
Versioned metadata remains separate from the original DICOM bytes. Personal
records are controller imports; professional authorship requires its own
authorized workflow.

## SDK and data repositories

- [antifraud-data-utils-ts](https://github.com/antifraudservices/antifraud-data-utils-ts)
- [antifraud-sdk-node-ts](https://github.com/antifraudservices/antifraud-sdk-node-ts)
- [fhir-data-utils-ts](https://github.com/Fundacion-UNID/fhir-data-utils-ts)
- [sos-data-utils-ts](https://github.com/soschain/sos-data-utils-ts)
- [sos-sdk-core-ts](https://github.com/soschain/sos-sdk-core-ts)

Integrators should use published package versions and the generated gateway
OpenAPI contract. A client method never widens server-side authorization.

## Reviewed organization admission

The gateway initializes its internal host identity in the reserved `system`
sector. A deployment can also provision a designated organization tenant through
its governed bootstrap workflow. That tenant uses its configured business sector
and service DID. Admit additional sectors through the organization registration
workflow. Each sector has its own tenant identity and onboarding record, even when
the same legal entity applies. Enable each supported sector explicitly in
`ALLOWED_SECTORS`. This list controls routing eligibility.

For a reviewed Test Network application, submit the admission and domain
credentials together through `Organization/_transaction`. The gateway checks
the reviewer's signature and the signed reference to the reviewed PDF. It
requires the signed organization identity, sector, country and identifier type
to match the transaction before creating an Offer. Confirm the Offer through
`Order/_batch` and complete activation using the resulting licence. Use
production identity verification for the production route.

### Verification evidence by jurisdiction

Keep the downloadable terms separate from the evidence submitted for
verification. Resolve the evidence policy by exact jurisdiction, then by
its jurisdiction family when the authority publishes one.

| Configured verification method | Evidence |
| --- | --- |
| Verified presentation | Supply the verified controller evidence or the applicable host preauthorization. Apply the active policy to any contact verification. |
| Signed document | Supply the versioned agreement and signature evidence. Preserve the original attachment and verify certificate trust and representation. |

Use the host's published terms URL for the downloadable agreement. When a
workflow requires a signed template, bind the applicable document version to
the jurisdiction and sector. The existing verification URL contains a
`pdf` path segment even for a PDF-free request. Confirm the verification
contract supported by the selected Antifraud ICA deployment before testing
organization activation.

## Signed device enrollment

Use `sos-sdk-node-ts` 0.6.0 or later for native device enrollment. Before a device
is registered, its signed inner JWS commits to the reply encryption key through
`skid`. The outer JWE carries that same public ML-KEM key and identifier. The
gateway verifies their exact thumbprint binding before accepting the request.
Registered requests use the encryption key in the current device registration.

Responses contain a communication-key signature inside the encrypted envelope.
Clients verify the provider signing key before reading the response payload.
The SDK owns this transport; applications retain the normal activation, account
and device-enrollment steps.

## Device registration recovery

The existing Device registration operation can return its original receipt for
an exact retry of an active installation. Recovery still requires the current
verified initial-access account and activation binding, current active licence,
unchanged actor/subject/tenant context, complete public-key material and request
metadata. An installation identifier alone grants no lookup or registration
right. Unordered JWKS serialization does not rotate keys; changed key material
retains the existing authorized replacement path.

Successful recovery does not write another profile, revoke the current device,
change its licence or repeat ledger registration. Historical profiles without a
server-stored replay binding are not inferred to have one. The response retains
the actual registration fields; it does not manufacture a registration access
token. These manager/API tests do not establish online or blockchain acceptance.

### Personal Demo emergency panel drafts

The Personal Demo BFF verifies the current PIN-bound manager of the exact
synthetic human card before sending a coded Communication batch to
`POST /api/internal/demo/emergency-panels`. The deployment enables the
endpoint with `DEMO_EMERGENCY_PANEL_SERVICE_TOKEN` and
`DEMO_EMERGENCY_PANEL_SCOPE`. The scope uses the configured deployment,
Demo network, portal family and tenant key. The service credential is
dedicated to the Personal BFF and the endpoint is disabled on the production
network.

The Gateway uses the standard emergency panel manager, protected flat claims,
revision checks and vault adapter. The workspace key and generation
partition its storage from registered card data and from earlier Demo
generations. This endpoint accepts draft reads, revision-bound writes,
approval and withdrawal. For Active Diagnoses, the authenticated Personal BFF
supplies code-only evidence from the card’s professionally attested original
clinical documents. The Gateway checks the selected references before saving,
approving or disclosing them. For responder reads, the Personal BFF verifies
the current assigned case through the authenticated Professional peer and
supplies the organization, jurisdiction and occupation of the responder.
Unshared panels return an empty result.

For delegated editing, the Personal BFF verifies the Healthcare worker through
the authenticated Professional peer and supplies the worker’s synthetic identity.
The Gateway requires a current edit grant for the exact card and panel. The
controller approves a revision separately for responder access.
