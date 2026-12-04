# NG9-1-1 and EIDO interoperability

This guide describes the standards and a proposed integration. The Gateway's
published API inventory is the [generated OpenAPI document](../swagger-spec.json).
Partner support for the workflows below requires verification.

## What has to be built

Start with **one existing dispatch incident and one authorized summary read**.
Use a simulated dispatch system locally. Then replace that simulator with an
agency-approved interface in the partner sandbox. Public 9-1-1 origination
from the Personal App is a second integration with separate acceptance.

| Work | Existing boundary | Required change and proof |
| --- | --- | --- |
| Receive incident context | The agency owns the incident and assignment. Professional already has card resolution and emergency health-data entry points. | Add a server-side partner adapter that verifies the sending agency, incident identifier, responder assignment and lifecycle. Keep the dispatch identifier scoped to its issuing agency. Reject forged, stale, duplicate and out-of-order updates. An assignment must stop authorizing a read after reassignment or closure. |
| Match the person | The Gateway exposes authenticated `Patient/$match` for supported exact card and chip identifiers. | Start with a public-card scan. Check the responder's authority to match in that incident before returning a subject reference. Treat a private phone or issuer-qualified licence as additional provider-approved identifier types. A vehicle plate can match a vehicle only. |
| Authorize and read | The selected index Gateway already has a SMART issuance endpoint, and the Gateway has a registered EHR token verification path. | Bind a new emergency read to agency, assigned professional, incident, matched subject, purpose, permitted sections and expiry. Apply active Consent and verify the grant at the actual backup custodian. Confirm freshness, provenance and minimum disclosure. The existing EHR verification path alone gives no evidence that a backup implements it. Prove revocation and audit. |
| Exchange incident data | NENA publishes EIDO payload and conveyance standards. | Use the exact partner-supported EIDO schema and transport version. If the partner supports EIDO, implement and validate its messages in a SOS interoperability adapter. Where an approved partner API supplies the context, integrate that API and carry an Additional Data reference only if the partner requires it. Confirm who dereferences it and what data type, media type and identity the receiver expects. |
| Originate from Personal | The Personal service-request path can send assistance to a configured provider and observe a provider acknowledgement. | Extend the provider handoff only after an authorized public-safety partner confirms the origination interface, routing, caller location and callback requirements. Correlate the SOSChain request with a partner-assigned incident reference. Define lifecycle, retries, duplicate prevention, errors and user-visible statuses in that interface. |

**Gateway contract.** Keep the FHIR assistance request, authoritative dispatch
incident reference and clinical disclosure decision as independent records
linked by correlation. The portal server requests authorization on the
professional's behalf. The index remains the grant issuer and the approved
custodian remains the source of disclosed data. Use protected references at
the external boundary. Keep raw private identifiers, credentials and clinical
content out of EIDO links and operational logs. No new application is
required. The existing Professional portal and its server are the entry
point, including any approved launch from a dispatch or clinical system.

**First local acceptance.** Run the existing Personal and Professional flows
against the real Gateway managers and in-memory repository. Give a synthetic
person an active sharing decision and link a synthetic backup. Simulated
dispatch supplies a case and verified assignment. The responder matches the
card and retrieves one permitted section. Assert custodian readback and a
correlated access audit. Repeat after suspension and with a different
responder, wrong or uncertain match, expired token and closed incident.
Verify that none releases data. For EIDO, add a version-pinned synthetic
fixture and test parsing, reference handling and rejected payloads. Test
break-glass separately after the agency defines eligibility, lawful basis,
review and notification.

**What the partner must confirm before sandbox integration.** Ask the
dispatch and EMS partner for the approved launch or service interface, a
test tenant, the source of verified responder assignments, the incident ID
and update semantics, and the approved identifier and clinical data fields.
Confirm whether it supports EIDO, which exact version is enabled, what
authorization the recipient uses, and how outages are handled. For
app-originated 9-1-1, ask separately which originating or third-party
provider is authorized to accept the request and how receipt, incident
creation and dispatch are confirmed. A production connection requires
successful partner acceptance through the normal rollout gates.

[NENA i3 and EIDO standards index](https://www.nena.org/page/standards) ·
[NENA EIDO conveyance specification](https://www.nena.org/news/693213/) ·
[CRTC NG9-1-1 framework](https://web.crtc.gc.ca/eng/phone/911/gen.htm)

## SOSChain in an emergency

SOSChain helps people make essential health information available in an
emergency, including when they are away from home. A personal health index
links to records where they are held, including an encrypted continuity
backup. The design lets people choose and change index and backup providers
while retaining the permissions recorded on the blockchain. Authorized
professionals can retrieve a standards-based summary in supported languages,
with audited exceptional access when law and policy allow.

The index holds protected discovery metadata and references. The backup holds
the selected encrypted data. Provider changes require verified migration,
updated references and provider trust. Ledger permission records remain bound
to the person and their authorized relationships. Tokens are issued for the
current provider and must be obtained again when that provider changes.

## Case 1. A person asks for help in SOSChain Personal

1. The person or an authorized caregiver opens **SOSChain Personal**, selects
   the person or animal who needs help and submits a request for assistance.
2. The Personal server checks authority for the selected subject, records a
   FHIR `ServiceRequest` in the SOSChain emergency workflow and sends it to
   the configured assistance provider. Its acknowledgement confirms receipt
   by that provider.
3. If the provider has an approved public 9-1-1 handoff, it follows that
   route to the public safety answering point (PSAP). The PSAP or dispatch
   system opens and owns its incident and determines the response. Any
   incident identifier returned by the partner can be linked to the original
   SOSChain request. Public 9-1-1 origination and incident callbacks require
   a partner integration and acceptance.

**Outcome.** SOSChain can report the assistance request and provider receipt.
The public-safety system supplies any authoritative incident or unit status.

## How the responder signs in

Connect Health Professional is the clinician-facing application for this
workflow. An EHR launch would open that same application as an approved
third-party SMART app.

A participating agency may enrol or invite a professional using a verified
work contact and provide current organization and role evidence. An
approved agency or EHR launcher may instead supply identity and context
under its own trust profile. Either way, the application verifies the
professional separately from the incident assignment and the patient's
clinical authorization. The index-provider token is separate from any
EHR access token.

## Case 2. Dispatch already has an incident and a responder needs data

1. A caller reaches 9-1-1 through an existing channel. The participating
   emergency communications or dispatch system opens the incident and
   assigns a responder. SOSChain Personal may be absent from this event.
2. The responder opens the incident in **SOSChain Professional** or an
   approved agency integration and identifies the person using a card scan
   or another approved identifier. The professional application server
   resolves the subject through the authorized match service and locates
   the person's selected index provider.
3. The professional application server, acting for that authenticated
   responder, requests a short-lived, subject- and scope-bound SMART access
   token from the **selected index provider's Gateway**. The proposed
   incident policy checks trusted assignment and purpose alongside active
   consent. An exceptional break-glass decision needs its own legal and
   policy basis, justification, scope, expiry, audit and review. The
   incident-bound break-glass path requires end-to-end proof.
4. The professional application server uses the grant through the agreed
   trusted retrieval path. The **backup custodian** serves the permitted
   continuity data, or an authorized source serves its own data. The
   receiving service validates the authorization for its specific resource
   and audience. The separate registered EHR verification path preserves
   the original grant limits. A backup integration must prove its own
   validation and release contract.
5. The responder sees the permitted summary with source and freshness.
   SOSChain records the access decision. The partner may carry incident
   context or an agreed data reference via EIDO. The reference carries
   no SMART bearer token or personal identifier.

**Outcome.** The responder can read the authorized subset without issuing a
new SOSChain assistance request. The Gateway already documents subject
matching, SMART issuance and registered EHR token verification. The new work
is the trusted dispatch assignment input and the composed index-to-backup
read for an incident, with the corresponding denial and audit evidence.

[FHIR ServiceRequest](https://hl7.org/fhir/R5/servicerequest.html) ·
[CRTC NG9-1-1 overview](https://web.crtc.gc.ca/eng/phone/911/gen.htm) ·
[NENA non-conventional communications](https://www.nena.org/news/news.asp?id=708409) ·
[EIDO conveyance](https://www.nena.org/news/693213/)

## EIDO Additional Data

NENA-STA-021.1b-2021 defines an optional Additional Data component for
information about an incident-related call, person or location. Table 2-17
describes the by-reference and by-value alternatives. In the reference case,
`additionalDataByReferenceUrl` carries the link. The agreed data type and
purpose govern what it resolves to. Using a URI in that field does not
establish permission to retrieve it or specify a FHIR payload format.
[NENA standard, table 2-17](https://www.nena.org/resource/resmgr/standards/NENA-STA-021.1b-2021_2024121.pdf#page=48) ·
[RFC 7852](https://www.rfc-editor.org/rfc/rfc7852.html)

Start with the official call-transfer sample. Follow an
`additionalDataReference` to its entry in `additionalDataComponent`, then
inspect the sample’s by-value entry. Compare it with the by-reference
fields in the schema. An incident could carry an
opaque reference under an agreed profile, or the agency could use a separate
authenticated interface. Confirm the receiving system, supported purpose and
media type, authentication and retrieval behaviour with the partner.
[NENA schema](https://github.com/NENA911/EIDO-JSON/blob/main/Schema/openapi.yaml) ·
[NENA call-transfer sample](https://github.com/NENA911/EIDO-JSON/blob/main/Samples/Sample%20call%20transfer%20EIDO.json) ·
[NENA standards index](https://www.nena.org/page/standards)

## Subject matching and emergency summary access

The Gateway has an authenticated, PDQm-style exact-match boundary and an IPS
projection. A match supplies an opaque subject reference. Clinical reads
have their own authority checks. For a dispatch integration, the missing
contract is an incident-scoped read that verifies agency, assignment,
subject and current consent, then returns permitted categories and audits
the outcome. A reference to data is a locator and must be checked on every
read against current authority.
[IHE Patient Demographics Match](https://profiles.ihe.net/ITI/PDQm/ITI-119.html) ·
[HL7 IPS structure](https://www.hl7.org/fhir/uv/ips/en/Structure-of-the-International-Patient-Summary.html)

A private enrolled phone number or an identifier qualified by its issuing
authority could be evaluated under an approved matching policy. Verify
the identifier types supported by the provider. An uncertain match yields
no clinical data. A vehicle plate and issuing jurisdiction identify a
vehicle candidate. Occupancy requires separate evidence. A companion animal
has a separate subject identity and guardian authority. Treat any location
with source, timestamp and accuracy. Historical points need an explicit
purpose and limited time window.

## Ownership and validation

- **FHIR Data Utils** owns neutral FHIR claims, graph builders and explicit
  import and projection for supported FHIR versions. SearchParameters define
  search semantics. They do not reconstruct a complete source resource.
- **SOS interoperability** owns any future EIDO adapter. Pin the supported
  schema and partner profile, validate EIDO at the boundary, map agreed
  fields, and retain source provenance as required. Keep incident and
  ServiceRequest identifiers correlated independently of clinical
  projection. No general reversible conversion follows from the standards.
- **Gateway and portals** enforce and present the proposed partner capability.
  First prove it locally using synthetic data, real Gateway managers and
  simulated dispatch. Cover an authorized read with audit, a mismatched or
  ambiguous subject, an unassigned responder, expired access and suspended
  consent. Validate the EIDO fixture against the agreed schema. Verify
  partner acceptance in a separate sandbox before making integration claims.

[NENA Management of EIDO](https://www.nena.org/page/JoinMgmtEIDO) ·
[NENA Non-Conventional Means](https://www.nena.org/page/Non-ConventionalMeans911)
