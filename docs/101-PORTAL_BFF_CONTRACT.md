# Neutral portal BFF contract: beginner guide

This contract is shared by data-space portals. It is not a Vet, UHC, SOSChain
or sector-specific route catalogue. A product may expose only the capabilities
implemented by its BFF and gateway profile.

`101` means that this is the starting guide for an integrator. It is not a
protocol version and does not imply a `102` API.

## Ownership and alignment

The SOS gateway family keeps the same separation already proved by GW CORE and its
controlled GDC Node test harness. The table states the target shared ownership;
it does not claim that every GDC runtime has already been ported to SOS:

| Layer | Owns | Does not own |
| --- | --- | --- |
| SOS GW and these docs | supported HTTP operations, submit/poll semantics, BFF functional mapping and portal-composition boundary | product branding or browser sessions |
| `sos-sdk-core-ts` | runtime-neutral orchestrators and APIs it actually exports | portal composition, Node credentials, cookies or Next.js handlers |
| `sos-sdk-node-ts` | Node adapters it actually exports; later ports add their own runtime tests and virtual harness | the product BFF, its routes or navigation |
| product BFF | authentication, active profile, policy, route handlers and response projection | authority inferred from browser routes |
| `uhc-portal-components-react` | reusable React shells/components with injected branding and copy | authorization or gateway calls |

The existing reference is the virtual API in `gdc-sdk-node-ts`: it is
deliberately not a deployed product BFF. Its SOS equivalent must execute this
contract against the gateway so the lifecycle can be proved without making
`sos-sdk-node-ts` the owner of portal routes.

### How to read acceptance evidence

The product BFF lives in CH Personal or CH Professional. The portal flavour
selects presentation and available features. The authenticated server profile,
provider and sector policy determine what a caller may do with a particular
subject or organization. The CH use-case catalogues own the screen-level
journeys and their evidence.

| Evidence | Boundary exercised |
| --- | --- |
| SDK virtual BFF or transport harness | High-level client calls, request and response contracts, and authority or failure handling within the configured harness. Identify the SDK and the service actually connected in that run. |
| Local CH Demo | Normal browser, CH BFF and the configured Demo adapter. Current cross-portal CH scenarios can use the authenticated peer BFF and transactional memory without a GW. |
| Local gateway-backed portal journey | Browser, real CH BFF, high-level SDK and the selected gateway or DataConv profile. Assert authoritative readback and at least one denied access case. |
| Online Demo or Test Network | The exact deployed flavour, provider and authorized actor. Record both the deployment revision and the observed journey for the selected mode. |

The [gateway HTTP integration test](../src/__tests__/integration/composition.bundle-search.api.test.ts)
uses a loopback listener with `NETWORK_MODE=test`. It submits and polls
Communication, reads back the subject-scoped DocumentReference and verifies
the PDF's SHA3-384 content commitment in the memory ledger adapter. PDF
bytes and subject metadata stay in confidential storage. An external URL
without downloaded bytes has no file commitment. The browser journey must
also prove authenticated portal-to-Gateway submission and readback. The
`local-network` lane repeats the applicable gateway workflow with Fabric and
records a real transaction identifier.

## Separate portal surfaces

One deployment may reuse the same shell and SDK, but these are independent
authorization surfaces:

| Surface | Actor | Scope |
| --- | --- | --- |
| Host administration | host controller or reviewer | tenant admission, host lifecycle and observability |
| Organization administration | tenant controller | organization lifecycle, licences, employees, services and local policy |
| Workforce portal | authorized employee/professional role | operational work over explicitly authorized subjects |
| Personal portal | individual or personal controller | the person's cards, consents, relationships and data |

A host may operate a different product or brand without changing this split.
The host application identity is not a tenant sector. Likewise PetChain,
SOSChain and UHC are product/channel identities, not a personal user's sector.

Host and organization administration form an independent administration web
portal. Professional/workforce and personal/customer use cases are separate
applications. They may share SDKs and React components, but they do not share
navigation or API clients merely because one existing portal currently renders
several of those workspaces together.

## Authorized context

The BFF resolves one server-owned context before rendering a protected screen
or calling a gateway:

```ts
type PortalAuthorizationContext = Readonly<{
  profileId: string            // opaque wallet/DCR record id; never a URL segment
  actorKind: string
  authorityKind: 'host-controller' | 'tenant-controller' | 'employee' | 'personal'
  organizationId?: string
  sector?: string
  roles: readonly string[]
  capabilities: readonly string[]
  allowedScreens: readonly string[]
}>
```

`profileId` is meaningful internally because each profile selects a distinct
wallet/DCR. It does not belong in a visible page route. The BFF binds it to an
authenticated, short-lived profile session and rechecks ownership and
capabilities for every API operation.

Sector, role, organization and capability values never become authoritative
because they appear in a URL, form, local storage or browser-selected card.

## Page routes

New portals may use these semantic namespaces:

```text
/{locale}/host/{screen}
/{locale}/organization/{screen}
/{locale}/professional/{screen}
/{locale}/personal/{screen}
```

They describe navigation only. They do not grant authorization. If the active
profile does not include the requested screen, the server returns 403 or 404.

Existing `/{locale}/{accessPath}`, `/{locale}/portal`, `/onboarding/*` and
product routes remain compatible aliases during migration. Adding a mandatory
`/portal`, `/{sector}` or `/{role}` segment would break current links and would
incorrectly make editable routing data look authoritative.

The neutral screen ids and their product routes are deployment configuration.
VetChain and UHC can keep existing URLs during extraction. The new standalone
administration portal is not mounted inside `soschain-professional-next`.

### Public discovery links and BFF capabilities

CH Personal's white-label profiles reuse `/{locale}/space/…` for public
publication discovery. A route such as
`/es/space/human/donate/blood/o-negative/ca-qc` opens **Data Space →
Publications** with filters selected. Locale, audience, species, jurisdiction,
public organization identifier and version are navigation and search inputs.
The domain and trusted deployment configuration select the flavour and its
sources.

| Boundary | Public publication journey |
| --- | --- |
| Browser route | The product's Next.js page opens the publications tab and applies the selected filters. White-label variants reuse the page and its route vocabulary. |
| Personal server composition | Resolves configured publishers and dataset names. The anonymous discovery page sends only topic names to the Gateway. |
| SOS Gateway | `POST /api/public-notifications/search` returns the current public projection for the requested topics, including the allocated epoch second when available. |
| Authenticated Personal BFF | `GET /api/notifications/donation` reads the card's private subscriptions and matching notices. `PUT` on the same route changes one verified publisher/topic opt-in. Opening a public link leaves preferences unchanged. |

A virtual BFF or transport harness can exercise reusable request and response
contracts and authorization failures. Record the actual adapter exercised.
Prove the deep link and selected tab in the normal Next.js app. Record local
browser, Gateway integration, deployed Test Network and production evidence
at their respective boundaries.

See the [CH Personal public publication use case](https://github.com/Fundacion-UNID/connect-health-personal-next/blob/main/USE_CASES.md#browse-public-data-space-publications) for examples
and current acceptance status.

An authenticated BFF submits private institutional notices through the
[organization publication contract](CATALOGUE_PUBLICATION.md#organization-only-publications).
It binds the registered profile server-side and uses the active membership
on each exact read. Public links and subscriber preferences remain driven by
the public catalogue.

#### Portal trust and catalogue discovery

In this pilot, Personal uses explicitly configured publisher sources.
Antifraud ICA verifies the publishing organization's admission evidence. The
Gateway publishes host and tenant DID documents, public JWK sets and Data
Space catalogues. The public key endpoints support signature verification.
The publisher's admission, the employee's publication grant and the
subscriber's preference are separate checks.

Federating a Personal or Professional BFF through ICA requires a separate
portal admission and discovery flow. Its acceptance must bind the approved
deployment origin to its service identity and keys, including its DID
document when using `did:web`. Its advertised services should identify the
supported white-label profile, sectors, jurisdictions and capabilities.
Consumer BFFs must check that approval before enabling a discovered peer and
recheck it when refreshing cached entries. The pilot uses configured sources
while this flow remains pending. See [Gateway discovery endpoints](../src/routes/discovery.ts)
and the [existing discovery boundary](PATIENT_DEVICE_INTEGRATION.md).

## BFF capability families

A conforming product advertises which families it implements:

- session and active wallet/profile;
- host and tenant lifecycle;
- organization, licence and workforce lifecycle;
- subject/card directory and subject-scoped operations;
- product extensions such as emergency, research or insurance flows.

Clients must not expose a method merely because another portal implements it.
Unsupported capability families fail closed and are absent from the capability
manifest.

## Subject-card and provider DID routes

The neutral BFF contract is a required mapping target, not a deployed handler
library automatically mounted by every portal. Each personal or professional
portal owns its authenticated browser handler, but every such handler uses
`SosGatewaySubjectDirectoryClient` from `sos-sdk-node-ts` for the same
Organization/License search Bundles, gateway paths and submit/poll behavior.
Host/controller portals do not expose subject-card routes.

For an animal card, the only public identifier grammar is:

```text
did:web:<provider-host>:card:vetchain:<speciesId7>:<cardNumber21>
```

The complete 21-digit card number occupies one DID segment. The split 5+16
path is invalid and has no compatibility alias.

The issuing provider BFF, not SOS GW, resolves the public DID document at:

```text
GET /card/vetchain/{speciesId7}/{cardNumber21}/did.json
```

That public response contains the DID document only. Controller, contact,
clinical and wallet data remain behind authenticated subject-directory and
subject-scoped BFF operations. SOS GW keeps the provider-supplied DID as the
subject card locator in canonical flat claims; it does not create a second
public resolver route or infer species from card digits.

Current portal adapters must publish an explicit mapping rather than claiming
automatic template adoption:

| Portal family | Subject/card handler | Neutral mapping |
| --- | --- | --- |
| Personal human/animal | portal-owned authenticated directory, such as `GET /api/cards` or `GET /api/subject` | subject/card directory |
| Issuing animal provider | public `GET /card/vetchain/{speciesId7}/{cardNumber21}/did.json` | provider DID resolution |
| Professional/workforce | authenticated authorized-subject directory | subject/card directory, read only until a narrow capability authorizes an action |
| Host or organization controller | none | organization lifecycle and delegation only |

Route names may differ by portal, but the capability, authorization and
response contract may not. Browser-facing route names are the only permitted
difference; BFF-to-GW directory routes are SDK-owned and identical. A portal
that has not documented and tested its mapping is not yet conformant.

`org.schema.Organization.sameAs` preserves the provider CSV on the individual
organization while each non-empty normalized alias is stored as a separate
protected indexed attribute. Exact lookup searches one alias and verifies that
the returned CSV contains it. An employee's own aliases instead use
`org.schema.Person.sameAs`; each is indexed independently and projected to the
employee DID Document `alsoKnownAs`. A subject card must never be copied into
the controller's `Person.sameAs` merely because that person owns or represents
the subject.

### Multiple controllers and future principal rotation

A child or animal may have multiple active controllers. Each parent, guardian
or responsible keeper requires a distinct `RelatedPerson` relationship and
accepted licence/evidence; neither comma ordering nor shared contact fields
establish authority. A future lifecycle operation may designate one active
relationship as the principal administrative controller. Revocation must
disable only that relationship/licence and its controller keys, then explicitly
promote another eligible active relationship. The subject Organization, card
DID and `Organization.sameAs` remain stable. Principal promotion is documented
but is not implemented by the current directory operation.

## Organization lifecycle boundary

The reusable controller flow is orchestration, not a wildcard gateway action:

1. resolve the active controller wallet and signed authority;
2. read the exact organization and its current lifecycle state;
3. enumerate affected employees, members, licences and services with bounded
   pagination;
4. submit explicit per-resource batch entries;
5. retain partial failures and retry only unresolved entries;
6. confirm the final state through authoritative readback.

Host controllers administer tenant admission and host services. Tenant
controllers administer only their organization. An employee role and a
personal user never inherit controller authority from the screen they opened.

The reusable standalone administration template and compatibility mapping are
defined in [Host and tenant administration](HOST_AND_TENANT_ADMINISTRATION.md).

### Donation pilot enrolment

The host's configured admission decision service can approve a verified
healthcare organization for the donation pilot. Its successful response
returns the request binding, `decision: "approved"`, a stable decision
`reference`, and `donationPilotEligibility` set to `donor-association` or
`donation-centre`. The operator sets this field only after reviewing the
organization's eligibility for its own pilot. The Gateway requires matching
ICA evidence for the scope, legal identifier and active official registration.
The approval comes from the configured decision service over HTTPS.
In Local Network, the authenticated applicant must match the controller of
the signed request before the Gateway can queue the review or call ICA.

The Gateway stores the decision reference in the protected pending record and
issues an Offer for exactly three professional seats at zero cost. The BFF
displays the stored Offer quantity and price with the existing registration
flow. Order confirmation reserves one seat for the legal representative and
one for the technical controller. If one person holds both roles, those
assignments still occupy two seats. The third seat is available for the first
employee. The Gateway saves all three seats together under the original Offer.
It makes the tenant active in the same host vault transaction that saves the
Order receipt. If either step fails, retry the same Offer. A retry preserves
the original identifiers and representative activation code if the seats were
already written. Additional seats use the existing licensed-organization
checkout.
[Sandbox licence offers](environment-variables.md#stripe-sandbox-licence-offers)

The deployment operator enables the pilot for explicitly reviewed
organizations in the decision service for each environment. Validate role
reservations, the available seat, replay and a separate paid sandbox order
before promoting the pilot.

For the paid acceptance, start with a verified pilot organization that has
exactly three professional seats. Configure a positive Professional sandbox
unit amount on the Gateway and the Stripe sandbox provider in Professional.
As its controller, request one extra seat through the normal purchase screen.
Confirm the inventory stays at three before payment, including after an
abandoned Checkout. Complete a sandbox payment and reopen the same controller
profile after the return. Read back four seats, with the original three
identifiers and assignments intact. Confirm the same order again and verify
that the total stays at four. Check the server-authored amount and currency
against the paid session, the linked payment receipt and the invoice.
Capture the terminal state through the authenticated portal on Test Network.

In the isolated local Demo runtime, the ICA client can use an explicit
loopback HTTPS endpoint with synthetic evidence. The Gateway applies the same
scope, signed application, controller and PDF digest checks to the response.
The browser fixture issues a grant only for its designated donation centre.

The [Local Network Fabric evidence](evidence/donation-pilot-local-fabric-2026-12-29.json)
records direct execution of the Gateway's Order manager with a synthetic
reviewed association and centre. Each Order persisted two reserved seats and
one available seat in the memory vault. Replay preserved the seat identifiers.
Fabric readback and history confirmed one legal organization, one
representative role licence and one sector hosting binding per Order. The run
used synthetic admission and credentials. Authenticated browser acceptance,
deployed Test Network readback and the paid sandbox acceptance remain separate
gates.

The [reviewed admission and Fabric run](evidence/donation-pilot-reviewed-ica-fabric-2026-12-29.json)
used the Gateway and Antifraud ICA implementations over HTTPS with synthetic
registry and PDF verification providers. A mismatched controller key or PDF
digest left the Offer vault untouched. The Gateway read back the protected
offers and confirmed both sponsored Orders through its normal Order manager,
with Gateway-issued credentials and fresh keys. The evidence records committed
organization, role licence and hosting binding transactions alongside replay
and inventory results. A small ordinary organization received its two-seat
offer, and the larger ordinary case retained its priced offer. This run used
test transport provenance at the Gateway manager boundary and a local KMS
adapter. Browser authentication and the deployed Test Network and Stripe sandbox
gates require their own acceptance runs.

The [signed Local Network run](evidence/donation-pilot-signed-local-network-2026-12-29.json)
exercised the Gateway's Organization and Order HTTP routes with a signed local OIDC
fixture and the packed SDK candidate. The Gateway used strict security, Redis
replay protection and real Fabric. It denied an anonymous request before
admission, then verified the controllers' encrypted and signed requests and
returned signed results. Both sponsored Orders preserved the three original
seats after retry. This run used synthetic organization documents and registry
evidence. The browser-to-BFF and deployed Test Network acceptances are separate
gates.

The [controller enrollment run](evidence/donation-pilot-local-network-controller-enrollment-2026-12-29.json)
continued the signed association and centre Orders through activation-token
exchange and DCR. The registered controller device was read back from the
Gateway vault with its expected HTTP loopback portal callback and public keys.
The SDK used HTTPS and signed encrypted requests with the verified local OIDC
fixture. Device enrollment preserved the original three seat identifiers for
each organization.

The [Local Network workforce run](evidence/donation-pilot-local-network-workforce-2026-12-29.json)
used the registered controllers of both sponsored organization types to
assign the third seat to independently authenticated employees. Both
organizations kept the original three seat identifiers, and a fourth
employee required a separate licence offer. The employees completed device
registration. The run read each device back from the Gateway vault and each
professional assignment from `employee-sc` on Fabric. It then assigned the
publishing Group and Consent through the signed controller transport and
read back both records. The run used synthetic evidence and the packed SDK
candidate.

The [Firebase Auth and Fabric run](evidence/donation-pilot-local-network-firebase-2026-12-29.json)
repeated the signed Local Network journey with controller and employee
sessions from the Firebase Auth emulator, checked by the Gateway's Firebase
verifier. A different authenticated account was denied before ICA or Offer
creation. Both eligible organization types completed employee device
registration and read back the original seat inventory, the Fabric
assignment and the publishing Group and Consent.

The [paired Local Network run](evidence/donation-pilot-local-network-paired-2026-12-29.json)
used the normal Professional BFF to review and admit a synthetic donation
centre, publish its location and collection services, and enroll the third
seat. The employee was denied before the publishing grant and after its
revocation. In a separate Chromium session, Personal followed plasma before
publication and returned only that topic after the centre published plasma
and whole-blood O+ notices. An anonymous visitor reopened the exact version
URL after reloading. Publisher withdrawal removed the version and feed entry.
Personal then read back the donor's explicit unsubscribe. Test Network staging
and the paid Stripe sandbox checkout have their own acceptance gates.

The [paired Local Demo SDK release run](evidence/donation-pilot-sdk-0112-local-browser-2026-12-29.json)
repeated this browser journey with the SOS SDK 0.11.2 candidate, built portals
and the Firebase Auth emulator. It verified the exact anonymous link using the
centre's legal identifier and confirmed that the three original seats were
preserved. Both built portals repeated the journey with registry-pinned
SOS Data Utils 0.8.17 and SOS Node SDK 0.11.2. The record includes the
registry integrity, tested revisions and pushed portal merges.

[Hosted Demo acceptance](evidence/donation-pilot-hosted-demo-2026-12-29.json)
verified the synthetic plasma catalogue, licensed publication, donor opt-in,
feed readback, notice withdrawal and donor opt-out against the two serving
beta portal revisions.

#### Test Network cutover

Read the traffic-serving App Hosting revisions before changing the pilot
configuration. The Professional beta routes registration and workforce to
`https://uhc-gw.unid.online`, served by `gw-uhc-unid-staging/uhc-unid-gw`
in OVH k3s. Match the ingress, public DID and exact image digest before
promotion. Kubernetes and Fabric operations for this pilot use OVH. The
portal App Hosting runtime and image registry have their own access.
The separate hostname reserved for production has no serving deployment.
Use the staging origin for beta portal configuration and Test Network
acceptance.

The [OVH Fabric preflight](evidence/donation-pilot-ovh-fabric-2026-12-29.json)
verified the staging channel genesis, committed and read a synthetic
subject pointer with the deployed Gateway identity, and committed its
removal. The Gateway was serving the December 27 release with Stripe sandbox
disabled. The Professional phone fixture authenticated but returned no
profiles. The traffic-serving Personal revision has no
`SOSCHAIN_PUBLIC_NOTICE_SOURCES_JSON` binding. Configure this binding from
the admitted centre's verified publisher DID, organization identifier,
jurisdiction and donation topic names after its Test Network approval.
That binding serves the anonymous Data Space. The authenticated donation
feed reads from the selected card's Gateway and requires an owned human
card in a health-care profile. The beta's default human index is configured
for One Health research. Provision the pilot donor through an approved
health-care index whose Gateway serves the pilot publisher. Record the
actual card route and publisher DID when checking the feed.

The same record identifies the locally built Gateway and ICA candidates and
their audits. The Gateway candidate passed the exact-image Local Network
Fabric gate for ConsentAccess, SMART IPS and role licences. It also passed
the signed publication and withdrawal journey with ICA and Personal over
loopback HTTPS using the compiled Gateway from that image. The ICA in
`antifraud-beta` serves Demo. Configure a dedicated Test Network ICA with
the authorized evidence provider and scoped credentials before using it
for host and BFF publication approval.

Before promoting the pilot, pin the verified registry packages in the
participants' manifests and lockfiles and repeat the local gates with
those pins. After promotion, record the two serving revisions and the
Gateway identity. Exercise an admitted centre's staff publishing grant,
the anonymous version reload and a signed-in Personal donor's opt-in
and withdrawal using the configured publisher. Confirm the sponsor
Order and its three seat assignments against the authoritative inventory.

On the same Gateway, enable the sandbox checkout and select Stripe in
Professional at build and runtime. Follow the paid acceptance above after
reading back the three sponsored seats. Live payments and the Facebook
links require production acceptance.
[Stripe sandbox environment settings](environment-variables.md#stripe-sandbox-licence-offers)

The initial pilot covers publication of donation needs, public discovery and
subscriber opt-in. The health index, verified donation certificates, product
traceability and integrations have their own commercial terms, permissions
and acceptance. Admission to the publication pilot leaves those capabilities
subject to their separate grants.

## Licence order invoices

The Gateway's licence order confirmation projects the invoice as a FHIR R4
compatibility Bundle with a readable PDF and structured JSON. For an order
with a usable monetary total and currency, it also supplies UBL 2.4 Invoice
XML. The XML uses the issued invoice identifier, issuer, buyer and licence
quantity from the order flow. Payment references stay unchanged in business
identifiers. Resource IDs are stable FHIR IDs. The FHIR attachment leaves its optional
SHA-1 hash unset. Detached invoice verification uses the signed evidence for
the exact original bytes. Zero is a valid total. A legacy
confirmation with incomplete pricing still returns its PDF and JSON.

A confirmation is the commercial Order response. New professional sandbox
orders keep the verified Checkout Session in the protected payment receipt and
assign a distinct, stable invoice reference. Repeated confirmations read the
stored result. Professional sandbox confirmations can recover the stored
receipt during a Stripe outage when the current offer and protected receipt
bind the same tenant and Checkout Session. New verified confirmations also
carry a separate inline JSON payment verification document in the Bundle.
The sandbox UBL also carries the existing host DID as the supplier lookup
identifier, the professional licence category as the seller item identifier,
and a unit price reconciled with the confirmed amount and seat quantity.
An approved ERP installation must map these identifiers to its own supplier
and item records. The host DID is an opaque accounting lookup identifier
for this profile.
Its identifier ends in `-payment-receipt` and its `DocumentReference` links
it to the exact invoice PDF. The document records the invoice and receipt
references, verification time, currency, amount in minor units and sandbox
payment status. The Stripe Checkout Session identifier stays in protected
Gateway storage. Orders issued before this change retain their original
stored document collections. Delivery to another index
uses the governed Communication flow. In SOS Gateway, the operational
Communication carries a Bundle with the invoice references. In Antifraud,
the JSON:API primary document carries the document and version references,
and DIDComm attachments carry the exact PDF and UBL or approved retrieval
references. Payment, issuance and delivery retain separate receipts and
references. The FHIR export is a view for authorized health applications.

The XML projection was verified against the OASIS Invoice XSD for synthetic
zero-total member and priced employee licences. Jurisdiction-specific
invoicing profiles, signed invoice credentials and the optional R5 export
have separate acceptance criteria.
[OASIS UBL 2.4](https://docs.oasis-open.org/ubl/UBL-2.4.html)

## Scheduling and care boundary

Scheduling is split by operation, not profession title:

- an organization controller manages the `org.schema.*` organization
  directory/lifecycle and owned Locations, then delegates narrow actions with
  FHIR Group membership and Consent;
- an authorized employee manages HealthcareService, Schedule, Slot, Appointment and
  AppointmentResponse, including rescheduling and notifications;
- an authorized care professional starts or participates in an Encounter when
  the authoritative Appointment reaches the governed transition;
- an assistant may prepare or coordinate only the operations explicitly
  delegated to that role and never acquires clinical attestation authority by
  managing an agenda.

Veterinarian, physician, nurse, dentist, dental assistant, medical secretary,
pharmacist and pharmacy assistant remain localized role labels backed by
governed role codes and capability assignments. Code must authorize narrow
capabilities such as schedule management or Encounter participation, not a
hardcoded list of job-name strings.

Group membership and Consent are necessary governance inputs, not sufficient
authorization in isolation. Every BFF operation also verifies the active
wallet/DCR, routed tenant, current membership, requested purpose/action and any
subject scope. Changing a portal route never changes those facts.

The Gateway vault supports a bounded transaction across sections of one
physical tenant vault. A scheduling operation can read a declared Slot and
Appointment and commit their updates together. The local memory adapter,
Firestore and PostgreSQL use the same contract. The transaction stays within
the tenant that owns the capacity. A projection into another tenant requires
its own authorized delivery and readback after the commit.

The internal appointment reservation operation resolves the active tenant vault
and validates the stored HealthcareService, Location, Schedule and Slot against
a host-provided authorization for that subject and service. It derives the time
from the Slot and holds capacity while the Appointment remains proposed or
pending. A move requires the current appointment revision and exact previous
Slot. It releases that Slot and holds the new one within the same commit.
Registered employees need a current appointment-viewing or scheduling grant
for organization `Appointment/_search`. Each grant applies to the routed
organization and the employee's registered profile. Appointment viewing
permits calendar reads. Reservation and response actions require scheduling
management. The portal keeps the organization calendar separate from the
individual's appointment history across organizations.

When a centre reloads a managed appointment, organization
`Appointment/_search` returns the current revision in the result entry's
`meta.revision`. Read the previous Slot from the resource's
`Appointment.slot` claim. Ordinary imported appointment results omit this
reservation metadata.

The registered scheduling workforce can search the organization’s schema.org
`Place` and `Service` directory routes for published bookable listings. The
Gateway applies the same publication checks used by appointment availability.
The controller's directory management routes retain their existing authority.

Registered individual Task searches use the verified controller’s card and
the routed provider. A printed card reference must resolve to the same
licensed card. The response uses the verified provider DID as issuer and
the registered actor DID as audience. The Task list covers the provider’s
personal tasks. Managed appointment reminders are delivered through the
appointment Communications inbox.

The appointment adapter uses the shared service booking decision and hold
checks for provider and recipient actions. The shared plan checks the current
revision and selected Slot, and the Gateway checks the exact active hold and
proposal expiry from the owning vault. The Gateway maps the planned outcome to
appointment and slot claims and commits the revision, capacity and scheduled
notices in the same transaction.

For centre proposals and replacements, the BFF submits signed, encrypted
DIDComm to organization `Appointment/_reserve` and polls the returned
`Appointment/_reserve-response` URL. The active professional device, employee
licence, practitioner-group membership and organizational scheduling grant
must match. The Gateway resolves the recipient in the selected registered
provider index on this Gateway and checks the published Service and Place in
the same reservation transaction. The payload selects an exact recipient,
service, location, schedule and slot. The Gateway derives actors and dates.
A verified centre proposes a time using its organizational scheduling
authority. It can send the proposal to the registered card without prior
permission from the card controller. Clinical record permissions continue
to govern clinical access.

The appointment proposal response operation checks the recipient and current appointment
revision against the same organization vault. Acceptance changes the
Appointment to booked and the held Slot to busy in one transaction. Declining
changes the Appointment to cancelled and releases its hold in that transaction.
A repeated reply for the same revision returns the committed result. An older
reply cannot alter a replacement appointment or a Slot since reserved by
another donor.

To discover initial times, submit `Appointment/_availability` on the donor's
individual provider with a `directory` containing the target centre's tenant
ID, jurisdiction and sector. The centre must resolve on the same Gateway.
The registered donor receives only active published Places and Services and
future free Slots on their matching calendars. Slot entries carry the service
and Place references. Poll with the original bearer on the returned route.
These results do not grant the donor access to organization search routes.
The reservation action rechecks all selection references and current capacity.

The centre can use its verified, published Schema.org Place as the source for
the FHIR Location reference on its service calendar. When the centre has no
stored Location for that identifier, the Gateway derives the Location claims
for discovery, reservation and replacement from the active Place publication
and the verified service owner. The Gateway does not store a second location.
A stored Location takes precedence and must be active and belong to the
centre or the service's department. The unpublished internal booking path
requires a stored Location.

In the donor-initiated flow, Personal sends signed and encrypted DIDComm to
the selected card's individual provider at `Appointment/_reserve`. The
request includes the centre DID, Appointment ID, published service, Location,
Schedule and available Slot. Include the department reference when the service
belongs to that department. Use the provider-issued individual-controller
SMART token for the signing client. The Gateway derives the subject from its
registered licence. The centre must be active on the same Gateway, and its
published catalogue and current calendar must agree on the service and room.
The worker writes a proposed Appointment and holds capacity as tentative.
Professional can accept that request. Personal can request a replacement using
the same Appointment ID, previous Slot and current revision. Poll the response
with the same bearer and an encrypted thread on the returned route.

For a time change, request individual `Appointment/_availability` with the
centre DID, Appointment ID and current revision. The registered card's
provider returns a protected searchset of up to 50 future free Slots on the
appointment's published calendar. Each result includes the service, Location
and department needed for that selection. The result is a snapshot. The
subsequent reservation rechecks availability, releases the previous Slot and
holds the new Slot in the same transaction. The new time requires centre
acceptance.


For a proposal from an organization hosted on the same Gateway, the recipient's
BFF submits signed, encrypted DIDComm to its own provider's individual
`Appointment/_respond` action. It sends the organization DID, Appointment ID,
Slot reference, appointment revision and accepted or declined decision. Use the
provider-issued individual controller SMART access token for the registered
client that signs the request. The Gateway derives the donor from its current
controller profile, device registration and licence. Poll `Appointment/_respond-response` with an encrypted thread and the same
verified bearer used for submission. The response carries the committed
Appointment and revision. A donor's acceptance or decline of a centre
proposal commits a distinct encrypted, claims-first AppointmentResponse in
the same vault transaction as the booking, Slot, and notice. The response is
bound to the selected Slot and proposal revision. A matching retry returns
the same response. The protected reply and authorized appointment searches
carry it in `entry.meta.proposalResponse` for the current committed revision
when available. Centre withdrawals and donor cancellations have their own
decision notices. Older records can omit proposalResponse. Confirming
attendance remains a separate operation for a booked time.

A donor can use `response: cancelled` on a booked appointment or a request they
made. An authorized centre employee uses the organization's own
`Appointment/_respond` action to withdraw a pending proposal or cancel a booking.
That request supplies the Appointment ID, Slot reference, current revision and
`response: cancelled`. The current scheduling grant determines the centre. Both
paths cancel the Appointment and release its exact Slot in one transaction.
The protected polling response carries the committed revision.

An authorized centre employee also uses the exact-revision organization
action to accept a donor's proposed booking with `accepted`, check in a booked
donor with `arrived`, and complete an arrived appointment with `fulfilled`.
Acceptance makes the tentative Slot busy. Check-in and completion preserve
the busy Slot and cannot change another appointment. Read back the committed
revision after each update before offering the next action.

Personal confirms attendance for a future booked time with individual
`Appointment/_confirm-attendance`. Supply the centre DID, Appointment ID,
Slot and current revision in signed DIDComm. The response is a distinct
`AppointmentResponse`; the appointment stays booked at the same revision.
A retry for the same booking returns the original response. Personal and
Professional see the attendance timestamp on the current Appointment search
result. A replacement has its own confirmation, even when it returns to a
previously used Slot. Poll with the original bearer on the protected route.

The donor's Communications inbox can read managed appointment notices through
individual `org.hl7.fhir.api/Communication/_search`. Use a FHIR Parameters body with the exact
canonical subject and the notification category, signed by the subject's
registered controller. The search applies the verified device and licence and
the usual Communication filters. Each notice contains an Appointment
reference, sender, recipient and sent time. The notice commits with its
reservation change in the centre vault and is visible through the exact
subject's protected appointment reference. A retry preserves the same
Communication. The projection covers appointments managed on the same Gateway.

The Gateway schedules an in-portal reminder Task at 30 days, seven days,
one day and one hour before the booked time when the window is still in the
future. The reminder worker checks the appointment revision, held Slot and
current subject before writing the reminder Communication. Completing
the Task and writing the reminder commit together. Moving or cancelling a
booking cancels its pending Tasks, and accepting its replacement starts
a new set. The recipient inbox queries both FHIR notification and reminder
categories. The existing external delivery adapters require their own
channel preferences and authorization.

To list these offers, use a registered controller session to search individual
`Appointment/_search` by the exact canonical `Appointment.subject` alone. The
Gateway follows protected references in that subject's provider vault and
reads the current Appointment in the centre's vault. Result entries carry the
centre DID and current revision in `meta.organizationDid` and `meta.revision`.
A rejected reservation has no visible result. A move, acceptance or decline
shows the current revision without copying a second Appointment. This covers
centres on the same Gateway. Routing between independent Gateway hosts and
delivery of appointment notices remain separate integration work.

The generic scheduling batch still processes individual entries and rejects
writes to a managed appointment or a Slot with an active reservation. A
projection into another Gateway requires a separate authorized delivery and
readback.

## Input validation

The BFF supplies canonical identifiers and the verified request context.
Presentation labels carry no authorization.
