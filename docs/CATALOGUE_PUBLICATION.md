# Publish and verify your tenant catalogue

Run the first check against the development host. Select the controller
session for the exact tenant, jurisdiction and sector that will publish the
listing. In the portal, use the same authenticated server-side
`WorkforceClient` that already makes controller requests for that tenant.

## Publish a product or service

1. Prepare the reviewed catalogue entries with a stable `id`, a `type` of
   `Product` or `Service`, and their public Schema.org attributes. Send
   products and services in separate batches.
2. Add this function to the portal's server code and call it with the
   existing controller client and the reviewed batch. The example uses
   `antifraud-data-utils-ts@0.4.5` and `sos-sdk-node-ts@0.6.4`. Store the operation ID
   alongside the change and reuse it when retrying that change.

```ts
import { readPublicOfferingDraftDocument } from 'antifraud-data-utils-ts/public-offering-catalog'
import type { WorkforceClient } from 'sos-sdk-node-ts/workforce-client'

export async function publishTenantOfferings(
  client: WorkforceClient,
  entries: unknown,
  operationId: string,
) {
  const document = readPublicOfferingDraftDocument({ data: entries })
  return client.publishOfferingBatch({ document, operationId })
}
```

3. Use `await client.getPublishedOfferings()` to check that the expected IDs
   and updated values are visible in that tenant. Its public DCAT catalogue
   at `/dsp/catalog/dcat.json` beneath the tenant base URL links the offering
   feed. Repeat with a second tenant and verify each listing appears under
   its own publisher.

## Edit or withdraw an offering

Keep the same JSON:API `type` and `id` when sending an edit. A change to the
validated listing creates a new version. Its history has a `versionId` and a
SHA-256 `contentHash` for the recorded listing. Two versions can have the
same hash if an edit restores older terms.

With the updated controller SDK, use the same open controller session that
published the listing. Pass the type and ID from the published entry and a
separate operation ID for each request.

```ts
await client.unpublishOffering({ type: 'Product', id: listingId, operationId: withdrawalId })
const { versions } = await client.getOfferingHistory({
  type: 'Product', id: listingId, operationId: historyRequestId,
})
```

The SDK sends the JSON:API reference to `Catalog/_unpublish` or
`Catalog/_history` and confirms the result before returning.
Withdrawal records the version that was public and removes just that entry
from discovery. Re-importing a snapshot preserves its withdrawal. Publishing
that exact entry again explicitly through `Catalog/_upsert` makes it visible.
The history includes versions recorded from this update onwards and any
older listing still available when version tracking began.

The public Schema.org listing and a signed Gaia-X service offering have
separate publication paths. The currently supported signed tenant offerings
come from enabled provider capabilities and their configured terms. Updating
a commercial listing through the example above updates the public listing.
Automatic updates to the corresponding signed Gaia-X offer require the
listing-to-credential integration.

## Prepare external dataset metadata

Given a resolved Ocean DDO, the BFF can prepare the dataset and its linked
access services while preserving the original asset DID.

```ts
import {
  buildCataloguePrimaryDocument,
  projectOceanDatasetEntries,
} from 'antifraud-data-utils-ts/ocean-catalogue'

export function prepareDatasetNotification(ddo: unknown, landingPage?: string) {
  return buildCataloguePrimaryDocument(projectOceanDatasetEntries({ ddo, landingPage }))
}
```

Use the generic dataset receiver once the target gateway exposes a mapping
for `Dataset` and `DataService`. The current commercial batch accepts
`Product` or `Service`. For a research dataset, publish through the existing
HealthDCAT lifecycle and check the tenant DCAT catalogue after publishing and
archiving the record.

A published research dataset includes a linked Distribution when its
`accessURL` matches the endpoint of a published DataService serving that
dataset. The Distribution links to that service, which applies its own access
rules when somebody uses the URL. The catalogue omits Distribution links
without a matching service.

The host and tenant `/dsp/catalog/dcat.json` artifacts accept
`Accept: application/ld+json`. They serve the same catalogue document as
the default `application/json` response.

## Read the host's signed offer

With the host's legal participant credential available, configure the public
terms document URL and its SHA-256 digest together using `HOST_TERMS_URL` and
`HOST_TERMS_SHA256`. Then read
`/host/cds-{coverage}/v1/{network}/.well-known/service-offering-hosting.json`.
The host's `/dsp/catalog/dcat.json` under the same base advertises that URL.
Use that host catalogue URL as a configured source for ICA discovery.

## Institutional notice subscription profile

The Gateway checks the publishing employee's registered signing device,
current licence and membership in the organization’s publishing group. An
active organization workflow Consent must grant the exact public publication
capability. The requester on the public CommunicationRequest must identify
the employee's registered PractitionerRole. The same checks apply to a
replacement of a previously public request, including one that removes its
dataset claim. A management search for a public dataset uses one exact
dataset and the registered publisher's PractitionerRole. To withdraw a
notice, replace its full claims using the current weak ETag and change only
the status to `revoked`. The Gateway keeps the original audience and payload.
The notice leaves the public feed, and matching rest hooks receive an
identifier-only signal to refresh the source.

The Gateway archives each effective revision in the tenant vault in the same
transaction as the current notice. The snapshot retains the encrypted flat
claims, including the registered PractitionerRole, and records the write time.
A same-version retry creates no additional revision. The first change to a
notice created before revision archival retains its last recorded version.
The original identifier, publication time and public dataset stay fixed.
An addressed request keeps its own identity and cannot be repurposed as a
public notice. The archive is outside public discovery and general care searches.

For the publisher's exact history, send the registered CommunicationRequest
`_search` request with the notice ID in `data[0].resource.id` and the exact
public dataset and PractitionerRole in the flat claims. Add
`publicNoticeHistory: {}` to the Bundle envelope. Entries are returned newest
first in pages of up to 20. For older entries, send
`publicNoticeHistory: {beforeSequence: nextBeforeSequence}` using the cursor
in the response. Each `meta.publicNoticeRevision` contains the recorded
sequence and the stored timestamp and public version second when available.
The page indicates when older revisions predate the archive. Reading the
history requires the current publishing grant and the original publisher's
PractitionerRole.

[Local Network proof for the Professional BFF and Personal browser](evidence/donation-notice-history-local-network-2026-12-29.json)

### Organization-only publications

Send the Antifraud institutional publication document using
`body.organizationPublication.document` on the same registered
`CommunicationRequest/_batch` route. The asynchronous result reports
`organizationPublication.id` and `version`, with `status` set to `created`,
`updated` or `unchanged`.
The publishing grant binds the registered employee and the verified
organization. The Gateway writes the encrypted flat claims for the current
publication and exact version atomically, together with its server audit time.
The publication envelope carries only this private operation.

The authenticated SDK obtains the verified publisher DID, organization legal
identifier, jurisdiction and sector from `body.organizationPublication: {scope:true}`
on the search route.

For a currently valid recipient read, send
`body.organizationPublication: {id, version?}` on `CommunicationRequest/_search`.
The Gateway checks the registered employee's current licence and exact
organization membership. The direct PractitionerRole or a current,
organization-managed Group must match the audience of the selected
revision and the current one. Withdrawal, expiry or loss of membership ends
recipient readback. The separate private storage section keeps these notices
outside public discovery, generic care search and subscription fan-out.

[Local Network proof through Professional](evidence/donation-organization-publication-bff-local-network-2026-12-29.json)

The publishing tenant can register an entity-scoped R5 `SubscriptionTopic`
for `CommunicationRequest` and an HTTPS rest-hook `Subscription` with
`content` set to `id-only`. For public notices, the topic allows the
`CommunicationRequest.public-dataset` filter. The subscription supplies one
exact dataset value from its own jurisdiction and sector. The Gateway signals
successful writes of currently active public orders bound to the tenant. The
payload contains the resource reference only. The receiver authenticates the
configured subscription, rereads the source and verifies the current
recipient's opt-in and audience. No subscriber data enters the Gateway for
this profile.

### Verified publication receivers

For the network profile, include a Subscription extension at
`urn:antifraud:subscription:receiver-service:v1` with the receiver's service DID
in `valueReference.reference`. ICA must approve the exact scope, DID and
endpoint for the publication-event receiver capability. The Gateway checks
the current approval before handshaking and again before each delivery or
retry. It also rereads the active subscription. A receiver whose approval
expires or is revoked stops receiving signals. The sender uses HTTPS without
following redirects. Configure the ICA lookup before enabling network
publication subscriptions. The sender takes the notice version and lifecycle
action from the successful write receipt and retains them in the protected
outbox. The receipt includes the public routing second when available.
Rejected writes and unchanged replays produce no governed event.

Set `Subscription.contentType` to `application/vnd.api+json` to request
the signed publication event profile. Supply the exact public dataset,
receiver DID and approved HTTPS endpoint. The profile uses the usual
FHIR handshake. Event requests carry the claims-first JSON:API document
and the detached JWS in `X-Publication-Signature`. They carry no configured
subscription header parameters.

ICA must also approve the source capability for the Gateway's host DID,
its public notice search endpoint and its current communication signing
key. The Gateway builds the event from the committed publication revision,
keeps the signed bytes in the protected outbox and rechecks both service
approvals before network delivery and retry. Publish and update signals
use the allocated publication second as the version. A withdrawal signal
uses its stored revision identifier. A consumer must verify the event
against its own subscription and use the approved source for readback.
The JSON:API event carries no Markdown, staff identifiers or subscriber data.

Whole-blood and plasma discovery joins the publishing tenant’s active coded
HealthcareService to its published Service and its current Place in the
jurisdiction. The same check applies before storing a new public donation
request. A plasma-only listing cannot publish or deliver whole-blood alerts. Taking
the collection service offline or withdrawing its directory listing removes
its notice from public discovery. The portal uses that discovery response
when it verifies the publisher after a rest-hook signal. Replaying a successful,
unchanged POST does not create another institutional signal.

The approved centre's tenant DCAT catalogue advertises a dataset for
each eligible regional donation topic. A linked data service points to the
public notice search endpoint. Use the dataset identifier as a topic and check
the result against the dataset's publisher DID. A centre can advertise a topic
before it has an open notice. Ending a notice leaves the catalogue topic
available while the corresponding collection service remains active. Removing
the published collection service removes its topic from that centre's
catalogue and the public feed.

To show centres before they publish an appeal, send the public donation
`datasetNames` and `view: "publishers"` to
`POST /api/public-notifications/search`. The response lists each verified
centre's DID, name and requested topics supported by its active published
services under `publishers`. The consuming portal keeps card identities and
subscriptions private.

### Read a scoped exact public version

Send an optional `scope` with `jurisdiction` and `sector` to
`POST /api/public-notifications/search`. Add the publisher's canonical
`organization` legal identifier to restrict the result to that publisher.
Scoped notice and publisher results include these fields.

For exact readback, send that legal publisher scope, one dataset, and the
`version` with its UTC `publicationSecond`. Include the stable
`notificationId` when the caller already knows it. The Gateway returns one notice with its stored
`publicationVersion`, or HTTP 404 when the selected version is unavailable.
Each new revision retains the protected Markdown of its source
DocumentReference in the same vault transaction. The source must match
the notice's publisher and audience. Later changes to the source document
leave the published revision intact. Legacy entries without retained
Markdown can appear in the current feed without an exact version link.

An exact link remains public while the selected revision, the current head
and the publisher's eligible offering remain public and valid. Withdrawal
removes the exact links while preserving staff history and the previously
retained Markdown.


### Run the local signed publication journey

Build this Gateway checkout and the Antifraud ICA checkout. Install the
declared dependencies in the Personal checkout. Run the proof from the
Gateway checkout with Node 26 and OpenSSL.

```sh
npm run test:donation-publication:https -- /path/to/antifraud-ica-node-ts /path/to/connect-health-personal-next
```

The harness starts the Gateway discovery route, the ICA Local Network service
and the Personal route handler over loopback HTTPS. It uses synthetic legal
registry evidence, an encrypted memory vault and a temporary TLS certificate.
ICA checks both service approvals. The Gateway commits a whole-blood notice and
sends a signed event. Personal verifies the signature and retrieves the exact
version over HTTPS. The journey also checks withdrawal, modified bytes,
receiver revocation and subscription opt-out. The run removes the temporary
TLS files when it exits.

See [the retained execution evidence](evidence/donation-signed-publication-https-local-2026-12-29.json)
for the exact component revisions. This run exercises the service protocol
with synthetic evidence. The paired Fabric and deployed Test Network
acceptance gates provide separate environment evidence.
