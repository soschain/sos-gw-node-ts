# Local-first TDD and release contract

This contract applies to every behavior, flow, documentation-contract,
deployment-profile and shared-dependency change in this repository. Read it
with [`AGENTS.md`](../AGENTS.md) and the applicable skill in the
[rules index](RULES_INDEX.md).

## Required sequence

1. Start from current `main` on a named branch and preserve unrelated work.
2. Write and run the smallest executable contract first. It must fail because
   the required behavior is absent or wrong.
3. Make focused unit and integration gates green, then prove any affected real
   local UI -> BFF -> high-level SDK -> GW journey without mocks replacing a
   boundary.
4. Promote cumulatively: `test -> local-network -> test-network -> network`.
   No later environment substitutes for an earlier gate.
5. Update the changelog and linked rule/API documentation in the same branch.
6. Commit and push the branch, merge with an explicit merge commit, push
   `main`, verify matching refs and finish clean.

A skip, accepted error, placeholder, HTTP 200 alone or unverified manual step
is not passing evidence. After a failure, resume at the smallest failed gate
unless an earlier boundary changed or its state is no longer trustworthy.

### Firestore integration gate

For changes to device persistence, run the integration suite with an isolated
Firestore emulator and synthetic projects. Start the emulator on loopback port
8080, which the vault repository suite currently uses. The environment below
also enables the encrypted observation batch checks. The command includes the
emulator-only suites that the default Jest configuration excludes.

```bash
NODE_ENV=test NETWORK_MODE=test FIRESTORE_EMULATOR_HOST=127.0.0.1:8080 \
  FIRESTORE_E2E=true GCLOUD_PROJECT=demo-sos-device-integration \
  FIREBASE_CONFIG='{"projectId":"demo-sos-device-integration"}' \
  REPLAY_EMULATOR_PROJECT_ID=demo-sos-device-replay \
  PATIENT_DEVICE_EMULATOR_PROJECT_ID=demo-sos-device-persistence \
  npm run test:integration -- --testPathIgnorePatterns='/node_modules/'
```

The device emulator suite checks independent clients for assignment handover,
encrypted reading deduplication and persistence of withdrawals. Stop the
isolated emulator after the run.

## Staging deployment and production promotion

Use **Staging** for the hosted preproduction portal deployment. Use **Demo**
for the access path using synthetic data, and **Test Network** for the access
path using the deployed Gateway and Test Network Fabric. QA describes the
validation activity. It does not add an environment or a network mode.

| Milestone | Required evidence |
| --- | --- |
| Deploy the candidate to Staging for Demo | Run the affected local Demo checks and a real browser journey with the Demo provider. Build using the exact published dependencies and confirm the hosted revision. An independent BFF-only Demo patch can reach Staging on its own scope. |
| Deploy the candidate to Staging for Test Network | For affected Gateway-backed flows, run the actual UI → BFF → SDK → Gateway journey in `test`, then its Fabric lifecycle in `local-network`. Pin the published package versions and record the deployed portal revisions, Gateway image digest and selected Test Network profile. |
| Accept the deployed candidate in Test Network | Rerun the same affected lifecycle and assertions against the deployed portal and Gateway with Test Network identities and data. Verify authorized reads, expected denials and durable readback. Capture committed Fabric transaction IDs for operations that write to the ledger. |
| Promote to Production (`network`) | Require the authenticated Test Network result for the candidate being promoted. Promote the verified Gateway image by digest. For the portals, retain the verified source revision and dependency lockfiles and verify the production build and rollout. Run a production smoke check with authorized test identities. |

Report staging deployment and Test Network acceptance as separate results.
A staging rollout makes a candidate available for testing. If acceptance
fails, correct the affected local gate, deploy the revised staging candidate
and rerun its affected acceptance before production promotion. Reuse the
lifecycle and expected results across local Fabric and Test Network; use each
network's own fixtures, credentials and transaction IDs.

A Production portal can expose Demo or Test Network access when its trusted
server configuration explicitly enables it. Apply the policy of the selected
access path and isolate its identities, data stores, keys and ledger
configuration from Production. Exercising that path on a production hostname
proves only the selected path.

## Dependency and artifact boundary

This repository is a deployable service and must never be published to npm.
Changed reusable packages are released lowest-owner first. A temporary
immutable `npm pack` tarball may be installed only with `--no-save` for local
proof; no `file:`, Git, workspace or vendored dependency may be committed.

Build an immutable service image only from the exact pushed `main` commit after
all affected local gates pass. Deploy by digest and keep source, image,
deployment and authenticated live evidence separate.

## Canonical data and privacy

Reuse standards and exports from their owning shared package. Do not invent or
duplicate governed identifiers, claims, roles, sectors, terminology or test
identities. Public source, tests and documentation must not contain private
deployment topology, credentials, tenant evidence or production data.

## Reusing a local Fabric environment

The memory lane starts a fresh gateway with `NETWORK_MODE=test`. The local
Fabric lane uses `NETWORK_MODE=local-network`. The local Fabric ledger and
the gateway vault have independent lifetimes. A memory vault loses its state
when the gateway stops. Use a configured PostgreSQL vault and retain the
same Fabric volumes and key custody when testing restart and recovery.
With a device catalog configured, the PostgreSQL vault retains the protected
assignment history, attributed readings and corrections across Gateway restarts.

With an already prepared and running gateway, check the selected profile
without bootstrapping or resetting the network:

```bash
npm run local:fabric:stack -- --reuse-fabric --env-file "$LOCAL_FABRIC_PROFILE" --base-url "$LOCAL_GATEWAY_ORIGIN"
```

Use a loopback origin. This checks readiness. Portal acceptance still
requires the controller and professional journeys, authoritative readback,
and transaction evidence from the selected Fabric network.

The provisioning command with `--reset-fabric` recreates Fabric volumes.
Reserve provisioning for an isolated test stack that can be discarded.
An ordinary lifecycle uses dedicated fixtures, then disables or purges
the resources it created through their supported APIs. Keep the test host
in place for tenant and professional journeys. Test the host's own
decommissioning separately with an isolated host and its own authorization.

### Break Glass audit readback

Run the [Break Glass audit probe](../scripts/runtime-tests/local-fabric-break-glass-proof.mjs)
with a compiled Gateway and the enrolled identity for the owned local peer.
Set `NETWORK_MODE=local-network` and select the same data channel in
`LEDGER_DATA_CHANNEL_DEFAULT` and `HLF_DATA_CHANNEL_NAME`.
When restarting the local stack, wait until the orderer accepts requests as
Raft leader on that data channel. The peer can accept connections and endorse
proposals before the orderer can commit transactions.

```bash
node --env-file="$LOCAL_FABRIC_PROFILE" scripts/runtime-tests/local-fabric-break-glass-proof.mjs
```

When the profile uses the peer's Docker DNS name, run the probe from the
owned Docker network so the hostname matches the peer's TLS certificate.
Export `NETWORK_MODE` and `LEDGER_DATA_CHANNEL_DEFAULT` before starting the
container. Use a profile path relative to the repository.

```bash
docker run --rm --pull=never --network "$LOCAL_FABRIC_DOCKER_NETWORK" \
  --volume "$PWD:/workspace:ro" --workdir /workspace \
  -e NETWORK_MODE -e LEDGER_DATA_CHANNEL_DEFAULT node:26.13.0-alpine \
  node --env-file="$LOCAL_FABRIC_PROFILE" scripts/runtime-tests/local-fabric-break-glass-proof.mjs
```

The probe issues one synthetic human grant and one synthetic veterinary grant.
It reads the consent, controller notice and token authorization artifacts from
Fabric, verifies their hashes and prints the committed transaction IDs. The
probe exercises the Gateway audit writer with a local controller-notice fixture.
Portal acceptance additionally exercises the normal authenticated browser flow.

### Patient device records on local PostgreSQL

With a compiled Gateway and the private loopback PostgreSQL profile, run the
device records probe in two separate processes. It checks concurrent writes,
rollback and paged index lookup. The first process checks that a failed
transaction leaves both the clinic assignment and its notice absent. It then
commits one start notice and one end notice, including retries. It also imports
and retries a two-reading collection in each of the human and veterinary
indexes, then rejects a collection that pairs a new reading with a conflicting
identifier. The second process decrypts both notices, checks that only the
accepted readings remain under the equipment owner's index, verifies patient
isolation, and removes the probe's isolated schema.
Restart the disposable PostgreSQL instance between the commands to verify
durability across a database restart. If the container uses a dynamically
assigned host port, refresh the loopback connection profile before the read.

```bash
DEVICE_PROBE_ID=$(node -p "require('node:crypto').randomBytes(16).toString('hex')")
node --env-file="$LOCAL_POSTGRES_PROFILE" scripts/runtime-tests/local-postgres-device-records-proof.mjs write "$DEVICE_PROBE_ID"
node --env-file="$LOCAL_POSTGRES_PROFILE" scripts/runtime-tests/local-postgres-device-records-proof.mjs read "$DEVICE_PROBE_ID"
```

Run the paired registered portal device test with `DB_PROVIDER=postgres`
and the Gateway's `POSTGRES_*` connection settings to exercise the same UI,
BFF and Gateway operations on PostgreSQL. Use a disposable local database
for each care sector. The signed profile verifies device attribution, removal,
retained history, audited Break Glass and controller withdrawal. The usual
all-local run uses the memory adapter. The PostgreSQL run uses
`NETWORK_MODE=test` and the local Demo implementation for at-rest envelopes.
The signed device delivery uses the real Gateway transport. The Fabric lifecycle
has its own acceptance run.

### PDF fingerprint on local Fabric

Run the [PDF fingerprint probe](../scripts/runtime-tests/local-fabric-policy-cid-proof.mjs)
after `npm run build`, against the prepared local network with the artifact
contract installed.
The local profile supplies the enrolled Fabric identity. If the profile
names the peer using Docker DNS, run the probe inside that Docker network.

```bash
docker run --rm --pull=never --network "$LOCAL_FABRIC_DOCKER_NETWORK" \
  --volume "$PWD:/workspace:ro" --workdir /workspace node:26.15.1-alpine \
  node --env-file="$LOCAL_FABRIC_PROFILE" --import ./scripts/register-tsnode.mjs \
  scripts/runtime-tests/local-fabric-policy-cid-proof.mjs
```

Set `LOCAL_FABRIC_PROFILE` to the path within the mounted checkout. The
probe prints both transaction IDs after reading the two version records
and their respective histories back from Fabric. The record contains the SHA3-384 fingerprint and artifact
type, alongside the ledger's own audit fields. The CID serves as both the
record key and the fingerprint field that the artifact contract validates.
The logical document identifier (`DocumentReference.identifier`) stays in
the protected index. The SHA3-384 CID identifies the exact file version
(`DocumentReference.contenthash`). To link several versions of one policy,
the sender can supply the same document identifier for all of them. A PDF
sent on its own gets a generated reference and carries no version history.
An authorized search by subject and `DocumentReference?identifier=…`
returns the recorded versions from the protected index. Fabric history
reads operate on a single artifact key. They cannot group several CIDs
under a confidential document identifier.

To register a new version, send the same document identifier and the new PDF.
The identifier can refer to a policy, contract, invoice or another document.
A search by that identifier returns the latest registration first. Earlier
files remain available, and retrying one does not make it current. The index
uses its registration time for ordering. Fabric records the transaction and
the technical signing identity. Attribution to the person using the portal
requires separately linking the authenticated sender with the receipt.

This transaction writes the shared state of the selected Fabric channel.
The PDF, download link and subject identity stay in the protected index.
The incoming portal request can be a Bundle. The current SOS path writes
one ledger record per PDF.

This probe covers the ledger step. The two-Gateway portal test also needs
an authorized sender, correct index selection and private document readback.

### FHIR clinical document versions

A clinical document uses the same distinction between a document identifier
and the fingerprint of one version. Use the first Composition's
`Composition.identifier` as the stable identifier shared by the versions.
The SOS clinical import can fall back to `Composition.id` within the same
source when the logical identifier is absent. To verify the complete
clinical document, the fingerprint covers the whole submitted document
Bundle, including its referenced entries. The Gateway's protected
DocumentReference index groups these attachments by the first
Composition's identifier when no explicit document identifier was supplied.
Each version retains its submitted bytes and a SHA3-384 CID covering them.
The clinical projection separately computes a version of the Composition
claims. The local Bundle attachment test exercises readback when only a
referenced entry changes. The PDF Fabric probe covers the ledger step for
PDFs. [HL7 FHIR R4 Composition](https://www.hl7.org/fhir/R4/composition.html)

### Persistent PostgreSQL and IPFS profile

Use a prepared local Fabric profile with the local ICA, trusted OIDC and
Redis replay protection configured. Create a storage overlay once. Use the same private overlay and Docker Compose project whenever you resume
the environment. The overlay retains the database password and local
encryption key. A restarted gateway needs the same key to open existing data.

```bash
FABRIC_ENV=.env.local-fabric
STORAGE_ENV=.env.local-fabric-postgres-ipfs
STORAGE_PROJECT=sos-local-fabric-storage

node scripts/prepare-local-fabric-persistence.mjs "$FABRIC_ENV" "$STORAGE_ENV"
docker compose --env-file "$STORAGE_ENV" -p "$STORAGE_PROJECT" \\
  -f docker-compose.local-fabric-storage.yml up -d --wait

npm run build
node --env-file="$FABRIC_ENV" --env-file="$STORAGE_ENV" \\
  --import ./scripts/register-tsnode.mjs build/main.js
```

PostgreSQL holds the vault records and IPFS holds encrypted document bodies.
The local test overlay externalizes even small envelopes so the proof exercises
both stores. IPFS runs offline, with its API and HTTP gateway bound to loopback.
Use a distinct overlay, Compose project and port set for a second gateway.
The initial ports can be set with `LOCAL_FABRIC_POSTGRES_PORT`,
`LOCAL_FABRIC_IPFS_API_PORT` and `LOCAL_FABRIC_IPFS_GATEWAY_PORT`.
Use `docker compose stop` to pause the storage services and `up -d --wait` to
resume with the same volumes. Existing bucket objects stay in their original
bucket. Migrating them requires a separate verified copy and credential
migration.

The storage probe uses real PostgreSQL and IPFS and verifies decryption in a
separate process. Use the same synthetic fixture identifier for both commands:

```bash
fixture_id=$(node -p "require('node:crypto').randomBytes(16).toString('hex')")
node --env-file="$STORAGE_ENV" scripts/runtime-tests/local-fabric-storage-proof.mjs write "$fixture_id"
# Restart the gateway or the owned storage services here.
node --env-file="$STORAGE_ENV" scripts/runtime-tests/local-fabric-storage-proof.mjs read "$fixture_id"
```

The read removes its isolated synthetic fixture after comparing the decrypted
bytes. Fabric write receipts and portal lifecycle acceptance remain separate
checks.

## Promote the locally verified container

1. Pass the affected `test` checks. Build the service image locally from the
   exact pushed release commit and record the platform and local image ID.
2. Run the affected `local-network` lifecycle using that image. Gateway flows
   include their required local Fabric checks.
3. Push the same image to the configured registry without rebuilding. Record
   the registry digest and confirm a digest pull returns the tested image ID for
   the target platform.
4. Deploy that digest to `test-network`. Verify the running digest, authenticated
   behavior and authoritative persistence. Inject each environment's settings and
   secrets at deployment. If the image contents change, test the new candidate
   again locally before promoting it.

The registry distributes the artifact. For Firebase App Hosting builds from
GitHub source, record the exact source commit, dependency lockfile and managed
build revision. A managed source build is a separately built artifact.
