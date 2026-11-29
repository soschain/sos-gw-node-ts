# Identifier-free public-health statistics

See [secondary use of clinical codes for surveillance](PUBLIC_HEALTH_STATISTICS_SECONDARY_USE.md)
for jurisdiction examples, the authority to use source data and storage.

Personal and Professional display this feature as **SOSChain Statistic
Reports**. The statistics help spot outbreaks, follow epidemics and pandemics,
and plan care. Self-reports and professionally verified reports are counted
separately. Verification comes from the source record, so a cardholder can
also submit eligible evidence already verified by a professional.

**SOSChain Digital Twins** is the planned research offering from Fundación
UNID, a nonprofit foundation working to improve health. The card determines
whether the human or animal study is offered. Each study asks the card's
controller to choose whether to contribute selected data under a study code.

This product-neutral capability is shared by human-health, animal-health and
emergency clients. It uses the existing Communication ingestion route.
Animal statistics on a deployed network use the existing `artifact-sc`
contract. Human statistics use the configured off-chain collection.

The client does not select the ledger shape. The trusted provider context
does: an `animal-*` sector contributes `animal` statistics and a `health-*`
sector contributes `human` statistics. A mixed sector requires an
authoritative server-side subject-kind decision. No subject identifier is used
as statistical data or serialized to the ledger.

Three statistical contribution paths are supported:

1. During professional certification, the attached Bundle may contain
   `registerResearchMetadata: true`. The gateway treats it only as intent and
   independently verifies the professional creator binding, exact attestation,
   final status, canonical code and attachment. It checks the subject's
   current opposition before writing the event.
2. An authenticated individual may later submit a claims-first Parameters
   operation at `PublicHealthStatistic/$report` with
   `Parameters.reportKind = clinical-record`, `Parameters.resourceType` and
   `Parameters.resourceId`. The gateway reopens that subject-scoped private
   record and rejects self-created or unverified professional evidence.
3. An authenticated individual may submit
   `Parameters.reportKind = self-report` with a canonical code, section and
   date, for example a symptom report. This path does not require or create a
   private clinical record.

Each accepted event receives a fresh random UUID. The statistical record contains
only that UUID, human/animal kind, section, canonical coding, jurisdiction,
coarse date and optional coarse demographics. It contains no source record id,
source hash, signature or stable pseudonym, and provides no key for joining
events to a clinical history. Assess indirect identification risk before
releasing statistics, especially for rare codes and small groups. The
trusted gateway sector and jurisdiction determine the research channel. No patient,
animal, subject, professional, clinic or organization identifier is serialized.

## Network storage by sector

Animal events write to the Fabric research channel selected from the
trusted sector and jurisdiction. A human event writes to the off-chain
collection selected by `PUBLIC_HEALTH_STATISTICS_HUMAN_COLLECTION`. The
collection name is qualified by the Gateway's storage layout. Configure
this only on the deployment operating the human dataset. Requests cannot
choose the collection or the operator.

A network Gateway without that collection cannot acknowledge a human
statistic. Human statistics never fall back to Fabric. The animal ledger
contract also rejects human payloads at the adapter boundary. This rule
covers anonymous statistics and preserves the separate clinical evidence
and ResearchStudy contracts. Fundación UNID is the intended initial
operator for the human collection.

## Demo regional collection

The Demo Gateway (`NETWORK_MODE=test`) acknowledges an approved contribution
only when the configured vault has accepted it. It returns no Fabric
transaction ID. The same contribution policy applies to Demo and Fabric.

The collection separates professional clinical statistics from user reports
and groups each by a zone derived from the trusted jurisdiction. The
defaults are `na` for CA/US/MX, `eu` for EU members and `global` otherwise.
The Demo host can assign additional zones with
`PUBLIC_HEALTH_STATISTICS_COUNTRY_ZONES_JSON`, for example
`{"AU":"apac","NZ":"apac","JP":"apac"}`. These are service coverage
assignments, and do not change any Fabric channel or give a caller access.

The server can aggregate a selected zone by human/animal kind, dated code
and optional NCBI species. Sources that do not supply an approved taxonomy
retain an unspecified species. A service label such as Pet describes the
reporting programme; taxonomy alone does not prove that an animal belongs
to that programme. A local gateway uses its memory vault. The lifetime of
an online Demo collection depends on the configured storage provider.

This server-side collection supports the Gateway Demo runtime. A portal
or host-facing statistics feed requires a separate authorized read surface.
It also needs policy for sharing small counts before allowing wider access.

These public statistics are separate from all three other planes: private
tenant spreadsheet imports, private tenant Digital Twin datasets, and an
individual's later consent to create a Digital Twin from clinical history.
They are also independent from SHC issuance and from the separate anchoring of
a clinical record hash or signature. A failure during the optional
certification-time registration returns a warning without rolling back the
private clinical write. A later explicit report fails if its selected
storage does not accept it.

## Document evidence and secondary-use authority

The source document and its exact content identifier are evidence in the
protected clinical index. The statistics flow builds eligible coded events
from the individual resources and tracks their delivery separately. Keep
the document identifier, document and resource fingerprints, attachments
and clinical actor identities out of the shared statistical event.

Demo statistical collection receipts confirm a write to the configured
collection. On Test Network, animal statistical registration requires
Fabric acceptance. Human statistical registration uses the configured
off-chain collection. The certification path checks the subject's Consent
rules for a current `deny` with purpose `PUBHLTH`, action
`PublicHealthStatistic/$report` and the index provider DID or `*` as
recipient. The Gateway retains the private clinical write and reports a
separate informational OperationOutcome issue, using `suppressed` for
withheld events, `informational` for accepted events and `processing`
when a contribution cannot be confirmed. Before routinely contributing,
the operator needs authority to process the source data. [Secondary-use authority for
surveillance](PUBLIC_HEALTH_STATISTICS_SECONDARY_USE.md#cuándo-basta-con-respetar-la-oposición)

The separate individual-directed Digital Twin contract lets the person choose
the target `ResearchStudy`. The private alias registry is keyed by the
operational subject plus the exact research-use reference, so two studies
receive different random `urn:uuid` subjects and cannot correlate them through
the gateway identifier. Each study decision can be enabled or disabled
independently. The private index retains the chosen study reference, its twin
UUID and the last successful sharing time; public `ResearchSubject` results
carry the matching standard `study` reference.

Before deidentification and projection, the gateway verifies the origin and
professional provenance of genuine clinical records. The receiving study
therefore gets an assurance established before projection even though the
resulting twin cannot expose the source needed to repeat that verification.
The chosen study may also receive direct individual reports, but neither path
creates public statistical events. The public-statistics builders do not
create, update or index these study-specific twins. Discovery of external
studies and the cross-organization transfer UI remain separate portal work.
