# Portable credential signature migration

The project target is to have provider-issued personal, professional and
veterinary credentials in use before **March 15, 2027**. Chrome announced
that its default trust change on that date applies to HTTPS certificate
chains containing an ECDSA P-256 CA key. The December 2 NSA advisory urges
an accelerated transition for US National Security Systems and describes
disclosures about some cryptographic systems. The public notices give no
general break finding for P-256 credential signatures, P-384 or Ed25519.
Track browser TLS, private Fabric and ICA certificate chains, and credential
signing keys as distinct migration work. Hybrid TLS key agreement has its
own deployment and does not supply a credential signature.
[Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
· [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## Profiles to verify

| Profile | Signature and transport | Verification |
| --- | --- | --- |
| SHC compatibility | ES256 compact JWS on the front. The proposed card profile requires a detached ML-DSA proof over the exact decompressed payload on the reverse. | An SHC reader checks the front under the SMART Health Cards rules. The card verifier checks both signatures and trusts the issuers for their respective purposes. |
| Post-quantum Card (PQC) | COSE Sign1 with ML-DSA, followed by zlib, Base45 and numbered alphanumeric QR parts. Two parts can go on opposite portrait faces or on individual labels. The wallet carries the entire signed object. | Assemble the complete set and verify the signature with a trusted key before reading the credential. Provider acceptance also checks issuer authority, validity and applicable status. State the freshness of cached offline status. |
| Other credential exports | Choose an explicit, interoperable profile for ES384, Ed25519, ML-DSA-44 or ML-DSA-65. Maintain distinct signing policies for OpenID wallet, compact Gaia-X JWS, and JSON credential proofs. | Check the applicable issuer and holder algorithm requirements and external wallet or verifier acceptance. Track experiments separately from profile conformance. |

The current SMART Health Cards wire profile requires ES256. The PQC reader
reassembles the numbered Base45 parts, decompresses the COSE bytes, and
verifies the ML-DSA signature with a pretrusted key selected by its protected
key identifier. Numbering provides order and completeness. The signature
authenticates the assembled credential. A manual card-number or DID
lookup must enforce access and verify retrieved evidence. Neither a
portable card nor a verified relationship grants data access on its own.
[SMART Health Cards signing](https://spec.smarthealth.cards/#health-cards-are-compact)
· [RFC 7797](https://www.rfc-editor.org/rfc/rfc7797.html)
· [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)

## Credential subject formats

**Post-quantum Card (PQC)** is the internal name for the card format. It
adapts the SMART Health Cards compact, compressed credential and QR delivery
model to a signed binary envelope for both health and non-health credentials.
Use a versioned credential profile to define the format in
`credentialSubject`. The signature covers the profile identifier, subject
identifier and payload so that a verifier can select the corresponding schema
and issuer policy. [SMART Health Cards Framework](https://spec.smarthealth.cards/)

| Subject payload | Applications |
| --- | --- |
| FHIR R4 Bundle | Health and vaccination evidence, or an identity or professional role projection with applicable FHIR semantics. |
| JSON:API document | Antifraud and other sector credentials, using the existing claims-first primary-document pattern with `data[]` and `resource.meta.claims` at the domain boundary. |

Define each credential's claims and validation in its owning domain. For a
JSON:API profile, validate the document structure and its domain schema under
the declared version. Non-health claims can use their own vocabulary and
verification rules. [JSON:API specification](https://jsonapi.org/format/)

The gateway and owning issuer enforce authoritative readback, issuance
eligibility, signing-key custody and authorization, key discovery, rotation
and status. The personal portal collects optional disclosure before
issuance. The professional portal displays and prints the authorized
assignment or clinical evidence. Shared SDKs handle the wire format,
verification and print planning. The veterinary FHIR R4 projection keeps the
animal DID as the signed credential subject. The optional `RelatedPerson`
uses the owner or keeper DID and the attested relationship, with no human
name, birth date or contact details.

## Identity and index providers

For individual, professional and animal identity cards, bind the subject's
card DID and authoritative index-provider identifier to the signed credential.
The professional profile also carries the authorized role and organization.
If the animal card includes an owner, keeper or other responsible
representative, bind their DID, relationship and index-provider identifier
separately. The animal's index provider and the representative's provider
may differ. Verify each provider's identity and scope independently of the
credential issuer. Use the relationship and minimal routing identifiers
when the disclosure is authorized.

The proposed animal identity can include species, breed, birth year,
registered and common names, and optional microchip. Add measured weight
with its unit and measurement date, coat colour and eye colour where the
profile supports them. Keep the full registered name from the authoritative
record as one value, including all its name parts, and keep the common
name separately. Preserve the registered name in its original script.
If another script is needed for lookup or travel, carry the transliteration
as a separate field associated with the original name, including the target
script and the scheme or asserting source when available. Store the optional
ISO 11784/11785 microchip identifier as a 15-digit string.

## Base45 transport and label measurements

The EU Digital COVID Certificate used zlib and Base45 over its signed COSE
object, with the context prefix `HC1:`. The PQC prototype uses the same
transport order and QR alphanumeric mode. Its own prefix carries the part
index and total. The first two parts are `PQC1/2:` and `PQC2/2:`, and a
three-part card uses `PQC1/3:` through `PQC3/3:`. These prefixes define an
application profile inspired by numbered SHC chunks. The COSE structure and
ML-DSA signature use RFC 9052 and RFC 9964. [EU HCERT transport](https://github.com/ehn-dcc-development/eu-dcc-hcert-spec/blob/main/hcert_spec.md#42-barcode) · [Base45](https://www.rfc-editor.org/rfc/rfc9285.html) · [COSE](https://www.rfc-editor.org/rfc/rfc9052.html) · [ML-DSA](https://www.rfc-editor.org/rfc/rfc9964.html)

### Physical width at 300 dpi

A V29 symbol has 133 modules per side. The four-module quiet zone adds
eight, for 141 modules across. At exactly 0.400 mm per module the result
is 56.40 mm with the quiet zone when the vector PDF prints at actual size.
At a true 300 dpi, 0.400 mm spans 4.72 dots, so preserving that footprint can
produce modules of four and five dots. A uniform grid with every module at
least 0.400 mm uses five dots per module, or 0.4233 mm. That layout gives
59.69 mm for V29, or 60.69 mm of printable width with a separate 0.50 mm
alignment allowance on each edge. At 600 dpi, ten dots give the same physical
dimensions. The scaling choice belongs to the print layout and driver.

| Version | Width with quiet zone at 5 dots and 300 dpi | Required usable width with alignment margins |
| --- | --- | --- |
| V27 | 56.30 mm | 57.30 mm |
| V28 | 58.00 mm | 59.00 mm |
| V29 | 59.69 mm | 60.69 mm |

Error correction changes capacity at the same QR version. The widths above
apply to both L and M. [DENSO WAVE module counts](https://www.qrcode.com/en/about/versionPage/versionPage21_30.html) · [Printer dot sizing](https://www.qrcode.com/en/howto/cell.html)

The adult Td demonstration uses two V27-L symbols at 56.30 mm per symbol
including the quiet zone. The 57.30 mm width including alignment allowance
fits geometrically within 58 mm of **printable** width. Both pages of the
example PDF decoded and their ML-DSA-44 signature verified after rasterization
at 300 dpi. Physical thermal printing and scanning are separate acceptance
checks. The standalone Node CLI accepts PNG, SVG and PDF, returns the verified
JSON:API flat claims, and can export the supported vaccination to FHIR R4 using
FHIR Data Utils. Its Spanish and English HTML previews show translated names,
dates, status, lot, terminology code and the signed claims dialog.
[Signed vaccination PDF](https://github.com/antifraudservices/antifraud-data-utils-ts/blob/2641a9fc5ee4532bdde47135a84b9067ef7aced8/tools/pqc-card-cli/test/vaccination.pdf) · [CLI and reproduction instructions](https://github.com/antifraudservices/antifraud-data-utils-ts/tree/2641a9fc5ee4532bdde47135a84b9067ef7aced8/tools/pqc-card-cli) · [Bilingual website source](https://github.com/soschain/soschain-info/tree/a111d6ae772042beac54254bff7e6ec473bb40c2/docs)

### Patient DID after a provider change

PQC verification establishes the origin and integrity of the signed document.
Import also requires proof that its signed Patient identifier belongs to the
selected individual. Resolve a FHIR vaccination's Patient reference within the
signed Bundle before comparing the Patient identifier. In JSON:API, resolve the
document-local reference to the signed Patient object. The vaccination date is
distinct from the issuer's attested credential issuance time.
[FHIR R4 Bundle references](https://hl7.org/fhir/R4/bundle.html#references)

If the signed DID differs from the selected card's current DID, show the
signed credential and explain the mismatch. Keep the original DID intact.
Before enabling an explicitly confirmed historical import, verify that the
credential carries a reliable signed issuance time and that authorized index
history binds the old and current DIDs through a continuous replacement chain
for the same individual. Check that the old DID was valid at issuance. The
confirmation should disclose the old and current identifiers and the migration
evidence. Insufficient, contradictory or unavailable history leaves the
credential readable and the import unavailable.

The ledger has a provider-rotation history for **legal organization** sector
bindings. Patient-card DID replacement still needs its own authoritative
history, read authorization and positive and negative tests. A phone lookup
can help locate a current card. A phone, card number or user confirmation
alone provides insufficient evidence of continuity. Whether a card number is
retained across providers remains an explicit migration contract question.

### JSON:API documents with flat attributes

The JSON:API specimens use a `credentialSubject.data` array. Each object
has a contextual `type`, a document-local `id` and flat claims in
`attributes`. The vaccination documents contain Patient `resource:0`,
Organization `resource:1` and Immunization `resource:2`. The immunization
keeps the patient and performer references, administration date, status,
lot and coded vaccine. The synthetic animal identity keeps both name
scripts, the common name, year, microchip, species, breed, coat and eye
colour, weight, and the related person's DID.

Reverse-DNS vaccine aliases belong to this profile. The rabies example
expands `no.whocc.atcvet` to `http://www.whocc.no/atcvet`. The tetanus
example expands `org.hl7.fhir.sid.cvx` to `http://hl7.org/fhir/sid/cvx`
and uses code 113 for adult Td. [JSON:API attributes](https://jsonapi.org/format/#document-resource-object-attributes) · [CDC CVX code table](https://www2.cdc.gov/vaccines/iis/iisstandards/vaccines.asp?rpt=cvx)

| Synthetic document | Minified JSON | zlib of JSON alone | Verified on 60 mm L | Verified on 58 mm M | Verified on 55 mm M |
| --- | ---: | ---: | --- | --- | --- |
| Animal identity | 665 B | 369 B | 2 × V28-L | 3 × V26-M | 4 × V22-M |
| Rabies vaccination | 566 B | 284 B | 2 × V28-L | 3 × V25-M | 3 × V25-M |
| Td vaccination | 566 B | 273 B | 2 × V27-L | 3 × V25-M | 3 × V25-M |

The encoder signs the original JSON in COSE and then compresses the
complete envelope. The zlib-of-JSON column measures the document alone
for comparison. It excludes the signature and COSE overhead. The label
budget is applied to the final Base45 characters and prefixes. Two
V27-L symbols hold at most 2,833 bytes of zlib-compressed COSE with the
two seven-character prefixes. Two V28-L symbols hold 2,954 bytes
under the same framing. In 48
local signing trials per specimen with 16-byte key identifiers, all
three fitted into two symbols on 60 mm L. On 58 mm L, the animal identity
required three parts in every trial. Rabies and Td fitted in two in 27
and 47 trials respectively. Recompute the part count for each issuance.

Reproduce each specimen using the JSON:API option in the PDF demo.

```bash
node scripts/demo-cose-base45-card.mjs <built-codec> issue test-results/pqc-jsonapi L 60 jsonapi animal-identity
node scripts/demo-cose-base45-card.mjs <built-codec> issue test-results/pqc-jsonapi L 60 jsonapi rabies
node scripts/demo-cose-base45-card.mjs <built-codec> issue test-results/pqc-jsonapi L 60 jsonapi tetanus
```

### Earlier FHIR representations using the same transport

The synthetic veterinary example signs 547 JSON bytes containing a FHIR R4
Bundle with a Patient DID, vaccination code, date, status and lot. The
encoder chooses the part count from the actual Base45 length. The test
rasterized the exported PDFs at 300 dpi and decoded and verified every
part in reverse order. Each symbol has a four-module quiet zone and uses
five dots per module (0.423 mm). Measurements preserve at least 0.5 mm
outside the quiet zone on each side for alignment.

| Usable label width | Signed payload | Error correction | Parts | Symbol width including quiet zone |
| --- | --- | --- | --- | --- |
| 58 mm | Compact CBOR claims | L | 2 × V27 | 56.30 mm |
| 60 mm | FHIR in JSON | L | 2 × V28 | 58.00 mm |
| 58 mm | FHIR in JSON | L | 3 × V22 | 47.84 mm |
| 58 mm | FHIR in JSON | M | 3 × V25 | 52.92 mm |
| 55 mm | FHIR in JSON | L | 3 × V22 | 47.84 mm |

The compact example signs 422 bytes. It uses the CWT issuer and subject
claim labels, a profile-defined `fhirBundle` claim and a 16-byte issuer key
identifier derived from the demo key. The patient DID is carried once in
the signed subject claim. The projection restores it on the Patient
resource referenced as `resource:0`. The complete source document and
the recovered FHIR projection compare equal. This uses the same QR
transport as the JSON case. [CWT claims](https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1)

These results are digital PDF raster tests. Physical adhesive stock,
printer feed, phone-camera scan performance and provider issuance still
need acceptance. Keep label limits explicit so longer credentials can
use further numbered symbols. Reject missing, mixed or modified parts
before accepting a card.

Build the codec in `antifraud-data-utils-ts` with `npm test`. From VetChain
Professional, run the demonstration with Node 26 and Poppler's
`pdftoppm` installed. The output contains the label PDF and a JSON vector
with the source document, numbered parts and demo verification key.

```bash
node scripts/demo-cose-base45-card.mjs <built-codec> issue test-results/pqc-cose-base45 L 60
node scripts/demo-cose-base45-card.mjs <built-codec> scan test-results/pqc-cose-base45/pqc-base45-60mm-l.json
node scripts/demo-cose-base45-card.mjs <built-codec> issue test-results/pqc-cose-base45 L 58 cwt
node scripts/demo-cose-base45-card.mjs <built-codec> scan test-results/pqc-cose-base45/pqc-base45-58mm-l-compact.json
```

## Earlier transport sizing comparisons

SMART Health Cards carry a compact JWS. The payload is raw-DEFLATE
compressed and base64url-encoded. The resulting JWS text is mapped to
two decimal digits per character by subtracting 45 from each ASCII value.
The QR uses numeric mode for that digit sequence. The proposed binary
COSE profile writes the compressed payload and the signature as raw bytes
in QR byte mode. Under the tested framing, two V29-L codes with ML-DSA-44
hold 756 compressed payload bytes in binary COSE or 392 bytes with compact
JWS and SHC-style numeric part encoding. Those profile-specific payload
limits account for the space used by the headers, signature and fragment
framing.
[SMART Health Cards QR encoding](https://spec.smarthealth.cards/#health-cards-as-qr-codes)

The synthetic measurement used tagged binary `COSE_Sign1`, a protected
32-byte key identifier, raw DEFLATE credential bytes and 15 bytes of framing
per part. With ML-DSA-44 at correction level M, the animal-only fixture
uses 468 compressed bytes and two V32-M codes. Adding the owner link
uses 600 bytes and two V33-M codes. Adding the microchip uses 626 bytes
and still fits two V33-M codes. The **747-byte compressed credential budget**
fits two V33-M codes with this framing, regardless of which subject schema
produced the bytes. Count signed profile metadata and added fields in the
actual compressed output. For clinical or other adhesive labels, each
symbol occupies 53.2 mm at 300 dpi and four dots per module, including the
quiet zone. That demo uses 0.339 mm modules. At a 0.4 mm module target the
ideal width is 62.8 mm. At 300 dpi, five whole dots per module give 0.423 mm
and a 66.5 mm symbol. Allow printer margins beyond the quiet zone. A 55 mm
label cannot meet the 0.4 mm target with V33. A wider label with at least
70 mm of usable print width is a trial candidate. The equivalent
626-byte ML-DSA-65 identity needs two V38-M codes. The expanded animal
fields and JSON:API specimens still need their own measurements.
Print trials require the final physical stock, print width, resolution
and supported phone cameras. [QR version capacities](https://www.qrcode.com/en/about/versionPage/versionPage31_40.html)
· [DENSO WAVE module sizing](https://www.qrcode.com/en/howto/cell.html)

## International Health Booklet

The booklet brings signed records together in a digital wallet or an illustrated
clinical-history PDF. An individual consultation can issue an independent
portable credential for an immunization, a prescription copy, an implanted
device, an allergy or a vital-sign observation. The proposed print layout
places one numbered Base45 QR per label or portrait face, with additional
labels when the credential exceeds the selected pair's capacity.
The current SMART Health Cards compatibility example uses an ES256 front.
Ed25519 is a size-conscious classical option for a separate transition profile
with a required ML-DSA proof, subject to verifier acceptance.

Care workflows can record blood pressure and temperature with time, units and
source, including in home and residential settings. Emergency workflows can
present a minimal set of authorized alerts such as allergies and implants.
The portable artifact does not grant clinical record access. Prescription
copies preserve the official prescribing and dispensing workflow, including
Mi Salud@UE where applicable. Population-level reporting is a separate
authorized, aggregate workflow.
[Spain's Ministry of Health on ePrescription](https://www.sanidad.gob.es/areas/saludDigital/recetaElectronicaUE/home.htm)

Proposed checkpoints for the March target:

1. By January 31, 2027, review issuer and TLS certificate inventories,
   freeze the portable profile and optional disclosures, and agree on
   key discovery, rotation and status behavior.
2. By February 28, verify issue, print, scan and wallet import through the
   authorized provider journeys in the affected local and Test Network gates.
   Record cross-card mix rejection, altered payload rejection, status failure
   and manual lookup. Test actual portrait cards and adhesive labels.
3. By March 12, verify approved production promotion and use, capture the
   demonstration, and prepare the Foundation's SMART Health Cards submission
   with synthetic vectors, reproducible sizing, print scan results and the
   SHC compatibility matrix.

The sizing samples establish QR capacity. The COSE issuer profile, printed
binary QR scanning and the provider-issued card flows with both signatures
still require end-to-end evidence before the rollout target can be called met.
