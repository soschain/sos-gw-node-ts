# External integration testing

Use a synthetic external system with the normal SOSChain components. Keep
local protocol proof, vendor sandbox proof and agency acceptance individually
recorded. The local fixture runs outside the Gateway and uses synthetic data.

## Emergency dispatch fixture

Run with Node.js 26.14.0. Provide an arbitrary local-only token.

```bash
NENA_FIXTURE_TOKEN=local-testing-only node scripts/testing/nena-incident-fixture.mjs
```

The command prints the loopback dereference endpoint and its random port.
Pass a local synthetic EIDO JSON file as a positional argument to exercise a
second fixture. By default the command fetches the published NENA call-transfer
example at a pinned revision. The local incident ID routes the rehearsal to the
fixture. The sample itself represents a call transfer.

Call the printed URL with `Authorization: Bearer local-testing-only`.
Read the returned URL with the same authorization and
`Accept: application/emergency.eido+json; version=1`. The two endpoints model
the retrieval direction in the NENA Incident Data API. The fixture accepts
one local token and one requested schema major. Agency authentication, TLS,
subscription and notifications belong to the agreed partner implementation.
This command never forwards requests to a dispatch agency.
[NENA Incident Data API](https://github.com/NENA911/EIDO-Conveyance-Incident-Data-API/tree/20f2994febb1cb5dd1103f9b4fa603632e1348cc) ·
[Pinned NENA example](https://github.com/NENA911/EIDO-JSON/blob/1ea5750ba2ef4ea3ec5726222e8bf571d68b1d32/Samples/Sample%20call%20transfer%20EIDO.json) ·
[EIDO conveyance standard](https://cdn.ymaws.com/www.nena.org/resource/resmgr/standards/NENA-STA-024.1.1-2025_EIDO_C.pdf).

```bash
node --test scripts/testing/nena-incident-fixture.test.mjs
```

Next, connect the Professional BFF to the local stand-in through an
incident adapter. The mock agency supplies the incident and assignment.
The real SOSChain components must verify responder identity and assignment,
match a synthetic card, authorize a scoped read and fetch it from the
configured custodian. Check denial for a second responder, an ambiguous
match, closure and withdrawal. Then test the same operation on a partner's
approved endpoint and version. Opening a Professional session from the
dispatch console and direct agency software reads require agreed
authorization and launch contracts. NENA's ICE program offers a separate
interoperability venue. Ask E-Comm and BCEHS which sandbox, launch route
and transport the pilot should use.
[NENA interoperability testing](https://www.nena.org/general/custom.asp?page=NG911_Testing) ·
[NENA Location and EIDO event](https://www.nena.org/page/NG911_ICE13).

## Clinical and veterinary integrations

| External system | Local test | Vendor proof |
| --- | --- | --- |
| Human EHR | Use SMART Health IT App Launcher with a synthetic practitioner, patient and optional encounter. Exercise OAuth, launch context and the application launch in a browser. Keep the host EHR grant and the separately authorized SOSChain index grant independent. | Register the application and repeat in Epic's sandbox and Oracle Health Millennium's code Console. Confirm embedded launch and workforce mappings with the specific pilot installation. |
| Veterinary practice | Implement a small REST and webhook fixture from the partner's documented API. Keep tenant authorization, animal/client matching, and event replay in the tests. | Request a Provet or ezyVet test tenant and credentials. Prove OAuth scopes, the exact supported records and events, duplicate handling, and authoritative readback. |
| SOSChain as an API server | Use the applicable conformance kit where the server actually implements the matching SMART/FHIR profile. | Record conformance separately from opening Professional as an app inside a vendor EHR. |

[SMART App Launcher](https://docs.smarthealthit.org/) ·
[Epic implementation resources](https://fhir.epic.com/Documentation?docid=implementing&section=common_build_resources) ·
[Oracle code Console sandbox](https://docs.oracle.com/en/industries/health/millennium-platform-apis/build-smart-on-fhir-apps/) ·
[Provet OAuth](https://developers.provetcloud.com/restapi/authentication_oauth2.html) ·
[ezyVet sandbox](https://developers.ezyvet.com/apply/commercial.html) ·
[Inferno test kits](https://dcdt30.healthit.gov/test-kits/onc-certification-g10/).

## Combined SOSChain Demo acceptance

Develop the incident fixture, workforce evidence, employee self-service and
portal features against their shared contracts. Assemble the shared
libraries, Gateways and portals in dependency order. Use the existing
cross-portal Demo runner once for the Personal and Professional journey.
Extend the existing Antifraud Controller journey to include document
attachment and authoritative employee binding. Run the separate bus
workspace browser suite only for the field-response views it covers.

| Journey | What the combined run must prove |
| --- | --- |
| Workforce evidence | A scoped controller links the synthetic identity document to the intended active employee. Verify authorized storage and readback and cross-organization denial. Signed wallet credential issuance requires its own trusted issuer and signature proof. |
| Employee self-service | An active employee opens Professional, changes the alias and reads it back through the SDK and Gateway. Reject edits to verified identity fields, an unrelated employee and a revoked device. |
| Incident views and communications | Open an assigned incident, confirm an occupant and exercise the recorded triage, care status, authorized data and message history. A local fixture supplies the external incident context. Read authorization and data come from the normal SOSChain components. |
| External protocols | Exercise each registered external interface with synthetic input and the same authorized SOSChain boundary. Record B.C., Epic, Oracle and veterinary sandbox readback separately as each partner becomes available. |

Keep changelogs with the functional branches and close the merge commits in
the owning repositories. Verify the integrated local candidate once. Publish
changed shared packages in dependency order, pin the exact versions, and
validate the hosted Demo rollout. Run the real Test Network journeys after
the online Demo, including the permitted partner sandboxes.
