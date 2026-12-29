# BFF integration profile

SOS GW implements a gateway profile; it is not the owner of a product portal's
navigation or branding. Integrators should use the neutral portal contracts in
this repository's `docs/101-PORTAL_BFF_CONTRACT.md`, the standalone
administration reference in `docs/HOST_AND_TENANT_ADMINISTRATION.md`, and the
execution guide in `docs/BFF_NODE_RUNTIME.md`.

The `101` documents are beginner entry points. There is no `102` gateway or
SDK layer: SOS GW documentation owns the BFF composition and supported wire
operations, SDK core owns runtime-neutral APIs, Node owns server execution and
the standalone product repository owns its deployed administration routes.

Use this repository's generated OpenAPI as the endpoint inventory. This page
does not duplicate it. A portal must advertise only the capability families
that its deployed GW profile and BFF actually implement.

## Structured input

The Gateway preserves canonical identifiers and accepts validated claims from
the authorized integration path. A missing presentation label does not change
an identifier or grant access.

## Authorization

Routes and selected screens are presentation. Host controller, tenant
controller, workforce and personal authority always comes from verified
credentials, wallet/DCR state and narrow backend capabilities. Editing a URL
must never change the effective actor, tenant, sector or subject scope.

## Organization permission recipients

Use the exact domain and sector lookup in the generated OpenAPI. Call it only
on configured data-space gateways. An email address is reduced to its domain
by the BFF. A lookup returns one public recipient or a null match. The result
has no patient data and does not grant access.

The Gateway checks the organization's active registration, signature and
current issuer authority, and the active organization and sector binding on
Fabric. A hosted DID can match a different website only when the independent
organization credential signs that website. Host-signed governance credentials
use the registered host signing keys. ICA credentials use pinned issuer keys
and the issuer's current status service. Both paths use the existing JWS
verifier, including ML-DSA keys where issued.

On explicit selection the BFF repeats lookup before persisting a related
organization through the selected subject's protected Gateway session.
