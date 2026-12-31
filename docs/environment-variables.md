# Environment variables

Use the template for the intended environment. Copy it to an ignored
`.env*` file or set the values through the deployment platform. The templates
show safe example values. The code defines defaults and validates required
settings for the enabled providers.

| Profile | Template | Purpose |
| --- | --- | --- |
| Local test | [env.test.example](../env.test.example) | Automated tests and local provider checks |
| Local Demo | [env.demo.example](../env.demo.example) | Demo with synthetic data |
| Local network | [env.local-network.example](../env.local-network.example) | Local container and network validation |
| Test Network | [env.staging.example](../env.staging.example) | Staging rollout with configured external providers |

Use [the configuration guide](getting-started.md#local-test-profile) to start
locally and [the deployment guide](security-and-deployment.md#deployment) to
prepare an enrolled host. Operator-specific deployments supply private values
through the approved platform. Store credentials in its secret store.

## Environment and physical storage

| Setting | Meaning and default |
| --- | --- |
| `NODE_ENV` | Node runtime environment. In the legacy storage layout, the exact value `production` selects the `prod_` section prefix and all other values select `test_`. |
| `DEPLOYMENT_ENV` | Explicit deployment environment for scoped storage. The storage layout accepts `dev`, `staging` and `prod`. |
| `NETWORK_MODE` | Selects the network profile used by the Gateway and ledger. Scoped storage requires an explicit `test`, `test-network` or `network` value. |
| `SECURITY_MODE` | Selects the transport and verification profile, independently of collection names and database selection. See [verification profiles](security-and-deployment.md#verification-profiles). |
| `STORAGE_LAYOUT` | Defaults to `legacy-v1`, which preserves historical physical collection names and section prefixes. Choose `scoped-v2` for explicitly scoped physical paths. |
| `HOST_STORAGE_SCOPE` | Stable host slug required by `scoped-v2`. Together with the environment and network, it forms the prefix `<environment>_<network>_<host-scope>`. The host collection becomes `<prefix>__host` and section IDs use `<prefix>_<section>`. |
| `HOST_LEGACY_PHYSICAL_COLLECTION` | Optional exact name of the existing physical host collection for a migration. This pin does not derive a name from legal organization metadata. |
| `DB_PROVIDER` | Selects the vault persistence adapter. The Firestore setting applies the Firebase project and database selection below. |
| `STORAGE_PROVIDER` | Selects the provider used for confidential blobs. Configure the chosen provider’s storage account or bucket independently of the vault database. |
| `FIREBASE_PROJECT_ID` | Primary Firebase Admin/data project. When empty, initialization checks `FIRESTORE_PROJECT_ID`, then `GOOGLE_CLOUD_PROJECT`, then `GCLOUD_PROJECT`. |
| `FIRESTORE_DATABASE_ID` | An optional name of an existing Firestore database **inside** the selected project. Unset or blank uses `(default)`. The setting selects where to open collections and has no effect on their names. |
| `FIREBASE_ADDITIONAL_AUTH_PROJECT_IDS` | Additional accepted Firebase Auth audiences. This does not select a vault, Firestore database, or blob bucket. |
| `REPLAY_PROTECTION_PROVIDER` and `REPLAY_FIRESTORE_COLLECTION` | When Firestore is selected for replay, the collection is in the same selected database. The default collection name is the physical host collection followed by `_replay`. |

For an existing deployment, verify the project, database and physical
collection layout separately before changing any of them. Selecting a
different database or prefix changes which records are visible to the host.
The selector opens an existing database; it performs no data migration or
provisioning. Use the runtime identity to check its permissions on the chosen
database. See [layout resolution](../src/config/storage-layout.ts),
[section naming](../src/utils/section-env.ts) and
[Firestore initialization](../src/utils/firebase.ts).

Use the same host slug across environments of the same host and a distinct
slug for each distinct host. For example, `HOST_STORAGE_SCOPE=example-host`
yields `staging_test-network_example-host__host` with
`DEPLOYMENT_ENV=staging` and `NETWORK_MODE=test-network`, and
`prod_network_example-host__host` with `DEPLOYMENT_ENV=prod` and
`NETWORK_MODE=network`. Local Demo can use `dev` and `test`, yielding
`dev_test_example-host__host` when `scoped-v2` is selected.
Choose the slug independently of the database name, image version, and
specific features being tested.

## Optional runtime providers and verification

| Settings | Role |
| --- | --- |
| `QUEUE_PROVIDER`, `GCP_PUBSUB_PROJECT_ID`, `GCP_PUBSUB_TOPIC`, `GCP_PUBSUB_SUBSCRIPTION`, `GCP_PUBSUB_JOB_BUCKET` | Select the asynchronous queue and its project, topic, subscription and payload bucket for the Pub/Sub provider. |
| `ASYNC_RESPONSE_STORE_PROVIDER`, `ASYNC_RESPONSE_FIRESTORE_COLLECTION` | Select the response store and its Firestore collection. The Firestore default collection is `gw_async_responses` when no explicit collection is set in the runtime. |
| `LEDGER_ENABLED`, `LEDGER_MSP_ID`, `HLF_CONNECTION_PEER` | Select ledger use and identify the Fabric client membership and peer connection. |
| `LEDGER_GENESIS_VERIFICATION`, `LEDGER_CHANNEL_GENESIS_SHA256` | Configure Fabric channel binding and its expected genesis fingerprints. |
| `LEDGER_GLOBAL_CHANNEL`, `LEDGER_DATA_CHANNEL_DEFAULT`, `LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT` | Configure the ledger channels used for global, data and organization identity operations. |
| `LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON` | Optional server-owned country-to-zone map from the approved regional identity profile. With the map enabled, tenant organization operations require the verified jurisdiction and use its configured zone. |
| `SUBJECT_IDENTIFIER_LEDGER_ENABLED`, `LEDGER_SUBJECT_IDENTIFIER_CHAINCODE` | Switch and chaincode for the ledger-backed subject identifier capability. |
| `AUTH_TOKEN_VERIFIER`, `OIDC_TRUSTED_PROVIDERS_JSON` | Select the token verifier and its allowed issuer and audience configuration. |
| `SUBJECT_INDEX_PROVIDER_DID`, `SUBJECT_INDEX_MATCH_PROFILES_JSON`, `SUBJECT_INDEX_ICA_LOOKUP_URL` | Configure the registered provider identity and chart-match authorization policy, including the trusted organization evidence endpoint. |
| `NODE_EXTRA_CA_CERTS` | Node.js certificate bundle supplied by the deployment for additional trusted roots. |
| `KMS_PROVIDER`, `KMS_KEY_ID`, `KMS_RUNTIME_KEK_ID`, `KMS_RUNTIME_KEK_CIPHERTEXT` | Configure the root provider and encrypted runtime key for the host. See [key custody](security-and-deployment.md#key-custody). |

See [durable jobs](security-and-deployment.md#durable-pubsub-jobs),
[credential verification](security-and-deployment.md#ica-issuer-trust-and-credential-status)
and [tenant verifier settings](security-and-deployment.md#tenant-verifier-and-gxdch)
for provider-specific constraints.

## Compatibility settings

Use the preferred setting for new SOS Gateway deployments. Check the
effective configuration of each existing deployment before removing a
fallback or switching a storage layout.

| Preferred setting | Compatibility setting | Effective behavior |
| --- | --- | --- |
| `SUBJECT_INDEX_PROVIDER_DID` | `VET_INDEX_PROVIDER_DID` | Subject lookup selects a single provider DID for the deployment. The resolver uses the preferred key first and falls back to the historical veterinary name. Each human or animal provider deployment configures its own value. |
| `LEDGER_MSP_ID` | `HLF_MSP_ID_ORG1`, `HLF_MSP_ID_HOST1`, `LEDGER_FABRIC_MSP_ID` | Each consumer first looks up the enrolled ledger MSP ID. The subject identity and device paths use the `ORG1` fallback. Host and professional assignment paths use `HOST1`. The Fabric adapter and clearing-house verifier use `LEDGER_FABRIC_MSP_ID`. Inventory each owning deployment before unifying these values. |
| `LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT` | `LEDGER_IDENTITY_CHANNEL_DEFAULT` | Server configuration uses the historical identity channel setting as fallback for the organization identity channel. |
| `LEDGER_DATA_CHANNEL_DEFAULT` | `HLF_DATA_CHANNEL_NAME`, `HLF_CHANNEL_NAME` | Consent channel selection checks the two historical keys in this order after the preferred default. |
| `KMS_PROVIDER` | `ENVELOPE_PROVIDER` | Gateway configuration selects the envelope provider with the preferred key first. The historical selector supplies a fallback. |
| `PORT` | `HOST_INTERNAL_PORT` | The listener uses the preferred port first and the host's internal port as a fallback. Keep any separate host endpoint configuration consistent with the deployment. |
| `FIREBASE_PROJECT_ID` | `FIRESTORE_PROJECT_ID` | Firebase data initialization uses the preferred project ID first. If neither key is set, the cloud project environment and then Firebase Admin defaults apply. |
| `GW_REQUEST_BODY_LIMIT` | `REQUEST_BODY_LIMIT` | Request parsing uses the preferred value first, then the compatibility value. If both are unset, the limit defaults to 25 MB. |
| `STORAGE_LAYOUT=scoped-v2` for newly scoped hosts | `STORAGE_LAYOUT=legacy-v1` | The default remains `legacy-v1`. Its preservation of historical physical paths is a storage migration concern. A live host needs record and index readback under the intended paths before any switch. |

For a compatibility key migration, compare the effective non-secret settings
and secret references in the deployment source, set the preferred key to
the current effective value, and validate the same operation before removing
the old key. Coordinate changes to other teams' deployments with their owners.

## Optional features and reserved configuration

| Settings | Status and purpose |
| --- | --- |
| `PROFESSIONAL_WALLET_AUTHORIZATION_PROVIDER_PATH` | Optional path to an approved module for authorization-code issuance of professional credentials to a wallet. This is the credential issuer's provider configuration. See [professional credentials and wallet issuance](ORGANIZATION_CREDENTIAL_AUDIT.md). |
| `PUBLIC_HEALTH_STATISTICS_COUNTRY_ZONES_JSON`, `PUBLIC_HEALTH_STATISTICS_HUMAN_COLLECTION` | Optional reporting configuration. Country zones group approved statistical contributions for aggregation. The collection setting selects the human statistics collection where the feature is configured. See [public health statistics](PUBLIC_HEALTH_STATISTICS.md#demo-regional-collection). |
| `RESEARCH_STORE_ENABLED`, `RESEARCH_STORE_INDEX_PREFIX`, `RESEARCH_STORE_DEFAULT_LOCALE` and other `RESEARCH_STORE_*` settings | Reserved configuration for a separate research store. The current server parses and validates these settings. The runtime has no store consumer for the resulting configuration. The prefix and locale therefore have no effect on current indexes or clinical terminology. |
| `CALL_TELEPHONY_PROVIDER`, `TWILIO_ACCOUNT_SID`, `TWILIO_API_KEY_SID`, `TWILIO_API_KEY_SECRET`, `TWILIO_AUTH_TOKEN` | Optional phone provider selection and credentials for the Twilio adapter. Test or core-only hosts can omit the provider credentials when the integration is disabled. Credentials stay in the operator's secret store. |
| `VETCHAIN_BILLING_MERCHANT_ID`, `VETCHAIN_LOCAL_TEST_LICENSE_UNIT_PRICE` | Veterinary licence configuration. The merchant is used by the paid licence policy and the local test price applies only in the designated local test environment. These are active product settings. |
| `KEK_SECRET` | Local/Demo key custody. See [key custody](security-and-deployment.md#key-custody) for the enrolled deployment configuration. |
| `KEY_MATERIAL_CACHE_MAX_ENTRIES`, `KEY_MATERIAL_CACHE_TTL_MS` | Optional process-local key cache size and expiry. These settings contain counts or times. The cryptographic material itself stays with the runtime custody providers. |

## Environment key index

This index combines the four templates, including their commented assignments,
and literal environment keys read by the Gateway TypeScript source. It includes
provider-specific settings, historical names, and reserved configuration.
Start with the selected template and the feature sections above to determine
what a deployment requires.
Test-runner and deployment-script-only knobs are covered by the relevant
[release and deployment guides](README.md#reading-order).

### A

`ALLOWED_PAYMENT_METHODS`, `ALLOWED_SECTORS`, `ALLOW_NON_STRIPE_PAYMENT_CONFIRMATION`,
`ARTIFACT_REGISTRY_NAME`, `ASYNC_RESPONSE_FIRESTORE_COLLECTION`, `ASYNC_RESPONSE_STORE_PROVIDER`,
`ASYNC_RESPONSE_TTL_SECONDS`, `AUTH_TOKEN_VERIFIER`

### B

`BREAK_GLASS_CONSENT_TTL_SECONDS`, `BREAK_GLASS_ENABLED`, `BREAK_GLASS_NOTIFICATION_TOKEN`,
`BREAK_GLASS_NOTIFICATION_URL`

### C

`CALL_AUTO_RESCHEDULE_ON_NO_RESPONSE`, `CALL_CONTROLLER_EMAIL`, `CALL_DEFAULT_LOCALE`,
`CALL_ESCALATION_DELAY_MINUTES`, `CALL_GROUP_WINDOW_MINUTES`, `CALL_MAX_ATTEMPTS`,
`CALL_REMINDERS_API_ENABLED`, `CALL_REMINDERS_AUTO_CLOSE_MINUTES`,
`CALL_REMINDERS_CONFIRMATION_REQUIRED_DEFAULT`, `CALL_REMINDERS_CSV_ENABLED`,
`CALL_REMINDERS_DEFAULT_CHANNELS`, `CALL_REMINDERS_ENABLED`, `CALL_REMINDERS_FHIR_ENABLED`,
`CALL_REMINDERS_WORKER_ENABLED`, `CALL_REMINDER_CONSOLE_LOGS_ENABLED`,
`CALL_REMINDER_DAEMON_ENABLED`, `CALL_REMINDER_DAEMON_POLL_SECONDS`,
`CALL_REMINDER_DEBUG_API_ENABLED`, `CALL_REMINDER_PAST_TIME_CAPTURE_ENABLED`,
`CALL_RETRY_INTERVAL_MINUTES`, `CALL_SMS_ENABLED`, `CALL_TELEPHONY_PROVIDER`, `CALL_TTS_VOICE`,
`CALL_VERIFY_ENABLED`, `CALL_VOICE_ENABLED`, `CA_EXTERNAL_DOMAIN`, `CHECKPOINT_FILE`,
`CLAIMS_DEFAULT_STORAGE_MODE`, `CLAIMS_FHIR_CONTEXT_PREFIXES`, `CLAIMS_FHIR_STORAGE_MODE`,
`CLAIMS_IDENTITY_STORAGE_MODE`, `CLEARING_HOUSE_MODE`, `CLEARING_HOUSE_REQUESTERS_JSON`,
`CLEARING_HOUSE_TENANTS_JSON`, `CLEARING_HOUSE_URL`, `CONSENT_ACCESS_LEDGER_CHAINCODE`,
`CREDENTIAL_TRUSTED_ISSUERS_JSON`

### D

- `DEMO_EMERGENCY_PANEL_SCOPE` selects the one synthetic workspace allowed on the Personal Demo emergency panel backchannel. Use the exact workspace key produced by the Personal BFF.
- `DEMO_EMERGENCY_PANEL_SERVICE_TOKEN` authenticates that Personal BFF to the private Gateway endpoint. Provide it through runtime secrets and use a separate value per deployment.

`DB_PROVIDER`, `DEMO_ALLOW_INSECURE_BEARER`, `DEPLOYMENT_ENV`, `DEPLOY_REGION`,
`DEPLOY_SERVICE_NAME`, `DEV_SEED`, `DIDCOMM_LEGACY_PLAINTEXT_MEDIA_TYPE`, `DIDCOMM_PLAIN`

### E

`EIDAS_CLIENT_ID`, `EIDAS_ISSUER`, `EIDAS_JWKS_URI`, `EMAIL_FROM`, `EMAIL_FROM_NAME`,
`EMAIL_NOTIFICATION_PROVIDER`, `ENVELOPE_PROVIDER`, `EXTERNAL_RESEARCH_TOKEN_TRUSTED_ISSUERS`,
`EXT_FHIR_API_BATCH_RESOURCES`, `EXT_HOST_FHIR_API_RESOURCES`

### F

`FABRIC_MULTICLOUD_DIR`, `FEDERATED_SMART_TRUSTED_ISSUERS`,
`FHIR_GOVERNANCE_IMPLEMENTATION_VERSION`, `FHIR_LEGACY`, `FHIR_SUBSCRIPTION_ENDPOINT_HOSTS`,
`FIREBASE_ADDITIONAL_AUTH_PROJECT_IDS`, `FIREBASE_API_KEY`, `FIREBASE_CLIENT_EMAIL`,
`FIREBASE_PRIVATE_KEY`, `FIREBASE_PROJECT_ID`, `FIRESTORE_DATABASE_ID`, `FIRESTORE_PROJECT_ID`

### ICA publication receiver

Set `PUBLICATION_ICA_SERVICE_LOOKUP_URL` to the approved HTTPS ICA
`/publication-services/resolve` endpoint and
`PUBLICATION_ICA_SERVICE_LOOKUP_TOKEN` to its dedicated server bearer
credential. Enable the exact network and sector at ICA. The existing
`FHIR_SUBSCRIPTION_ENDPOINT_HOSTS` network allowlist governs outbound
subscription destinations. Network public publication subscriptions require
the verified receiver lookup. The signed JSON:API profile also requires a
current ICA source approval for this host DID, the public notice search URL
on the configured API origin and the host communication signing key.

### G

`GCLOUD_PROJECT`, `GCP_KMS_KEY_NAME`, `GCP_KMS_RUNTIME_KEK_CIPHERTEXT`, `GCP_KMS_RUNTIME_KEK_ID`,
`GCP_PUBSUB_JOB_BUCKET`, `GCP_PUBSUB_JOB_PREFIX`, `GCP_PUBSUB_MAX_OUTSTANDING_MESSAGES`,
`GCP_PUBSUB_PROJECT_ID`, `GCP_PUBSUB_SUBSCRIPTION`, `GCP_PUBSUB_TOPIC`, `GCS_BUCKET_NAME`,
`GDC_STORAGE_TRACE`, `GDC_STORAGE_TRACE_FILE`, `GOOGLE_APPLICATION_CREDENTIALS`, `GOOGLE_CLIENT_ID`,
`GOOGLE_CLOUD_PROJECT`, `GOVERNANCE_SCHEMA_URL`, `GW_MAX_HEADER_SIZE`, `GW_METRICS_BEARER_TOKEN`,
`GW_METRICS_PORT`, `GXDCH_TENANTS_JSON`

### H

`HASHICORP_NAMESPACE`, `HASHICORP_TRANSIT_BASE_URL`, `HASHICORP_TRANSIT_KEY_NAME`,
`HASHICORP_TRANSIT_MOUNT_PATH`, `HASHICORP_TRANSIT_TOKEN`, `HLF_CHANNEL_NAME`,
`HLF_CONNECTION_PEER`, `HLF_DATA_CHANNEL_NAME`, `HLF_MSP_ID_HOST1`, `HLF_MSP_ID_ORG1`,
`HOST_ADMIN_EMAIL`, `HOST_ADMIN_ROLE`, `HOST_ADMIN_UID`, `HOST_CITY`, `HOST_CN`,
`HOST_COVERAGE_SCOPE`, `HOST_DEPLOY_URL`, `HOST_DOMAIN`, `HOST_EXTERNAL_DOMAIN`,
`HOST_EXTERNAL_PORT`, `HOST_ID_TYPE`, `HOST_ID_VALUE`, `HOST_INTERNAL_IP`, `HOST_INTERNAL_PORT`,
`HOST_JURISDICTION`, `HOST_LEGACY_PHYSICAL_COLLECTION`, `HOST_LEGACY_PUBLIC_URLS`,
`HOST_LEGACY_REPRESENTATIVE_CONTROLLER`, `HOST_LEGAL_ID_NUMBER`, `HOST_LEGAL_ID_TYPE`,
`HOST_LEGAL_NAME`, `HOST_ORGANIZATION_AUTHORIZATION_ISSUERS`,
`HOST_ORGANIZATION_AUTHORIZATION_SIGNERS`, `HOST_POSTAL_ACTIVATION_PEPPER`, `HOST_POSTAL_CODE`,
`HOST_PUBLIC_URL`, `HOST_REGION`, `HOST_SEED`, `HOST_STORAGE_SCOPE`, `HOST_STREET`, `HOST_TERMS_URL`

### I

`ICA_AUTO_APPROVE`, `ICA_CITY`, `ICA_DID_WEB`, `ICA_DOMAIN`, `ICA_EXTERNAL_DOMAIN`,
`ICA_FABRIC_CA_AUTH`, `ICA_FABRIC_CA_ENROLL_URL`, `ICA_FABRIC_CA_LABEL`, `ICA_FABRIC_CA_NAME`,
`ICA_FABRIC_CA_PROFILE`, `ICA_JURISDICTION`, `ICA_LEGAL_ID_NUMBER`, `ICA_LEGAL_ID_TYPE`,
`ICA_LEGAL_NAME`, `ICA_MODE`, `ICA_MTLS_CA_FILE`, `ICA_MTLS_CA_PEM`, `ICA_MTLS_CERT_FILE`,
`ICA_MTLS_CERT_PEM`, `ICA_MTLS_KEY_FILE`, `ICA_MTLS_KEY_PEM`, `ICA_POSTAL_CODE`, `ICA_REGION`,
`ICA_SEED`, `ICA_STREET`, `ICA_TLS_CA_PEM`, `ICA_URL_EXTERNAL`, `ICA_URL_INTERNAL`,
`INCIDENT_DEVICE_AUTHORITY_NAMESPACE`, `INVOICE_FLOW`, `INVOICE_PROVIDER`, `IPFS_API_URL`,
`IPFS_GATEWAY_URL`, `IPFS_MFS_ROOT`

### J

`JEST_WORKER_ID`, `JSON_LEGACY`, `JURISDICTION`

### K

`KEK_SECRET`, `KEY_MATERIAL_CACHE_MAX_ENTRIES`, `KEY_MATERIAL_CACHE_TTL_MS`, `KMS_KEY_ID`,
`KMS_PROVIDER`, `KMS_REGION`, `KMS_RUNTIME_KEK_CIPHERTEXT`, `KMS_RUNTIME_KEK_ID`, `K_CONFIGURATION`,
`K_REVISION`, `K_SERVICE`

### L

`LEDGER_ARTIFACT_CHAINCODE`, `LEDGER_ARTIFACT_EVENT_CHAINCODE`, `LEDGER_CHANNEL_GENESIS_SHA256`,
`LEDGER_CRYPTOGRAPHIC_KEY_CHAINCODE`, `LEDGER_DATA_CHANNEL_DEFAULT`, `LEDGER_ENABLED`,
`LEDGER_FABRIC_ITEM_TYPE`, `LEDGER_FABRIC_MSP_ID`, `LEDGER_GENESIS_VERIFICATION`,
`LEDGER_GLOBAL_CHANNEL`, `LEDGER_IDENTITY_CHANNEL_DEFAULT`, `LEDGER_MSP_ID`,
`LEDGER_ORGANIZATION_IDENTITY_CHANNEL_DEFAULT`, `LEDGER_ORG_CHAINCODE`, `LEDGER_PROVIDER_DEFAULT`,
`LEDGER_PROVIDER_MAP`, `LEDGER_ROLE_LICENSE_CHAINCODE`, `LEDGER_SUBJECT_IDENTIFIER_CHAINCODE`,
`LEDGER_SUBJECT_KEY_BINDING_CHAINCODE`, `LEGACY_SIGN_ALG`, `LEGACY_X509_CHAIN_BASE64`,
`LEGACY_X509_DER_BASE64`, `LLM_PROVIDER`, `LOCAL_CA_ARTIFACTS_DIR`, `LOCAL_ICA_ARTIFACTS_DIR`,
`LOCAL_SERVICE_ROLE`, `LOG_PROVIDER`

### M

`MAINSECTOR`, `MONGO_DB_NAME`, `MONGO_URI`

`MONGO_DB_NAME` and `MONGO_URI` are historical configuration metadata.
Use `DB_PROVIDER` to select the supported vault backend.

### N

`NETWORK_MODE`, `NODE_ENV`, `NODE_EXTRA_CA_CERTS`, `NPM_TOKEN`

### O

`OIDC_JWKS_URI`, `OIDC_TRUSTED_PROVIDERS_JSON`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`

### P

`PATIENT_DEVICE_CATALOG_JSON`, `PAYMENT_ORCHESTRATION_MODE`, `PAYMENT_PROVIDER`,
`PAYMENT_VERIFICATION_MODE`, `PORT`, `POSTGRES_DB`, `POSTGRES_HOST`, `POSTGRES_MAX_POOL_SIZE`,
`POSTGRES_PASSWORD`, `POSTGRES_PASSWORD_FILE`, `POSTGRES_PORT`, `POSTGRES_SCHEMA`, `POSTGRES_SSL`,
`POSTGRES_SSL_CA_FILE`, `POSTGRES_USER`,
`PROFESSIONAL_WALLET_AUTHORIZATION_PROVIDER_PATH`,
`PROFESSIONAL_WALLET_PRESENTATION_REQUEST_ORIGIN`, `PROFESSIONAL_WALLET_PRESENTATION_VERIFIER_URL`,
`PUBLIC_HEALTH_STATISTICS_COUNTRY_ZONES_JSON`, `PUBLIC_HEALTH_STATISTICS_HUMAN_COLLECTION`

For an operational PostgreSQL Vault using private TLS, set
`POSTGRES_SSL=true` and mount the trusted CA at the absolute path in
`POSTGRES_SSL_CA_FILE`. Set `POSTGRES_HOST` to the certificate's service
hostname. The PostgreSQL pool checks both the chain and the hostname.
Mount a runtime role password via the absolute `POSTGRES_PASSWORD_FILE`
path and omit `POSTGRES_PASSWORD` when using it. The pool opens the files
at startup and withholds the connection when the configuration is
ambiguous or the mounted trust or password is unavailable.

Use the same `openPostgresVault` entry point in a separately governed
document authority. It opens the configured connection, initializes its
Vault schema and returns the repository with its pool close callback.
The SOS Gateway uses the same entry point during bootstrap and closes
the pool on shutdown.

### Q

`QUEUE_PROVIDER`, `QUEUE_STARTUP_FALLBACK`

### R

`REDIS_URL`, `REPLAY_FIRESTORE_COLLECTION`, `REPLAY_PROTECTION_PROVIDER`, `REPLAY_REDIS_KEY_PREFIX`,
`RESEARCH_STORE_CODE_INDEX_MODE`, `RESEARCH_STORE_DEFAULT_LOCALE`, `RESEARCH_STORE_ENABLED`,
`RESEARCH_STORE_INDEX_PREFIX`, `RESEARCH_STORE_POSTGRES_DB`, `RESEARCH_STORE_POSTGRES_HOST`,
`RESEARCH_STORE_POSTGRES_PASSWORD`, `RESEARCH_STORE_POSTGRES_PORT`,
`RESEARCH_STORE_POSTGRES_SCHEMA`, `RESEARCH_STORE_POSTGRES_SSL`, `RESEARCH_STORE_POSTGRES_USER`,
`RESEARCH_STORE_PROVIDER`, `RESEARCH_STORE_SEPARATE_DB`, `RESEARCH_STORE_TEXT_SEARCH_MODE`,
`RESEARCH_TERMINOLOGY_BASE_URL`, `RESEARCH_TERMINOLOGY_LABELS_ENABLED`,
`RESEARCH_TERMINOLOGY_SERVICE_TOKEN`, `ROOT_CA_CITY`, `ROOT_CA_DOMAIN`, `ROOT_CA_JURISDICTION`,
`ROOT_CA_LEGAL_ID_NUMBER`, `ROOT_CA_LEGAL_ID_TYPE`, `ROOT_CA_LEGAL_NAME`, `ROOT_CA_POSTAL_CODE`,
`ROOT_CA_REGION`, `ROOT_CA_SEED`, `ROOT_CA_STREET`

### S

`SECTORS_ALLOWED`, `SECURITY_MODE`, `SENDGRID_API_KEY`, `SIMULATED_FAILURE_COUNT`,
`SMART_TOKEN_LEGACY`, `SOS_MVP_GW_BASE_URL`, `SOS_MVP_GW_PORT`, `SOS_MVP_NETWORK_KIND`,
`STARTUP_SKIP_HOST_CACHE_WARMUP_ON_ERROR`, `STORAGE_LAYOUT`, `STORAGE_PROVIDER`, `STORE_FILE`,
`STRIPE_CANCEL_URL`, `STRIPE_ENABLED`, `STRIPE_SECRET_KEY`, `STRIPE_SUCCESS_URL`,
`STRIPE_TAX_ENABLED`, `STRIPE_TEST_LICENSE_CHECKOUT_ENABLED`, `STRIPE_WEBHOOK_SIGNING_SECRET`, `SUBJECT_IDENTIFIER_LEDGER_ENABLED`,
`SUBJECT_IDENTITY_BINDING_TRUSTED_ISSUERS`, `SUBJECT_INDEX_ICA_LOOKUP_TOKEN`,
`SUBJECT_INDEX_ICA_LOOKUP_URL`, `SUBJECT_INDEX_MATCH_PROFILES_JSON`,
`SUBJECT_INDEX_MATCH_SERVICE_TOKEN`, `SUBJECT_INDEX_PROVIDER_DID`, `SUBSECTORSALLOWED`,
`SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_STORAGE_BUCKET`, `SUPABASE_STORAGE_PUBLIC`, `SUPABASE_URL`

### T

`TEST_ASSISTANT_NAME`, `TEST_CALL_LANGUAGE`, `TEST_CALL_TASK_DELAY`, `TEST_CALL_USE_DAEMON`,
`TEST_CALL_WAIT_SECONDS`, `TEST_INDIVIDUAL_CONTROLLER_EMAIL`, `TEST_SUBJECT_ALIAS`,
`TEST_TASK_BASED_ON`, `TEST_TASK_BASED_ON_DISPLAYS`, `TEST_TASK_BASED_ON_DISPLAYS_EN`,
`TEST_TASK_BASED_ON_DISPLAYS_ES`, `TEST_TASK_MAX_ATTEMPTS`, `TEST_TASK_TIMING_REPEAT_OFFSET`,
`TWILIO_ACCOUNT_SID`, `TWILIO_API_KEY_SECRET`, `TWILIO_API_KEY_SID`, `TWILIO_AUTH_TOKEN`,
`TWILIO_MESSAGING_SERVICE_SID`, `TWILIO_VERIFY_SERVICE_SID`, `TWILIO_VOICE_FLOW_SID`,
`TWILIO_VOICE_FROM_NUMBER`, `TWILIO_WEBHOOK_SIGNATURE_VALIDATION`

### U

`URN_NAMESPACE`

### V

`VETCHAIN_BILLING_MERCHANT_ID`, `VETCHAIN_LOCAL_TEST_LICENSE_UNIT_PRICE`, `VET_INDEX_PROVIDER_DID`


### Regional organization identity

Set `LEDGER_ORGANIZATION_IDENTITY_ROUTES_JSON` on a multi-jurisdiction
candidate after approving its jurisdiction and Fabric channel bindings.
Use uppercase ISO country keys and zone values `na`, `eu`, `latam`,
`africa`, `apac`, `cn` or `wsa`. A subdivision inherits its verified
country's route. For example, `{"CA":"na","ES":"eu"}` selects the
North American and European organization identity channels. Mainland China
can use only `cn`, and that zone accepts only `CN`.

A malformed map, missing tenant jurisdiction or country absent from an
enabled map denies the organization operation. In that mode the country's
route takes precedence over the historical host channel. The Fabric channel
policy still enforces the deployment's provisioned genesis bindings.
Host organization registration uses its approved legal country even when
its service area has worldwide coverage. Registered professional key checks
use the tenant's recorded jurisdiction. Tenant lifecycle writes use that
same registered legal jurisdiction. Re-enabling a suspended tenant requires
the sector hosting binding to be restored before the local registry becomes
active. Signed issuer credentials use the
status channel in the trusted issuer configuration. When the governed map is
configured in Test Network or Network, natural-person identity always uses
`identity-global`, including on hosts with a legacy regional identity override.

On 2026-12-29, an isolated Fabric devnet ran the Gateway's organization
channel resolver and Fabric adapter from SOS Gateway revision `180cf33e`
under Node.js 26.15.1. With `Host1MSP` and `organization-sc` version 1.0,
sequence 1, each synthetic organization was created, read back with the
same credential payload, and found once in authoritative ledger history.
An identical retry preserved the original record and its transaction
reference. Each organization's record was absent on the other four channels.

| Synthetic legal jurisdiction | Channel | Committed creation transaction |
| --- | --- | --- |
| CA-BC | `identity-na` | `bd65c68be71446bae16236a6f990e958dbfe75731fa3cddfed9af6b980e125f2` |
| ES | `identity-eu` | `6e8116de2f6a5671399fbcf5469092ca600492cbed4338cf475774ae20ad4e28` |
| JP | `identity-apac` | `158d1b009ec67d4b9014daa1285b0419ea8b34bb6d5fc5630dadf6cb5f66e86d` |
| CN | `identity-cn` | `7acf8acc6afbceb23a450bc14f83b92ffeb319a4516bbd7927917f39932bcfb0` |
| IN | `identity-wsa` | `c2c705c2e23aea7799dcad70bee9d955541c0dea98515f89a4e0cf3fd26e608e` |

The local check also confirmed that an unmapped country failed without
using the host's fallback and that the configured natural-person resolver
selected `identity-global` for every example. The test used synthetic
credential payloads and one development MSP across the channels. Credential
admission and HTTP onboarding were outside the scope of this run.
Test Network also requires independent MSP membership and committed writes
and readback through each deployed Gateway identity.

### Stripe sandbox licence offers

`STRIPE_TEST_LICENSE_CHECKOUT_ENABLED=true` enables zero-EUR Checkout
links by default on the existing additional professional and personal seat Offers.
For a paid Professional sandbox scenario, set
`STRIPE_TEST_LICENSE_PROFESSIONAL_UNIT_AMOUNT_MINOR` to the price of one seat
in cents and `STRIPE_TEST_LICENSE_PROFESSIONAL_CURRENCY` to `CAD`, `USD` or
`EUR` (default). For example, 125 and CAD produce a 2.50 CAD Offer for two
seats. Both values are server configuration and never come from the buyer.
The stored Offer carries the total and currency for later reconciliation.
The exact Stripe session, amount, currency and tenant must match before seats
are issued. Professional Checkout requires a current controller of the
operational buyer organization to open the Offer. The host-routed Order
uses the organization on that stored Offer to check the authenticated actor
before provider reconciliation, seat issuance and receipt disclosure. The same
restriction applies to retrying a previously paid Order. Personal retains the zero-EUR Checkout.
[OWASP ASVS 5.0 authorization controls](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)

The hosted Sandbox can return Checkout paths under `/c/pay/` or `/g/pay/`.
Both require the exact Stripe Checkout origin and a `cs_test_` identifier.
The local adapter probe against Stripe reopened the same CAD 2.50 session
on retry and rejected an unpaid session. It used a synthetic tenant.

For a local Professional browser run, set `DEPLOYMENT_ENV=test` and use
`NETWORK_MODE=test` or `NETWORK_MODE=local-network`. Enable
`STRIPE_TEST_LICENSE_CHECKOUT_ENABLED` explicitly in both Professional and
the local Gateway. The Professional return URLs must share one HTTPS
loopback origin. Use the same registered controller, live Sandbox
verification and exact Offer and tenant binding as in Test Network. Keep the
paid invoice delivery worker enabled in Professional.
[Stripe sandbox testing](https://docs.stripe.com/testing)

Set the enablement flag on a dedicated `test-network` host using `portal-bff` payment
orchestration, `live` payment verification against Stripe's sandbox,
`ALLOWED_PAYMENT_METHODS=Stripe` and a sandbox Stripe API key.
Configure the return URLs for each portal that issues an additional-seat
Offer.

| Portal | Success | Cancel |
| --- | --- | --- |
| Personal | `STRIPE_TEST_LICENSE_PERSONAL_SUCCESS_URL` | `STRIPE_TEST_LICENSE_PERSONAL_CANCEL_URL` |
| Professional | `STRIPE_TEST_LICENSE_PROFESSIONAL_SUCCESS_URL` | `STRIPE_TEST_LICENSE_PROFESSIONAL_CANCEL_URL` |

For each portal, use HTTPS URLs on the same origin. The success URL must
contain the literal query parameter
`stripe_checkout_session={CHECKOUT_SESSION_ID}`. The cancel URL omits that
parameter. The Gateway selects the pair from the Offer's seat category.
The general `STRIPE_SUCCESS_URL` and `STRIPE_CANCEL_URL` still govern the
existing general Checkout flow. Enable a portal once it can receive the
return. The flag is off by default. The Gateway verifies the completed
session and authorized Offer before an Order can allocate seats.
