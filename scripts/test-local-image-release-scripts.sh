#!/usr/bin/env bash
# Flow contract: validate the neutral image release path with synthetic profiles.
# Hosted runtime guards reject incomplete authority or transient storage, and
# a dry run resolves the requested image without contacting the target cluster.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

for script in docker_build_local.sh docker_run_local.sh cloud_deploy.sh \
  scripts/deploy-gke-gw.sh scripts/validate-gw-runtime-profile.sh \
  scripts/smoke-docker-local-network.sh; do
  bash -n "$script"
done

test -x ./scripts/deploy-gke-gw.sh
test -x ./scripts/validate-gw-runtime-profile.sh
test -f ./deploy/gke-gw/deployment.yaml
grep -Fq 'validate-gw-runtime-profile.sh' ./scripts/deploy-gke-gw.sh
if grep -Eq '05-k8s-deploy-gdc|FABRIC_MULTICLOUD_DIR' ./cloud_deploy.sh; then
  echo 'Gateway deployment must never delegate workload changes to Fabric tooling.' >&2
  exit 1
fi
for excluded_path in .git node_modules build .env '.env.*'; do
  grep -Fxq "$excluded_path" .dockerignore
done
if grep -Eq 'COPY .*\.env|COPY[[:space:]]+vendor' Dockerfile || \
  grep -Fq 'file:vendor/' package.json package-lock.json; then
  echo 'Gateway images must use registry packages and receive profiles at runtime.' >&2
  exit 1
fi

runtime_profile=(
  env -i PATH="$PATH" DEPLOYMENT_ENV=staging NODE_ENV=demo
  DB_PROVIDER=firestore STORAGE_PROVIDER=gcs GCS_BUCKET_NAME=test-bucket
  QUEUE_PROVIDER=gcp-pubsub ASYNC_RESPONSE_STORE_PROVIDER=firestore
  ASYNC_RESPONSE_FIRESTORE_COLLECTION=test-responses GCP_PUBSUB_TOPIC=test-topic
  GCP_PUBSUB_SUBSCRIPTION=test-subscription GCP_PUBSUB_JOB_BUCKET=test-jobs
  KMS_PROVIDER=gcp KMS_KEY_ID=projects/test/locations/test/keyRings/test/cryptoKeys/test
  KMS_RUNTIME_KEK_ID=test-runtime-kek AUTH_TOKEN_VERIFIER=trusted-oidc
  GDC_REQUIRED_FIREBASE_AUTH_PROJECT_IDS=personal-auth,professional-auth
  FIREBASE_PROJECT_ID=gateway-auth
  FIREBASE_ADDITIONAL_AUTH_PROJECT_IDS=personal-auth,professional-auth
  OIDC_TRUSTED_PROVIDERS_JSON='[{"iss":"https://securetoken.google.com/personal-auth","aud":"personal-auth"},{"iss":"https://securetoken.google.com/professional-auth","aud":"professional-auth"}]'
  GDC_REQUIRE_ICA=true ICA_MODE=external
  DATASPACE_ICA_EXTERNAL_URL=https://ica.example.test ICA_DID_WEB=did:web:ica.example.test
)
"${runtime_profile[@]}" bash ./scripts/validate-gw-runtime-profile.sh

expect_runtime_rejection() {
  local override="$1" diagnostic="$2" output
  if output="$("${runtime_profile[@]}" "$override" bash ./scripts/validate-gw-runtime-profile.sh 2>&1)"; then
    echo "Expected the hosted runtime profile to reject ${override%%=*}." >&2
    exit 1
  fi
  if ! grep -Fq "$diagnostic" <<<"$output"; then
    printf '%s\n' "$output" >&2
    exit 1
  fi
}
expect_runtime_rejection 'OIDC_TRUSTED_PROVIDERS_JSON=[{"iss":"https://securetoken.google.com/personal-auth","aud":"personal-auth"}]' \
  "Required Firebase auth project 'professional-auth' is absent from OIDC_TRUSTED_PROVIDERS_JSON."
expect_runtime_rejection 'DATASPACE_ICA_EXTERNAL_URL=' 'DATASPACE_ICA_EXTERNAL_URL must be an HTTPS URL'
expect_runtime_rejection 'ICA_DID_WEB=' 'ICA_DID_WEB must be a did:web identifier'
expect_runtime_rejection 'QUEUE_PROVIDER=mem' 'QUEUE_PROVIDER=mem is prohibited'
expect_runtime_rejection 'KMS_PROVIDER=local' 'KMS_PROVIDER=local is prohibited'

# The published structure-only profile has no real target or credentials.
# An empty environment file keeps the dry run independent from operator files.
dry_run_env="$(mktemp)"
trap 'rm -f "$dry_run_env"' EXIT
dry_run_output="$(
  "${runtime_profile[@]}" GKE_ENV_FILE="$dry_run_env" \
    GDC_IMAGE_TAG=0.0.0-dryrun DEPLOY_DRY_RUN=true \
    ./cloud_deploy.sh gke candidate deploy/profiles/soschain/staging/gke.config.example
)"
grep -Fq '/sos-gw-node-ts:0.0.0-dryrun' <<<"$dry_run_output"
grep -Fq 'GKE deployment configuration validated (dry run).' <<<"$dry_run_output"

node --test --test-concurrency=1 \
  scripts/tests/release-chain-boundary.test.mjs \
  scripts/tests/runtime-version-policy.test.mjs \
  scripts/tests/helm-sos-gateway.contract.test.mjs \
  scripts/tests/local-fabric-smoke-policy.test.mjs \
  scripts/tests/local-fabric-image-proof-contract.test.mjs
