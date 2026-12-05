#!/usr/bin/env bash
# Runs the OCI distribution-spec conformance suite against a fresh Carrack.
# Needs Go and a built `carrack` binary (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5055}
work=$(mktemp -d)
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; rm -rf "$work"' EXIT

git clone -q --depth 1 https://github.com/opencontainers/distribution-spec.git "$work/spec"
(cd "$work/spec/conformance" && go test -c -o "$work/conformance.test")

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="http://localhost:$port" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "localhost:$port/healthz" >/dev/null && break; sleep 0.2; done

curl -sf -X POST "localhost:$port/api/v1/orgs/acme/registries" -H "Authorization: Bearer $token" \
  -H 'content-type: application/json' -d '{"slug":"containers","format":"oci"}' >/dev/null

mkdir -p "$work/results"
cd "$work"
OCI_REGISTRY="localhost:$port" OCI_TLS=disabled OCI_VERSION=1.1 \
  OCI_REPO1=acme/containers/conformance/repo1 OCI_REPO2=acme/containers/conformance/repo2 \
  OCI_USERNAME=conformance OCI_PASSWORD="$token" OCI_API_BLOBS_UPLOAD_CANCEL=true \
  OCI_RESULTS_DIR="$work/results" OCI_LOG=warn \
  ./conformance.test
