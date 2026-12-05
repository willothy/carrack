#!/usr/bin/env bash
# Envelope encryption end to end against real KMS servers in Docker: Vault
# (dev mode, transit) and LocalStack's AWS KMS. Runs the KMS tests, then moves
# a server's stored secrets from a static CARRACK_ENCRYPTION_KEY to Vault
# transit and on to AWS KMS with `carrack keys rotate`, dropping the old key
# each time.
# Needs docker, curl, jq, and a built carrack (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5141}
vault_port=${VAULT_PORT:-8201}
localstack_port=${LOCALSTACK_PORT:-4567}
prefix=${CONTAINER_PREFIX:-carrack-kms-e2e-$$}
base="http://127.0.0.1:$port"
work=$(mktemp -d)
server=
cleanup() {
  [ -n "$server" ] && { kill "$server" && wait "$server"; } 2>/dev/null || true
  docker rm -f "$prefix-vault" "$prefix-localstack" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; [ -f "$work/carrack.log" ] && tail -n 30 "$work/carrack.log" >&2; exit 1; }

step "start Vault on $vault_port and LocalStack KMS on $localstack_port"
docker run -d --name "$prefix-vault" -p "127.0.0.1:$vault_port:8200" -e VAULT_DEV_ROOT_TOKEN_ID=root \
  hashicorp/vault:1.18 >/dev/null
# LocalStack's later images need a license; 4.4 is the community edition.
docker run -d --name "$prefix-localstack" -p "127.0.0.1:$localstack_port:4566" -e SERVICES=kms \
  localstack/localstack:4.4 >/dev/null
vault="http://127.0.0.1:$vault_port"
for _ in $(seq 100); do curl -sf "$vault/v1/sys/health" >/dev/null && break; sleep 0.3; done
curl -sf -X POST -H 'x-vault-token: root' "$vault/v1/sys/mounts/transit" -d '{"type":"transit"}'
curl -sf -X POST -H 'x-vault-token: root' "$vault/v1/transit/keys/carrack" -d '{}' >/dev/null
localstack="http://127.0.0.1:$localstack_port"
for _ in $(seq 200); do curl -sf "$localstack/_localstack/health" | grep -q '"kms": "available"' && break; sleep 0.3; done
aws_key=$(curl -sf -X POST "$localstack/" -H 'content-type: application/x-amz-json-1.1' \
  -H 'x-amz-target: TrentService.CreateKey' \
  -H 'authorization: AWS4-HMAC-SHA256 Credential=test/20260101/us-east-1/kms/aws4_request, SignedHeaders=host, Signature=0' \
  -d '{}' | jq -r .KeyMetadata.KeyId)
echo "AWS KMS key $aws_key"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1

step "KMS tests"
(cd "$root" && CARRACK_TEST_VAULT_ADDR="$vault" CARRACK_TEST_VAULT_TOKEN=root \
  CARRACK_TEST_AWS_KMS_ENDPOINT="$localstack" CARRACK_TEST_AWS_KMS_KEY="$aws_key" \
  cargo test -q -p carrack-config --test kms)

step "a server stores an upstream password under a static key"
export CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base"
token=$("$carrack" token generate)
static_key=$(openssl rand -base64 32)
CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_ENCRYPTION_KEY="$static_key" \
  "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done
curl -sf -X POST "$base/api/v1/orgs/acme/registries" -H "Authorization: Bearer $token" \
  -H 'content-type: application/json' \
  -d '{"slug":"hub","format":"oci","upstream":{"url":"https://registry-1.docker.io","username":"u","password":"p"}}' \
  | jq -e '.upstream.has_password' >/dev/null || fail "creating the cache"
kill "$server" && wait "$server" 2>/dev/null || true
server=

rotate() { "$carrack" keys rotate 2>>"$work/rotate.log"; }
step "move to Vault transit: the static key only decrypts"
export CARRACK_KMS_ENDPOINT="$vault" CARRACK_VAULT_TOKEN=root
moved=$(CARRACK_KMS_KEY=vault:carrack CARRACK_ENCRYPTION_KEY="$static_key" rotate)
echo "$moved"
[ "$(jq -r .resealed <<<"$moved")" = 1 ] || fail "nothing resealed under Vault"
again=$(CARRACK_KMS_KEY=vault:carrack rotate)
[ "$(jq -c '[.resealed, .current]' <<<"$again")" = '[0,1]' ] || fail "the static key is still needed: $again"

step "move to AWS KMS: Vault's data key only decrypts"
unset CARRACK_KMS_ENDPOINT
export AWS_ENDPOINT_URL_KMS="$localstack" VAULT_ADDR="$vault"
moved=$(CARRACK_KMS_KEY="awskms:$aws_key,vault:carrack" rotate)
echo "$moved"
[ "$(jq -r .resealed <<<"$moved")" = 1 ] || fail "nothing resealed under AWS KMS"
again=$(CARRACK_KMS_KEY="awskms:$aws_key" rotate)
[ "$(jq -c '[.resealed, .current]' <<<"$again")" = '[0,1]' ] || fail "Vault is still needed: $again"

step "the server starts on AWS KMS alone"
CARRACK_KMS_KEY="awskms:$aws_key" "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done
grep -q 'encryption keyring' "$work/carrack.log" || fail "no keyring in the log"
if grep -q "$static_key" "$work/carrack.log" "$work/rotate.log"; then fail "a key was logged"; fi
curl -sf "$base/api/v1/orgs/acme/audit?action=secret.reseal" -H "Authorization: Bearer $token" \
  | jq -e 'length == 2' >/dev/null || fail "the reseals are not audited"
echo "OK"
