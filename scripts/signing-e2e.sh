#!/usr/bin/env bash
# Signed pulls with the real clients. docker pushes as a writer and pulls as a
# read-only token; cosign signs with key pairs, in its v3 bundle layout
# (referrers) and the legacy `sha256-<digest>.sig` layout:
#  1. an unsigned image is refused (DENIED naming the policy, audited), to
#     writers too when they pull by tag;
#  2. cosign sign (by digest, audited as a bypass) makes it pullable, and
#     cosign verify passes against Carrack;
#  3. key rotation: trusting a second key, then retiring the first, refuses
#     images only the old key signed until they are signed again;
#  4. audit mode serves unsigned images and lists the violations;
#  5. a pull-through cache of the registry fetches the signatures and applies
#     its own policy;
#  6. keyless: a pull-through cache of cgr.dev trusting Chainguard's release
#     workflow (public-good Fulcio and Rekor, verified offline) serves
#     chainguard/static, which a policy trusting another identity refuses.
# Needs docker, cosign v3 (COSIGN=path), jq, network access (cgr.dev), and a
# built carrack (cargo build -p carrack-server). Leaves ~/.docker alone;
# KEEP_LOG=<path> keeps carrack's log.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
cosign=${COSIGN:-cosign}
port=${PORT:-5265}
host="localhost:$port"
base="http://$host"
work=$(mktemp -d)
images=()
cleanup() {
  [ -n "${KEEP_LOG:-}" ] && cp "$work/carrack.log" "$KEEP_LOG" 2>/dev/null
  { kill "$server" && wait "$server"; } 2>/dev/null || true
  for image in "${images[@]}"; do docker rmi -f "$image" >/dev/null 2>&1 || true; done
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)" \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
api POST /orgs/acme/registries '{"slug":"apps","format":"oci"}' >/dev/null
reader=$(api POST /orgs/acme/tokens '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)

# Two clients with inline credentials (no credential helper, so nothing reaches
# the keychain): the writer pushes and signs, the reader pulls.
client() {
  mkdir -p "$work/$1"
  printf '{"auths":{"%s":{"auth":"%s"}}}' "$host" "$(printf 'ci:%s' "$2" | base64 | tr -d '\n')" >"$work/$1/config.json"
  [ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$work/$1/cli-plugins"
  true
}
client writer "$token"
client reader "$reader"
as_writer() { DOCKER_CONFIG="$work/writer" "$@"; }
as_reader() { DOCKER_CONFIG="$work/reader" "$@"; }
export COSIGN_PASSWORD=e2e TUF_ROOT="$work/tuf"
# Key-pair signatures go to no transparency log: an empty signing config.
"$cosign" signing-config create --out "$work/offline.json" >/dev/null
# Signs by digest, as cosign recommends: under enforce, writers read unsigned
# manifests by digest only (audited as signature.bypass), never by tag.
pinned() { local name=${1%:*} tag=${1##*:}; echo "$name@$(digest_of "${name#"$host/acme/apps/"}" "$tag")"; }
sign() {
  as_writer "$cosign" sign --key "$work/$1.key" --signing-config "$work/offline.json" --allow-http-registry -y \
    "$(pinned "$2")" >/dev/null 2>&1
}
sign_legacy() {
  as_writer "$cosign" sign --key "$work/$1.key" --new-bundle-format=false --use-signing-config=false --tlog-upload=false \
    --allow-http-registry -y "$(pinned "$2")" >/dev/null 2>&1
}
keypair() { (cd "$work" && "$cosign" generate-key-pair --output-key-prefix "$1" >/dev/null 2>&1); }
policy() { api PUT "/orgs/acme/registries/$1/signature-policy" "$2" >/dev/null; }
keys() { jq -cn --argjson pems "$pems" '[$ARGS.positional[] | {name: ., pem: $pems[.]}]' --args "$@"; }

# Pulls fresh as the reader; prints the daemon's last line.
pull() {
  docker rmi -f "$1" >/dev/null 2>&1 || true
  { as_reader docker pull -q "$1" 2>&1 || true; } | tail -1
}
expect_pull() { local out; out=$(pull "$1"); [ "$out" = "$1" ] || fail "pulling $1: $out"; echo "pulled $1"; }
expect_denied() {
  local out; out=$(pull "$1")
  grep -q "denied: .*$2" <<<"$out" || fail "pulling $1 was not denied with \"$2\": $out"
  echo "denied $1"
}
build() {
  local image="$host/acme/apps/$1"
  images+=("$image")
  mkdir -p "$work/build/$1" && echo "$1 $RANDOM" >"$work/build/$1/file"
  printf 'FROM scratch\nCOPY file /file\n' >"$work/build/$1/Dockerfile"
  as_writer docker build -q -t "$image" "$work/build/$1" >/dev/null
  as_writer docker push -q "$image" >/dev/null
}
signature() { api GET "/orgs/acme/registries/$1/packages/$2/versions" | jq -c --arg d "$3" '.[] | select(.version == $d) | .signature'; }
digest_of() { curl -sfI -u "ci:$token" -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$base/v2/acme/apps/$1/manifests/$2" | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}'; }

keypair old
keypair new
pems=$(jq -n --rawfile old "$work/old.pub" --rawfile new "$work/new.pub" '{old: $old, new: $new}')

step "1. enforce: an unsigned image is refused"
build app:1
build app:2
build tool:1
policy apps "{\"mode\":\"enforce\",\"keys\":$(keys old)}"
expect_denied "$host/acme/apps/app:1" "is not signed: the signature policy of acme/apps (enforce mode)"
api GET "/orgs/acme/audit?action=signature.deny" | jq -e 'length >= 1' >/dev/null || fail "no signature.deny audit event"
status=$(curl -s -o /dev/null -w '%{http_code}' -u "ci:$token" -H 'Accept: application/vnd.oci.image.index.v1+json' \
  "$base/v2/acme/apps/app/manifests/1")
[ "$status" = 403 ] || fail "a writer pulled an unsigned image by tag ($status)"

step "2. cosign sign (bundle and legacy layouts) makes images pullable"
sign old "$host/acme/apps/app:1"
api GET "/orgs/acme/audit?action=signature.bypass" | jq -e 'length >= 1' >/dev/null || fail "signing was not audited as a bypass"
expect_pull "$host/acme/apps/app:1"
verify() {
  local out
  out=$(as_reader "$cosign" verify --key "$work/$1.pub" --insecure-ignore-tlog --allow-http-registry "$2" 2>&1) ||
    { echo "$out"; return 1; }
}
verify old "$host/acme/apps/app:1" || fail "cosign verify failed against Carrack"
sign_legacy old "$host/acme/apps/app:2"
expect_pull "$host/acme/apps/app:2"
app1=$(digest_of app 1)
app2=$(digest_of app 2)
signature apps app "$app1" | jq -e '.status == "signed" and .details.source.via == "referrer"' >/dev/null || fail "app:1 verdict"
signature apps app "$app2" | jq -e '.status == "signed" and .details.source.via == "tag"' >/dev/null || fail "app:2 verdict"

step "3. key rotation"
# Denials are checked on images this docker has never pulled: the daemon keeps
# manifests it pulled and would not ask again.
build app:4
sign old "$host/acme/apps/app:4"
policy apps "{\"mode\":\"enforce\",\"keys\":$(keys old new)}"
sign new "$host/acme/apps/tool:1"
expect_pull "$host/acme/apps/tool:1"
expect_pull "$host/acme/apps/app:1"
policy apps "{\"mode\":\"enforce\",\"keys\":$(keys new)}"
expect_denied "$host/acme/apps/app:4" "has no signature the signature policy of acme/apps (enforce mode) trusts"
expect_pull "$host/acme/apps/tool:1"
sign new "$host/acme/apps/app:4"
expect_pull "$host/acme/apps/app:4"

step "4. audit mode serves unsigned images and records them"
build app:3
policy apps "{\"mode\":\"audit\",\"keys\":$(keys new)}"
expect_pull "$host/acme/apps/app:3"
app3=$(digest_of app 3)
api GET /orgs/acme/registries/apps/signature-policy/violations |
  jq -e --arg d "$app3" '.mode == "audit" and any(.violations[]; .digest == $d and .status == "unsigned")' >/dev/null ||
  fail "app:3 is not listed as a violation"
api GET "/orgs/acme/audit?action=signature.violation" | jq -e 'length >= 1' >/dev/null || fail "no signature.violation event"
policy apps "{\"mode\":\"enforce\",\"keys\":$(keys new)}"

step "5. a pull-through cache applies its own policy to upstream signatures"
api POST /orgs/acme/registries "{\"slug\":\"mirror\",\"format\":\"oci\",\"upstream\":{\"url\":\"http://127.0.0.1:$port\",\"username\":\"ci\",\"password\":\"$token\",\"ttl\":\"0s\"}}" >/dev/null
policy mirror "{\"mode\":\"enforce\",\"keys\":$(keys new)}"
build app:5
build app:6
sign new "$host/acme/apps/app:6"
images+=("$host/acme/mirror/acme/apps/app:5" "$host/acme/mirror/acme/apps/app:6")
expect_pull "$host/acme/mirror/acme/apps/app:6"
expect_denied "$host/acme/mirror/acme/apps/app:5" "is not signed: the signature policy of acme/mirror"
verify new "$host/acme/mirror/acme/apps/app:6" || fail "cosign verify failed against the cache"
sign_legacy new "$host/acme/apps/app:5"
expect_pull "$host/acme/mirror/acme/apps/app:5"

step "6. keyless: Chainguard's public-good signatures through a cache of cgr.dev"
api POST /orgs/acme/registries '{"slug":"cg","format":"oci","upstream":{"url":"https://cgr.dev","ttl":"1h"}}' >/dev/null
workflow='https://github\\.com/chainguard-images/images/\\.github/workflows/release\\.yaml@refs/heads/main'
identity() { printf '{"mode":"enforce","identities":[{"issuer":"https://token.actions.githubusercontent.com","subject_regex":"%s"}]}' "$1"; }
images+=("$host/acme/cg/chainguard/static:latest")
policy cg "$(identity 'https://github\\.com/someone-else/.*')"
expect_denied "$host/acme/cg/chainguard/static:latest" "which the policy does not trust"
policy cg "$(identity "$workflow")"
expect_pull "$host/acme/cg/chainguard/static:latest"
api GET /orgs/acme/registries/cg/packages/chainguard%2Fstatic/versions |
  jq -e 'any(.[]; .signature.status == "signed" and .signature.details.signer.logs == ["https://rekor.sigstore.dev"])' >/dev/null ||
  fail "no keyless verdict for chainguard/static"

step "OK"
