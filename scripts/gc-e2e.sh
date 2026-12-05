#!/usr/bin/env bash
# Garbage collection end to end with the real clients: push images with docker,
# publish npm and cargo packages, delete, untag, and unpublish some, set retention
# policies, then run GC with no grace period (CARRACK_GC_TEST_MODE). Checks that the
# bucket on disk holds exactly the blobs the remaining versions reference, and that
# every remaining image pulls and every remaining package installs.
# Needs docker, node, cargo, jq, and a built carrack (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5111}
host="localhost:$port"
base="http://$host"
work=$(mktemp -d)
objects="$work/data/objects"
# Removes the images this script built or pulled from the local docker.
local_images() {
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$host/" | xargs docker rmi -f >/dev/null 2>&1 || true
}
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; local_images; rm -rf "$work"' EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme \
  CARRACK_GC_TEST_MODE=true CARRACK_GC_GRACE=0 CARRACK_UPLOAD_TTL=0 CARRACK_GC_INTERVAL=0 \
  "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
for registry in 'c oci' 'js npm' 'crates cargo'; do
  set -- $registry
  api POST /orgs/acme/registries "{\"slug\":\"$1\",\"format\":\"$2\"}" >/dev/null
done
writer=$(api POST /orgs/acme/tokens \
  '{"name":"writer","grants":[{"registries":"*","actions":["read","write","delete"]}]}' | jq -r .secret)

# Every digest on disk under blobs/, one per line.
disk_blobs() {
  find "$objects/blobs" -type f 2>/dev/null | awk -F/ '{ print $(NF-2) ":" $NF }' | sort
}
# Every digest a remaining version references: its own digest, and for OCI the
# config and layers of its manifest.
live_blobs() {
  local registry package version
  for registry in c js crates; do
    api GET "/orgs/acme/registries/$registry/packages?limit=1000" | jq -r '.packages[].name' | while read -r package; do
      local encoded=${package//\//%2F}
      api GET "/orgs/acme/registries/$registry/packages/$encoded/versions" | jq -r '.[].digest' | while read -r version; do
        echo "$version"
        if [ "$registry" = c ]; then
          curl -sf -u "x:$token" "$base/v2/acme/c/$package/blobs/$version" | jq -r '.config.digest // empty, .layers[]?.digest'
        fi
      done
    done
  done | sort -u
}
manifest_digest() {
  curl -sfI -u "x:$token" "$base/v2/acme/c/$1/manifests/$2" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' |
    tr -d '\r' | awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }'
}

step "docker: push four images that share a base layer"
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG" "$work/images"
# Keep buildx: the legacy builder is deprecated and hangs on some engines.
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
echo "$writer" | docker login "$host" -u ci --password-stdin
head -c 200000 /dev/zero | tr '\0' 'b' >"$work/images/base.bin"
touch -t 202601010000 "$work/images/base.bin"
image() {
  local ref=$1 dir="$work/images/$2"
  mkdir -p "$dir"
  cp -p "$work/images/base.bin" "$dir/base.bin"
  echo "$2" >"$dir/name.txt"
  printf 'FROM scratch\nCOPY base.bin /base.bin\nCOPY name.txt /name.txt\n' >"$dir/Dockerfile"
  docker build -q -t "$host/acme/c/$ref" "$dir" >/dev/null
  docker push -q "$host/acme/c/$ref"
}
image app:a a
image app:b b
image app:c c
image tool:1 tool

step "npm: publish five versions across two packages"
printf 'registry=%s/npm/acme/js/\n//%s/npm/acme/js/:_authToken=%s\n' "$base" "$host" "$writer" >"$work/npmrc"
export npm_config_userconfig="$work/npmrc" npm_config_cache="$work/npm-cache"
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
npm_publish() {
  local dir="$work/npm/$1-$2"
  mkdir -p "$dir"
  printf '{"name":"%s","version":"%s","main":"index.js","license":"MIT"}\n' "$1" "$2" >"$dir/package.json"
  echo "module.exports = () => \"$1 $2\";" >"$dir/index.js"
  (cd "$dir" && npm publish >/dev/null)
}
for version in 1.0.0 1.1.0 1.2.0 2.0.0; do npm_publish carrack-gc "$version"; done
npm_publish carrack-bye 1.0.0

step "cargo: publish three versions of a crate"
export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME"
cat >"$CARGO_HOME/config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+$base/cargo/acme/crates/index/"
EOF
echo "$writer" | cargo login --registry acme
mkdir -p "$work/crate/src"
for version in 0.1.0 0.1.1 0.1.2; do
  cat >"$work/crate/Cargo.toml" <<EOF
[package]
name = "carrack-gc-e2e"
version = "$version"
edition = "2021"
license = "MIT"
description = "Carrack GC e2e crate"
EOF
  echo "pub fn version() -> &'static str { \"$version\" }" >"$work/crate/src/lib.rs"
  (cd "$work/crate" && cargo publish -q --registry acme --allow-dirty)
done

step "leave debris: an abandoned upload session and an object without a blob row"
curl -sf -o /dev/null -X POST -u "x:$writer" "$base/v2/acme/c/app/blobs/uploads/"
orphan=$(printf 'left by a crash' | shasum -a 256 | cut -d' ' -f1)
mkdir -p "$objects/blobs/sha256/${orphan:0:2}"
printf 'left by a crash' >"$objects/blobs/sha256/${orphan:0:2}/$orphan"

step "delete app:b, untag app:c, unpublish, and delete a crate version"
b=$(manifest_digest app b)
[ -n "$b" ] || fail "no digest for app:b"
curl -sf -X DELETE -u "x:$writer" "$base/v2/acme/c/app/manifests/$b" >/dev/null
curl -sf -X DELETE -u "x:$writer" "$base/v2/acme/c/app/manifests/c" >/dev/null
npm unpublish carrack-gc@1.1.0 >/dev/null
npm unpublish carrack-bye --force >/dev/null
api DELETE /orgs/acme/registries/crates/packages/carrack-gc-e2e/versions/0.1.0 >/dev/null

step "retention: untagged OCI manifests older than 1s, the newest 2 npm versions"
api PUT /orgs/acme/registries/c/retention '{"untagged_max_age":"1s"}'
echo
api PUT /orgs/acme/registries/js/retention '{"keep_latest":2}'
echo
sleep 1.2

before=$(disk_blobs | wc -l | tr -d ' ')
step "dry run ($before blobs on disk)"
dry=$(api POST '/gc?dry_run=true')
echo "$dry" | jq -c '.run.stats'
echo "$dry" | jq -r '.versions[] | "  would delete \(.registry)/\(.package)@\(.version) (\(.rule))"'
[ "$(disk_blobs | wc -l | tr -d ' ')" = "$before" ] || fail "the dry run deleted blobs"
echo "$dry" | jq -e '.run.stats.versions_deleted > 0 and .run.stats.orphans_deleted == 1' >/dev/null || fail "dry run missed work"

step "garbage collection"
report=$(api POST /gc)
echo "$report" | jq -c '.run | {status, stats, errors}'
echo "$report" | jq -e '.run.status == "succeeded"' >/dev/null || fail "GC failed"
echo "$report" | jq -e '.run.stats.uploads_deleted == 1 and .run.stats.orphans_deleted == 1' >/dev/null ||
  fail "expected one stale upload and one orphan"
after=$(disk_blobs | wc -l | tr -d ' ')
echo "blobs on disk: $before -> $after"
[ "$after" -lt "$before" ] || fail "the bucket did not shrink"
[ -z "$(find "$objects/uploads" -type f 2>/dev/null)" ] || fail "upload parts remain"

step "the bucket holds exactly the live blobs"
diff <(disk_blobs) <(live_blobs) || fail "bucket and live blobs differ (< only on disk, > missing from disk)"
echo "$after blobs, all referenced"
again=$(api POST /gc)
echo "$again" | jq -e '.run.stats.blobs_deleted == 0 and .run.stats.versions_deleted == 0' >/dev/null ||
  fail "a second run still found work"

step "remaining images pull; deleted ones do not"
local_images
docker pull -q "$host/acme/c/app:a"
docker pull -q "$host/acme/c/tool:1"
if docker pull -q "$host/acme/c/app:b" 2>/dev/null; then fail "deleted app:b pulled"; fi
if docker pull -q "$host/acme/c/app:c" 2>/dev/null; then fail "untagged app:c is still tagged"; fi
[ -z "$(manifest_digest app "sha256:${b#sha256:}")" ] || fail "app:b's manifest is still served"

step "remaining npm versions install; collected ones do not"
export npm_config_cache="$work/npm-cache-fresh"
mkdir -p "$work/npm-app"
cd "$work/npm-app"
echo '{"name":"app","version":"0.0.0"}' >package.json
npm install -s carrack-gc@1.2.0
test "$(node -p 'require("carrack-gc")()')" = "carrack-gc 1.2.0" || fail "1.2.0 did not install"
npm install -s carrack-gc@2.0.0
test "$(node -p 'require("carrack-gc")()')" = "carrack-gc 2.0.0" || fail "2.0.0 did not install"
for gone in carrack-gc@1.0.0 carrack-gc@1.1.0 carrack-bye; do
  if npm install -s "$gone" 2>/dev/null; then fail "$gone installed"; fi
done
cd "$root"

step "remaining crate versions build; the deleted one does not resolve"
consumer() {
  rm -rf "$work/consumer" "$CARGO_HOME/registry"
  mkdir -p "$work/consumer/src"
  printf '[package]\nname = "consumer"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[dependencies]\ncarrack-gc-e2e = { version = "%s", registry = "acme" }\n' "$1" >"$work/consumer/Cargo.toml"
  echo 'fn main() { println!("{}", carrack_gc_e2e::version()); }' >"$work/consumer/src/main.rs"
  (cd "$work/consumer" && cargo run -q)
}
[ "$(consumer '=0.1.1')" = 0.1.1 ] || fail "0.1.1 did not build"
[ "$(consumer '0.1')" = 0.1.2 ] || fail "0.1.2 did not build"
if consumer '=0.1.0' 2>/dev/null; then fail "deleted 0.1.0 resolved"; fi

step "audit: retention deletions in the org chain, one sweep event per run"
api GET '/orgs/acme/audit?action=version.delete' |
  jq -r '.[] | select(.details.reason == "retention") | "  \(.target) (\(.details.rule))"'
retained=$(api GET '/orgs/acme/audit?action=version.delete' | jq '[.[] | select(.actor.kind == "system")] | length')
[ "$retained" -gt 0 ] || fail "no retention deletions audited"
[ "$(api GET '/audit?action=gc.sweep' | jq length)" = 2 ] || fail "expected two gc.sweep events"
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"
api GET /gc/runs | jq -r '.[] | "  \(.kind) dry_run=\(.dry_run) \(.status) \(.stats.bytes_freed) bytes"'

echo
echo "gc e2e passed"
