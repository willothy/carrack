#!/usr/bin/env bash
# Metadata durability end to end with the real clients: run carrack with
# CARRACK_META_LOG=bucket, push images with docker and publish npm and cargo
# packages, then delete the data directory and restart. The restored carrack must
# serve the same registries, versions, tags, tokens, and audit chain; everything
# must pull, install, and build; and it must keep writing (a second wipe and
# restart then restores that too).
# Uses CARRACK_STORAGE_URL if set (for example MinIO, with AWS_* variables), or a
# directory outside the data directory standing in for the bucket.
# Needs docker, node, cargo, jq, and a built carrack (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5121}
host="localhost:$port"
base="http://$host"
work=$(mktemp -d)
data="$work/data"
storage=${CARRACK_STORAGE_URL:-file://$work/bucket}
local_images() {
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$host/" | xargs docker rmi -f >/dev/null 2>&1 || true
}
server=
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; local_images; rm -rf "$work"' EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

token=$("$carrack" token generate)
start() {
  CARRACK_DATA_DIR="$data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" CARRACK_STORAGE_URL="$storage" \
    CARRACK_META_LOG=bucket CARRACK_META_LOG_SNAPSHOT_EVERY="${SNAPSHOT_EVERY:-10}" \
    CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_GC_INTERVAL=0 \
    "$carrack" >>"$work/carrack.log" 2>&1 &
  server=$!
  for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && return; sleep 0.2; done
  tail -20 "$work/carrack.log"
  fail "carrack did not start"
}
stop() {
  kill -TERM "$server"
  wait "$server" || true
}
api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
# Everything the management API reports, in a stable order: registries,
# packages, versions with their digests and yank state, tags, tokens, and the
# org's audit chain.
state() {
  api GET /orgs/acme/registries | jq -S '[.[] | {slug, format, id}] | sort_by(.slug)'
  for registry in c js crates; do
    api GET "/orgs/acme/registries/$registry/packages?limit=1000" | jq -r '.packages[].name' | sort | while read -r package; do
      local encoded=${package//\//%2F}
      echo "$registry/$package"
      api GET "/orgs/acme/registries/$registry/packages/$encoded/versions" |
        jq -S '[.[] | {id, version, digest, yanked}] | sort_by(.version)'
      api GET "/orgs/acme/registries/$registry/packages/$encoded/tags" | jq -S '[.[] | {name, version_id}] | sort_by(.name)'
    done
  done
  api GET /orgs/acme/tokens | jq -S '[.[] | {id, name}] | sort_by(.id)'
  api GET '/orgs/acme/audit?limit=1000' | jq -S '[.[] | {id, action, target, hash}]'
}

start
step "set up registries and a writer token"
for registry in 'c oci' 'js npm' 'crates cargo'; do
  set -- $registry
  api POST /orgs/acme/registries "{\"slug\":\"$1\",\"format\":\"$2\"}" >/dev/null
done
writer=$(api POST /orgs/acme/tokens \
  '{"name":"writer","grants":[{"registries":"*","actions":["read","write","delete"]}]}' | jq -r .secret)

step "docker: push two images"
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG" "$work/images"
# Keep buildx: the legacy builder is deprecated and hangs on some engines.
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
echo "$writer" | docker login "$host" -u ci --password-stdin
for name in one two; do
  mkdir -p "$work/images/$name"
  echo "$name" >"$work/images/$name/name.txt"
  printf 'FROM scratch\nCOPY name.txt /name.txt\n' >"$work/images/$name/Dockerfile"
  docker build -q -t "$host/acme/c/app:$name" "$work/images/$name" >/dev/null
  docker push -q "$host/acme/c/app:$name"
done
pushed_one=$(docker inspect --format '{{index .RepoDigests 0}}' "$host/acme/c/app:one")

step "npm: publish three versions and move a dist-tag"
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
for version in 1.0.0 1.1.0 1.2.0; do npm_publish carrack-durable "$version"; done
npm dist-tag add carrack-durable@1.0.0 stable >/dev/null
npm unpublish carrack-durable@1.2.0 >/dev/null

step "cargo: publish two versions and yank one"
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
for version in 0.1.0 0.1.1 0.2.0; do
  cat >"$work/crate/Cargo.toml" <<EOF
[package]
name = "carrack-durable"
version = "$version"
edition = "2021"
license = "MIT"
description = "Carrack metadata durability e2e crate"
EOF
  echo "pub fn version() -> &'static str { \"$version\" }" >"$work/crate/src/lib.rs"
  (cd "$work/crate" && cargo publish -q --registry acme --allow-dirty)
done
cargo yank -q --registry acme carrack-durable@0.2.0

api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken before the wipe"
state >"$work/before.json"
echo "$(api GET '/orgs/acme/audit?limit=1000' | jq length) audit events"

# Every image, package, and crate published above is served and installs.
check_clients() {
  local_images
  docker pull -q "$host/acme/c/app:one" >/dev/null
  docker pull -q "$host/acme/c/app:two" >/dev/null
  [ "$(docker inspect --format '{{index .RepoDigests 0}}' "$host/acme/c/app:one")" = "$pushed_one" ] ||
    fail "app:one pulled a different manifest"

  export npm_config_cache="$work/npm-cache-$1"
  rm -rf "$work/npm-app" && mkdir -p "$work/npm-app"
  (
    cd "$work/npm-app"
    echo '{"name":"app","version":"0.0.0"}' >package.json
    npm install -s carrack-durable@latest
    test "$(node -p 'require("carrack-durable")()')" = "carrack-durable ${2:-1.1.0}" || fail "latest did not install"
    npm install -s carrack-durable@stable
    test "$(node -p 'require("carrack-durable")()')" = "carrack-durable 1.0.0" || fail "stable did not install"
    if npm install -s carrack-durable@1.2.0 2>/dev/null; then fail "unpublished 1.2.0 installed"; fi
  )

  rm -rf "$work/consumer" "$CARGO_HOME/registry"
  mkdir -p "$work/consumer/src"
  printf '[package]\nname = "consumer"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[dependencies]\ncarrack-durable = { version = "0.1", registry = "acme" }\n' >"$work/consumer/Cargo.toml"
  echo 'fn main() { println!("{}", carrack_durable::version()); }' >"$work/consumer/src/main.rs"
  [ "$(cd "$work/consumer" && cargo run -q)" = 0.1.1 ] || fail "0.1.1 did not build"
  curl -sf -H "Authorization: $writer" "$base/cargo/acme/crates/index/ga/nt/carrack-durable" |
    jq -se 'map(select(.vers == "0.2.0"))[0].yanked == true' >/dev/null || fail "0.2.0 is not yanked"
}
check_clients before

step "delete the data directory and restart"
stop
rm -rf "$data"
start
grep -q "restored metadata from the bucket" "$work/carrack.log" || fail "carrack did not restore"
grep "restored metadata from the bucket" "$work/carrack.log" | tail -1

step "the restored carrack reports the same state"
state >"$work/after.json"
diff "$work/before.json" "$work/after.json" || fail "state differs after the restore (< before, > after)"
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken after the restore"
echo "registries, versions, tags, tokens, and $(api GET '/orgs/acme/audit?limit=1000' | jq length) audit events match"

step "everything pulls, installs, and builds"
check_clients after

step "the restored carrack keeps writing, and a second wipe restores that too"
npm_publish carrack-durable 2.0.0
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken after writing"
state >"$work/before-second.json"
stop
rm -rf "$data"
start
state >"$work/after-second.json"
diff "$work/before-second.json" "$work/after-second.json" || fail "state differs after the second restore"
check_clients second 2.0.0
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken after the second restore"

echo
echo "meta log e2e passed"
