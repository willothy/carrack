#!/usr/bin/env bash
# Runs the real clients through Carrack pull-through caches of the public
# registries: docker pulls library/alpine and both platforms of a multi-arch
# image from Docker Hub, npm installs express from npmjs, and cargo builds a
# project on serde and tokio from crates.io. Each runs twice with empty client
# caches; the second run must be served entirely from Carrack's cache (no new
# cached versions and no upstream fetches in Carrack's log).
# Needs docker, node, cargo, jq, network access, and a built carrack
# (cargo build -p carrack-server). Leaves ~/.docker, ~/.npmrc, and ~/.cargo alone.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5131}
host="localhost:$port"
base="http://$host"
work=$(mktemp -d)
images=()
cleanup() {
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
  "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
api POST /orgs/acme/registries '{"slug":"hub","format":"oci","upstream":{"url":"https://registry-1.docker.io","ttl":"1h"}}' >/dev/null
api POST /orgs/acme/registries '{"slug":"npmjs","format":"npm","upstream":{"url":"https://registry.npmjs.org","ttl":"1h"}}' >/dev/null
api POST /orgs/acme/registries '{"slug":"crates","format":"cargo","upstream":{"url":"https://index.crates.io","ttl":"1h"}}' >/dev/null
reader=$(api POST /orgs/acme/tokens '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)

# Versions the caches recorded, per registry, and upstream fetches in the log.
cached() { api GET "/orgs/acme/audit?action=version.cache&limit=1000" | jq --arg r "acme/$1/" '[.[] | select(.target | startswith($r))] | length'; }
fetches() { grep -c 'from the upstream' "$work/carrack.log" || true; }
# Runs "$2" twice; the second run must add no cached versions and no fetches.
twice() {
  local registry=$1 run=$2
  "$run" first
  local versions=$(cached "$registry") logged=$(fetches)
  echo "first run: $versions versions cached, $logged upstream fetches so far"
  [ "$versions" -gt 0 ] || fail "$registry cached nothing"
  "$run" second
  echo "second run: $(cached "$registry") versions cached, $(fetches) upstream fetches so far"
  [ "$(cached "$registry")" = "$versions" ] || fail "$registry cached new versions on the second run"
  [ "$(fetches)" = "$logged" ] || { grep 'from the upstream' "$work/carrack.log" | tail; fail "$registry fetched from the upstream on the second run"; }
}

step "docker: library/alpine and a multi-arch image through Docker Hub"
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG"
# Keep buildx: without it docker falls back to the legacy builder.
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
echo "$reader" | docker login "$host" -u ci --password-stdin >/dev/null
images=("$host/acme/hub/alpine:3.20" "$host/acme/hub/library/busybox:1.36")
docker_run() {
  for image in "${images[@]}"; do docker rmi -f "$image" >/dev/null 2>&1 || true; done
  docker pull -q "$host/acme/hub/alpine:3.20"
  docker run --rm --name "gant-12-proxy-e2e-$1" "$host/acme/hub/alpine:3.20" cat /etc/alpine-release
  for platform in linux/amd64 linux/arm64; do
    docker rmi -f "$host/acme/hub/library/busybox:1.36" >/dev/null 2>&1 || true
    docker pull -q --platform "$platform" "$host/acme/hub/library/busybox:1.36"
    docker image inspect -f '{{.Os}}/{{.Architecture}}' "$host/acme/hub/library/busybox:1.36" | grep -qx "$platform" ||
      fail "busybox is not $platform"
  done
}
twice hub docker_run
api GET /orgs/acme/registries/hub/packages | jq -r '.packages[].name'

step "npm: install express through npmjs"
printf 'registry=%s/npm/acme/npmjs/\n//%s/npm/acme/npmjs/:_authToken=%s\n' "$base" "$host" "$reader" >"$work/npmrc"
export npm_config_userconfig="$work/npmrc" npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
npm_run() {
  rm -rf "$work/app" && mkdir "$work/app"
  (cd "$work/app" && echo '{"name":"app","version":"0.0.0"}' >package.json &&
    npm_config_cache="$work/npm-cache-$1" npm install --no-audit express@4 >/dev/null &&
    node -e 'const app = require("express")(); console.log("express", require("express/package.json").version, typeof app.listen)')
  grep -q "\"resolved\": \"$base/npm/acme/npmjs/" "$work/app/package-lock.json" || fail "tarballs did not resolve to Carrack"
}
twice npmjs npm_run
echo "packages cached: $(api GET '/orgs/acme/registries/npmjs/packages?limit=1000' | jq '.packages | length')"

step "cargo: build a project on serde and tokio through crates.io"
cat >"$work/cargo-config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.carrack]
index = "sparse+$base/cargo/acme/crates/index/"

[source.crates-io]
replace-with = "carrack"
EOF
mkdir -p "$work/hello/src"
cat >"$work/hello/Cargo.toml" <<'EOF'
[package]
name = "hello"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["rt", "macros"] }
EOF
cat >"$work/hello/src/main.rs" <<'EOF'
#[derive(serde::Serialize)]
struct Greeting { from: &'static str }

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("{}", serde_json::to_string(&Greeting { from: "carrack" }).unwrap());
}
EOF
cargo_run() {
  export CARGO_HOME="$work/cargo-home-$1" CARGO_TARGET_DIR="$work/target-$1" CARGO_REGISTRIES_CARRACK_TOKEN="$reader"
  mkdir -p "$CARGO_HOME" && cp "$work/cargo-config.toml" "$CARGO_HOME/config.toml"
  rm -f "$work/hello/Cargo.lock"
  (cd "$work/hello" && cargo build -q && "$CARGO_TARGET_DIR/debug/hello")
}
twice crates cargo_run

step "audit chain"
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"
echo "proxy e2e passed"
