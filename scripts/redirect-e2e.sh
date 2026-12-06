#!/usr/bin/env bash
# Redirected downloads end to end with the real clients: carrack with
# CARRACK_STORAGE_REDIRECTS=on answers blob, tarball, and .crate downloads with
# a 307 to a presigned URL, and docker (including a multi-arch image), npm,
# cargo, and go fetch the bytes from the bucket. Carrack's own response bytes, counted
# by a proxy in front of it, stay near zero while the clients pull megabytes.
# Then: a denied pull never gets a URL, ranges and HEAD stay local, a URL
# covers only its object and expires with its TTL, and a CDN in front of the
# bucket (CARRACK_STORAGE_PUBLIC_BASE_URL, a Host-rewriting proxy here) serves
# the pulls.
# Needs object storage that presigns (MinIO: CARRACK_STORAGE_URL=s3://bucket/prefix
# with AWS_ENDPOINT, AWS_ALLOW_HTTP, AWS_REGION, and keys), docker, node, cargo,
# go, jq, and a built carrack (cargo build -p carrack-server). AWS_ENDPOINT should use
# a different host name than localhost: npm keeps its token on redirects to the
# same host name, and the bucket refuses a request carrying two credentials.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5161}
proxy_port=$((port + 1))
cdn_port=$((port + 2))
host="localhost:$proxy_port"
base="http://$host"
storage=${CARRACK_STORAGE_URL:?set CARRACK_STORAGE_URL to an s3:// URL (and AWS_* for it)}
endpoint=${AWS_ENDPOINT:?set AWS_ENDPOINT to the bucket endpoint}
endpoint_host=${endpoint#*://}
endpoint_host=${endpoint_host%%/*}
work=$(mktemp -d)
local_images() {
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$host/" | xargs docker rmi -f >/dev/null 2>&1 || true
}
server=
proxies=()
cleanup() {
  local status=$?
  # On failure, the CDN's last requests show what the bucket answered.
  [ "$status" -eq 0 ] || docker exec "$cdn" tail -5 /tmp/cdn.bytes.log 2>/dev/null || true
  [ "$status" -eq 0 ] || cp "$work/carrack.log" "${KEEP_LOG:-/dev/null}" 2>/dev/null || true
  docker rm -f "$cdn" "$cdn-check" >/dev/null 2>&1 || true
  { kill "$server" && wait "$server"; } 2>/dev/null || true
  kill "${proxies[@]}" 2>/dev/null || true
  local_images
  rm -rf "$work"
}
cdn=
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# Counts the bytes it sends back to clients into a file. tcp forwards
# connections as they are; http forwards requests with the Host header the
# target signed for, as a CDN in front of a bucket does.
cat >"$work/proxy.mjs" <<'EOF'
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
const [mode, listen, target, counter, signedHost] = process.argv.slice(2);
const [targetHost, targetPort] = target.split(":");
let sent = 0;
setInterval(() => fs.writeFileSync(counter, String(sent)), 50);
if (mode === "tcp") {
  net.createServer((client) => {
    const upstream = net.connect(Number(targetPort), targetHost);
    upstream.on("data", (chunk) => { sent += chunk.length; });
    client.pipe(upstream);
    upstream.pipe(client);
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
  }).listen(Number(listen), "127.0.0.1");
} else {
  http.createServer((req, res) => {
    const headers = { ...req.headers, host: signedHost };
    const options = { host: targetHost, port: Number(targetPort), method: req.method, path: req.url, headers };
    const forward = http.request(options, (answer) => {
      res.writeHead(answer.statusCode, answer.headers);
      let bytes = 0;
      answer.on("data", (chunk) => { sent += chunk.length; bytes += chunk.length; });
      answer.on("end", () => fs.appendFileSync(`${counter}.log`, `${answer.statusCode} ${bytes} ${req.method} ${req.url}\n`));
      answer.pipe(res);
    });
    forward.on("error", (err) => { res.writeHead(502); res.end(String(err)); });
    req.pipe(forward);
  }).listen(Number(listen), "127.0.0.1");
}
EOF
node "$work/proxy.mjs" tcp "$proxy_port" "127.0.0.1:$port" "$work/carrack.bytes" &
proxies+=($!)
# The CDN runs in a container on the host network, so the docker daemon (which
# may run in a VM with its own loopback) reaches it at the same address as
# everything else, and it reaches the bucket the way the daemon does.
cdn=${CDN_CONTAINER:-carrack-redirect-cdn-$cdn_port}
docker rm -f "$cdn" >/dev/null 2>&1 || true
docker create --name "$cdn" --network host node:24-alpine \
  node /proxy.mjs http "$cdn_port" "$endpoint_host" /tmp/cdn.bytes "$endpoint_host" >/dev/null
docker cp -q "$work/proxy.mjs" "$cdn:/proxy.mjs"
docker start "$cdn" >/dev/null
counted() { sleep 0.3; cat "$1"; }
cdn_counted() { sleep 0.3; docker exec "$cdn" cat /tmp/cdn.bytes; }

token=$("$carrack" token generate)
start() {
  CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" CARRACK_STORAGE_URL="$storage" \
    CARRACK_STORAGE_REDIRECTS=on CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_GC_INTERVAL=0 \
    "$@" "$carrack" >>"$work/carrack.log" 2>&1 &
  server=$!
  for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && return; sleep 0.2; done
  tail -20 "$work/carrack.log"
  fail "carrack did not start"
}
restart() {
  kill -TERM "$server"
  wait "$server" || true
  start "$@"
}
api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
redirect_of() {
  curl -s -o /dev/null -w '%{redirect_url}' -u "ci:$writer" "$base/v2/acme/c/app/blobs/$1"
}

start env
grep -q "redirecting blob downloads to presigned URLs" "$work/carrack.log" || fail "redirects are not on"
step "set up registries, a writer token, and a token for another registry"
for registry in 'c oci' 'js npm' 'crates cargo' 'other oci'; do
  set -- $registry
  api POST /orgs/acme/registries "{\"slug\":\"$1\",\"format\":\"$2\"}" >/dev/null
done
# The go command sends credentials only over HTTPS, so its registry is public.
api POST /orgs/acme/registries '{"slug":"mods","format":"go","visibility":"public"}' >/dev/null
writer=$(api POST /orgs/acme/tokens \
  '{"name":"writer","grants":[{"registries":"*","actions":["read","write"]}]}' | jq -r .secret)
outsider=$(api POST /orgs/acme/tokens \
  '{"name":"outsider","grants":[{"registries":"other","actions":["read"]}]}' | jq -r .secret)

step "docker: push two multi-arch images (4 MiB of random layer per platform)"
# Docker configs holding a token for carrack. They are written rather than made
# with docker login, which would keep the token in the desktop keychain, where
# the second login would replace the first.
docker_config() {
  mkdir -p "$1"
  printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$host" "$(printf 'ci:%s' "$2" | base64 | tr -d '\n')" >"$1/config.json"
  # Keep buildx: the legacy builder is deprecated and hangs on some engines.
  [ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$1/cli-plugins"
  return 0
}
export DOCKER_CONFIG="$work/docker"
docker_config "$DOCKER_CONFIG" "$writer"
image="$host/acme/c/app"
sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
# Images are pushed over HTTP rather than built, so the daemon has none of
# their layers and every pull downloads them.
push_blob() {
  local location
  location=$(curl -sf -o /dev/null -w '%header{location}' -u "ci:$writer" -X POST "$base/v2/acme/c/app/blobs/uploads/")
  case $location in *\?*) location="$location&" ;; *) location="$location?" ;; esac
  curl -sf -o /dev/null -u "ci:$writer" -X PUT -H 'content-type: application/octet-stream' \
    --data-binary "@$1" "$base${location}digest=sha256:$(sha256 "$1")" || fail "pushing $1 failed"
}
push_manifest() {
  curl -sf -o /dev/null -u "ci:$writer" -X PUT -H "content-type: $2" --data-binary "@$3" \
    "$base/v2/acme/c/app/manifests/$1" || fail "pushing manifest $1 failed"
}
for round in direct cdn; do
  entries=
  for arch in amd64 arm64; do
    dir="$work/images/$round-$arch"
    mkdir -p "$dir/root"
    head -c 4194304 /dev/urandom >"$dir/root/data.bin"
    echo "$arch" >"$dir/root/arch.txt"
    tar -C "$dir/root" -cf "$dir/layer.tar" data.bin arch.txt
    gzip -nc "$dir/layer.tar" >"$dir/layer.tar.gz"
    printf '{"architecture":"%s","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' \
      "$arch" "$(sha256 "$dir/layer.tar")" >"$dir/config.json"
    push_blob "$dir/layer.tar.gz"
    push_blob "$dir/config.json"
    printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":%d}]}' \
      "$(sha256 "$dir/config.json")" "$(wc -c <"$dir/config.json")" \
      "$(sha256 "$dir/layer.tar.gz")" "$(wc -c <"$dir/layer.tar.gz")" >"$dir/manifest.json"
    push_manifest "$round-$arch" application/vnd.oci.image.manifest.v1+json "$dir/manifest.json"
    entries="$entries${entries:+,}$(printf '{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%d,"platform":{"architecture":"%s","os":"linux"}}' \
      "$(sha256 "$dir/manifest.json")" "$(wc -c <"$dir/manifest.json")" "$arch")"
  done
  printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[%s]}' "$entries" \
    >"$work/images/$round-index.json"
  push_manifest "$round" application/vnd.oci.image.index.v1+json "$work/images/$round-index.json"
done

step "npm and cargo: publish a package and a crate (1 MiB of random data each)"
printf 'registry=%s/npm/acme/js/\n//%s/npm/acme/js/:_authToken=%s\n' "$base" "$host" "$writer" >"$work/npmrc"
export npm_config_userconfig="$work/npmrc" npm_config_cache="$work/npm-publish-cache"
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
mkdir -p "$work/npm/pkg"
printf '{"name":"carrack-redirect","version":"1.0.0","main":"index.js","license":"MIT"}\n' >"$work/npm/pkg/package.json"
echo 'module.exports = () => "carrack-redirect 1.0.0";' >"$work/npm/pkg/index.js"
head -c 1048576 /dev/urandom >"$work/npm/pkg/data.bin"
(cd "$work/npm/pkg" && npm publish >/dev/null)

export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME" "$work/crate/src"
cat >"$CARGO_HOME/config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+$base/cargo/acme/crates/index/"
EOF
echo "$writer" | cargo login -q --registry acme
cat >"$work/crate/Cargo.toml" <<EOF
[package]
name = "carrack-redirect"
version = "0.1.0"
edition = "2021"
license = "MIT"
description = "Carrack redirect e2e crate"
EOF
echo 'pub fn version() -> &'"'"'static str { "0.1.0" }' >"$work/crate/src/lib.rs"
head -c 1048576 /dev/urandom >"$work/crate/data.bin"
(cd "$work/crate" && cargo publish -q --registry acme --allow-dirty)
mkdir -p "$work/gomod"
printf 'module corp.example/redirect\n\ngo 1.22\n' >"$work/gomod/go.mod"
printf 'package redirect\n' >"$work/gomod/redirect.go"
head -c 1048576 /dev/urandom >"$work/gomod/data.bin"
"$carrack" go publish --registry "$base/go/acme/mods" --token "$writer" --version v1.0.0 "$work/gomod" >/dev/null

# Pulls round $1's image (both platforms), installs the package, and builds the
# crate, from empty caches.
consume() {
  local_images
  for arch in amd64 arm64; do
    docker pull -q --platform "linux/$arch" "$image:$1" >/dev/null
    # Read the platform's own layer back: image inspect reports whichever
    # platform the store prefers, not the one just pulled.
    docker create -q --name "$cdn-check" --platform "linux/$arch" "$image:$1" /none >/dev/null
    [ "$(docker cp "$cdn-check:/arch.txt" - | tar -xO)" = "$arch" ] || fail "the $arch pull got another platform"
    docker rm "$cdn-check" >/dev/null
  done
  export npm_config_cache="$work/npm-cache-$1"
  rm -rf "$work/npm-app" && mkdir -p "$work/npm-app"
  (
    cd "$work/npm-app"
    echo '{"name":"app","version":"0.0.0"}' >package.json
    npm install -s carrack-redirect@1.0.0
    test "$(node -p 'require("carrack-redirect")()')" = "carrack-redirect 1.0.0" || fail "npm did not install"
    cmp -s node_modules/carrack-redirect/data.bin "$work/npm/pkg/data.bin" || fail "npm installed other bytes"
  )
  rm -rf "$work/consumer" "$CARGO_HOME/registry"
  mkdir -p "$work/consumer/src"
  printf '[package]\nname = "consumer"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[dependencies]\ncarrack-redirect = { version = "0.1", registry = "acme" }\n' >"$work/consumer/Cargo.toml"
  echo 'fn main() { println!("{}", carrack_redirect::version()); }' >"$work/consumer/src/main.rs"
  [ "$(cd "$work/consumer" && cargo run -q)" = 0.1.0 ] || fail "the crate did not build"
  local module
  module=$(GOPATH="$work/gopath" GOCACHE="$work/gocache" GOMODCACHE="$work/gomodcache-$1" GOFLAGS=-modcacherw \
    GOPROXY="$base/go/acme/mods" GONOSUMDB=corp.example GOTOOLCHAIN=local \
    go mod download -json corp.example/redirect@v1.0.0) || fail "go mod download failed: $module"
  cmp -s "$(echo "$module" | jq -r .Dir)/data.bin" "$work/gomod/data.bin" || fail "go downloaded other bytes"
}
# A 4 MiB layer for each platform, and 1 MiB each for the tarball, the crate, and the module zip.
pulled=$((11 * 1048576))
budget=$((256 * 1024))

step "docker pull (both platforms), npm install, cargo build, and go mod download with redirects"
before=$(counted "$work/carrack.bytes")
consume direct
sent=$(($(counted "$work/carrack.bytes") - before))
echo "carrack sent $sent bytes while the clients fetched at least $pulled bytes of blobs"
[ "$sent" -lt "$budget" ] || fail "carrack sent $sent bytes, more than $budget: downloads were not redirected"

step "a denied pull never gets a URL"
layer=$(curl -sf -u "ci:$writer" -H 'accept: application/vnd.oci.image.manifest.v1+json' "$base/v2/acme/c/app/manifests/direct-amd64" |
  jq -r '.layers | max_by(.size) | .digest')
for credential in "ci:$outsider" ""; do
  headers=$(curl -s -o "$work/denied.body" -D - ${credential:+-u "$credential"} "$base/v2/acme/c/app/blobs/$layer")
  status=$(echo "$headers" | head -1 | cut -d' ' -f2)
  [ "$status" = 401 ] || [ "$status" = 403 ] || fail "a denied blob GET answered $status"
  ! echo "$headers" | grep -qi '^location:' || fail "a denied blob GET got a Location"
  ! grep -q "$endpoint_host" "$work/denied.body" || fail "a denied blob GET named the bucket"
done
docker_config "$work/outsider-docker" "$outsider"
local_images
if DOCKER_CONFIG="$work/outsider-docker" docker pull -q "$image:direct" >/dev/null 2>&1; then
  fail "a denied docker pull succeeded"
fi
echo "denied and anonymous GETs get 401/403 with no Location; docker pull with the outsider token fails"

step "HEAD and ranges are served by carrack; a GET redirects to one object for the TTL"
curl -sfI -u "ci:$writer" "$base/v2/acme/c/app/blobs/$layer" | grep -q '^HTTP/1.1 200' || fail "HEAD was not served"
[ "$(curl -sf -u "ci:$writer" -H 'range: bytes=0-9' "$base/v2/acme/c/app/blobs/$layer" | wc -c | tr -d ' ')" = 10 ] ||
  fail "a range was not served"
location=$(redirect_of "$layer")
case $location in "$endpoint"/*X-Amz-Expires=300*) ;; *) fail "unexpected Location $location" ;; esac
[ "$(curl -sf -m 60 "$location" | shasum -a 256 | cut -d' ' -f1)" = "${layer#sha256:}" ] || fail "the URL served other bytes"
other=$(curl -sf -u "ci:$writer" -H 'accept: application/vnd.oci.image.manifest.v1+json' "$base/v2/acme/c/app/manifests/direct-arm64" |
  jq -r '.layers | max_by(.size) | .digest')
tampered=${location//${layer#sha256:}/${other#sha256:}}
tampered=${tampered//\/${layer:7:2}\//\/${other:7:2}\/}
status=$(curl -s -o /dev/null -w '%{http_code}' "$tampered")
[ "$status" = 403 ] || fail "a URL edited to name another object answered $status"
echo "the Location serves its object, and edited to name another object it is refused (403)"

restart env CARRACK_STORAGE_REDIRECT_TTL=2s
location=$(redirect_of "$layer")
[ "$(curl -s -o /dev/null -w '%{http_code}' "$location")" = 200 ] || fail "a fresh URL failed"
sleep 3
status=$(curl -s -o /dev/null -w '%{http_code}' "$location")
[ "$status" = 403 ] || fail "a URL past its TTL answered $status"
echo "a URL past its 2s TTL is refused (403)"

step "with a CDN in front of the bucket (CARRACK_STORAGE_PUBLIC_BASE_URL)"
restart env CARRACK_STORAGE_PUBLIC_BASE_URL="http://127.0.0.1:$cdn_port"
location=$(redirect_of "$layer")
case $location in "http://127.0.0.1:$cdn_port/"*) ;; *) fail "the Location is not under the CDN" ;; esac
[ "$(curl -sf -m 60 "$location" | shasum -a 256 | cut -d' ' -f1)" = "${layer#sha256:}" ] || fail "the CDN served other bytes"
before=$(counted "$work/carrack.bytes")
cdn_before=$(cdn_counted)
consume cdn
sent=$(($(counted "$work/carrack.bytes") - before))
served=$(($(cdn_counted) - cdn_before))
echo "carrack sent $sent bytes; the CDN served $served bytes"
[ "$sent" -lt "$budget" ] || fail "carrack sent $sent bytes, more than $budget"
[ "$served" -ge "$pulled" ] || fail "the CDN served $served bytes, less than the $pulled pulled"

echo
echo "redirect e2e passed"
