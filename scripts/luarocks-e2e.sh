#!/usr/bin/env bash
# Drives the real luarocks client (3.x, on Lua 5.1 and 5.4, in a container) against a fresh Carrack: upload rocks
# with `luarocks upload` (luarocks.org's API, over LuaSocket on 5.4 and curl on 5.1), install them with a dependency
# on luarocks.org resolved through a pull-through cache, filter the Lua 5.1 and 5.4 manifests by each rock's `lua`
# dependency, add a binary rock with a plain PUT, refuse bad keys, read-only tokens, and replaced or deleted
# versions, and check that a deleted version leaves the manifest.
# Needs docker, curl, jq, unzip, network access (luarocks.org and Alpine's packages), and a built carrack
# (cargo build -p carrack-server). NAME prefixes the container names (default carrack-luarocks-e2e).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5381}
name=${NAME:-carrack-luarocks-e2e}
image=$name
base="http://localhost:$port"
work=$(mktemp -d)
chmod 755 "$work"
cleanup() {
  { kill "$server" && wait "$server"; } 2>/dev/null || true
  if [ -n "${KEEP:-}" ]; then echo "kept $work"; return; fi
  # Files the container wrote belong to this user; the image is kept for the next run.
  rm -rf "$work" 2>/dev/null || docker run --rm -v "$work:/work" "$image" rm -rf /work/home /work/trees 2>/dev/null || true
  rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' TERM INT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# The containers reach Carrack on the host: through the host network on Linux, and through
# host.docker.internal where docker runs in a VM (macOS).
if [ "$(uname)" = Linux ]; then
  network=(--network host)
  registry_host="localhost:$port"
else
  network=(--add-host host.docker.internal:host-gateway)
  registry_host="host.docker.internal:$port"
fi

docker build -q -t "$image" - >/dev/null <<'EOF'
FROM alpine:3.22
RUN apk add --no-cache lua5.1 lua5.4 luarocks5.1 luarocks5.4 lua5.4-socket curl zip unzip
EOF

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)" \
  "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
api POST /orgs/acme/registries '{"slug":"rocks","format":"luarocks"}' >/dev/null
api POST /orgs/acme/registries \
  '{"slug":"luarocks-org","format":"luarocks","upstream":{"url":"https://luarocks.org","ttl":"1h"}}' >/dev/null
writer=$(api POST /orgs/acme/tokens \
  '{"name":"writer","grants":[{"registries":"rocks","actions":["read","write"]},{"registries":"luarocks-org","actions":["read"]}]}' |
  jq -r .secret)
reader=$(api POST /orgs/acme/tokens \
  '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)

hosted="http://$registry_host/luarocks/acme/rocks"
hosted_auth="http://token:$writer@$registry_host/luarocks/acme/rocks"
cache_auth="http://token:$writer@$registry_host/luarocks/acme/luarocks-org"

mkdir -p "$work/home" "$work/src" "$work/trees"
# Runs a command in the client container as this user, with /work shared and a fresh luarocks download cache, so
# every install reads the current manifests.
lr() {
  rm -rf "$work/home/cache"
  docker run --rm --name "$name-$RANDOM" "${network[@]}" --user "$(id -u):$(id -g)" -e HOME=/work/home -e USER=e2e \
    -v "$work:/work" -w /work/src "$image" "$@"
}
for lua in 5.1 5.4; do
  cat >"$work/config-$lua.lua" <<EOF
rocks_servers = { "$cache_auth" }
local_cache = "/work/home/cache"
EOF
done
config() { echo "LUAROCKS_CONFIG=/work/config-$1.lua"; }

# A pure-Lua rock: a rockspec, and a source tarball it points at. Each call writes a new directory and sets `spec` to
# the rockspec's path in the container: docker on macOS can serve a container stale contents of a rewritten file.
calls=0
rock() {
  local package=$1 version=$2 deps=$3 body=$4 summary=${5:-} dir="$1-${2%-*}"
  calls=$((calls + 1))
  local out="$work/src/$calls"
  mkdir -p "$out/$dir"
  printf '%s\n' "$body" >"$out/$dir/${package//-/_}.lua"
  (cd "$out" && tar czf "$dir.tar.gz" "$dir")
  cat >"$out/$package-$version.rockspec" <<EOF
package = "$package"
version = "$version"
source = { url = "file:///work/src/$calls/$dir.tar.gz", dir = "$dir" }
description = { summary = "Carrack LuaRocks e2e rock $summary", license = "MIT" }
dependencies = { $deps }
build = { type = "builtin", modules = { ["${package//-/_}"] = "${package//-/_}.lua" } }
EOF
  spec="/work/src/$calls/$package-$version.rockspec"
}

step "anonymous requests to the private registry are refused"
status=$(curl -s -o /dev/null -w '%{http_code}' "$base/luarocks/acme/rocks/manifest-5.4")
[ "$status" = 401 ] || fail "anonymous manifest returned $status"

step "luarocks upload with an unknown key is refused"
rock carrack-e2e-base 1.0-1 '"lua >= 5.1"' 'return { version = function() return "base 1.0" end }'
if lr luarocks-5.4 upload --server="$hosted" --temp-key=cks_nope "$spec" >"$work/badkey.out" 2>&1; then
  fail "an unknown key uploaded"
fi
cat "$work/badkey.out"
grep -q "Invalid key" "$work/badkey.out" || fail "expected Invalid key"

step "a read-only token cannot upload"
if lr luarocks-5.4 upload --server="$hosted" --temp-key="$reader" "$spec" >"$work/reader.out" 2>&1; then
  fail "a read-only token uploaded"
fi
cat "$work/reader.out"
grep -q "cannot write" "$work/reader.out" || fail "expected the token to be refused"

step "luarocks upload (LuaSocket, Lua 5.4) sends the rockspec and a packed source rock, saving the key"
lr luarocks-5.4 upload --server="$hosted" --api-key="$writer" "$spec"
grep -q "$writer" "$work/home/.luarocks/upload_config.lua" 2>/dev/null ||
  ls "$work/home"/.luarocks/ "$work/home"/.config/luarocks/ 2>/dev/null

step "luarocks upload (curl, Lua 5.1) of a rock depending on it and on inspect from luarocks.org"
rock carrack-e2e-app 1.0-1 '"lua >= 5.1", "carrack-e2e-base >= 1.0", "inspect >= 3.1"' \
  'local base, inspect = require("carrack_e2e_base"), require("inspect")
return { describe = function() return "app uses " .. base.version() .. " and " .. inspect({ 1 }) end }'
lr luarocks-5.1 upload --server="$hosted" --temp-key="$writer" "$spec"

step "base 1.1-1, and a rock only for Lua 5.1"
rock carrack-e2e-base 1.1-1 '"lua >= 5.1"' 'return { version = function() return "base 1.1" end }'
lr luarocks-5.4 upload --server="$hosted" --temp-key="$writer" "$spec"
base11=$spec
rock carrack-e2e-legacy 1.0-1 '"lua ~> 5.1"' 'return { legacy = true }'
lr luarocks-5.4 upload --server="$hosted" --temp-key="$writer" "$spec"

step "uploading an existing revision is refused: by the client, and with --force by the server"
if lr luarocks-5.4 upload --server="$hosted" --temp-key="$writer" "$base11" >"$work/again.out" 2>&1; then
  fail "the client uploaded an existing revision"
fi
grep -q "already exists" "$work/again.out" || { cat "$work/again.out"; fail "expected the client's refusal"; }
rock carrack-e2e-base 1.1-1 '"lua >= 5.1"' 'return { version = function() return "base 1.1, changed" end }' changed
if lr luarocks-5.4 upload --force --server="$hosted" --temp-key="$writer" "$spec" >"$work/force.out" 2>&1; then
  fail "a changed rockspec replaced a published revision"
fi
cat "$work/force.out"
grep -q "increment the revision" "$work/force.out" || fail "expected the server's refusal"

step "the manifests list each version's files and filter by Lua version"
manifest() { curl -sf -u "token:$writer" "$base/luarocks/acme/rocks/$1"; }
manifest manifest-5.4 | tee "$work/manifest-5.4"
grep -q '\["carrack-e2e-legacy"\]' "$work/manifest-5.4" && fail "manifest-5.4 lists the Lua 5.1 rock"
grep -A7 '\["1.1-1"\]' "$work/manifest-5.4" | grep -q 'arch = "src"' || fail "manifest-5.4 lacks base 1.1-1's source rock"
manifest manifest-5.1 | grep -q '\["carrack-e2e-legacy"\]' || fail "manifest-5.1 lacks the Lua 5.1 rock"
manifest manifest | grep -q '\["carrack-e2e-legacy"\]' || fail "the full manifest lacks the Lua 5.1 rock"
manifest manifest-5.4.json | jq -e '.repository["carrack-e2e-app"]["1.0-1"] == [{"arch":"rockspec"},{"arch":"src"}]' >/dev/null ||
  fail "manifest-5.4.json is wrong"
manifest manifest-5.1.zip >"$work/m.zip"
unzip -p "$work/m.zip" manifest-5.1 | grep -q '\["carrack-e2e-legacy"\]' || fail "manifest-5.1.zip is wrong"
headers=$(curl -s -o /dev/null -D - -u "token:$writer" "$base/luarocks/acme/rocks/manifest-5.4")
modified=$(echo "$headers" | tr -d '\r' | sed -n 's/^last-modified: //Ip')
status=$(curl -s -o /dev/null -w '%{http_code}' -u "token:$writer" -H "If-Modified-Since: $modified" \
  "$base/luarocks/acme/rocks/manifest-5.4")
[ "$status" = 304 ] || fail "If-Modified-Since returned $status"

for lua in 5.4 5.1; do
  step "luarocks-$lua install --server, with inspect resolved through the luarocks.org cache"
  lr env "$(config $lua)" "luarocks-$lua" --tree "/work/trees/$lua" install --server="$hosted_auth" carrack-e2e-app
  out=$(lr "lua$lua" -e "package.path = '/work/trees/$lua/share/lua/$lua/?.lua;/work/trees/$lua/share/lua/$lua/?/init.lua;' .. package.path" \
    -e 'print(require("carrack_e2e_app").describe())')
  echo "$out"
  [ "$out" = "app uses base 1.1 and { 1 }" ] || fail "expected base 1.1 on Lua $lua"
done

step "the Lua 5.1 rock installs on 5.1 and is not found on 5.4"
lr env "$(config 5.1)" luarocks-5.1 --tree /work/trees/legacy install --server="$hosted_auth" carrack-e2e-legacy
if lr env "$(config 5.4)" luarocks-5.4 --tree /work/trees/legacy54 install --server="$hosted_auth" carrack-e2e-legacy \
  >"$work/legacy.out" 2>&1; then
  fail "the Lua 5.1 rock installed on 5.4"
fi
cat "$work/legacy.out"
grep -qi "no results" "$work/legacy.out" || fail "expected no results on 5.4"

step "the cache recorded what luarocks.org served"
api GET /orgs/acme/registries/luarocks-org/packages | jq -r '.packages[].name' | tee "$work/cached"
grep -qx inspect "$work/cached" || fail "inspect was not cached"
curl -s -o /dev/null -D - -u "token:$writer" "$base/luarocks/acme/luarocks-org/manifest-5.4.zip" | tr -d '\r' |
  grep -qi '^x-carrack-cache: \(hit\|revalidated\)' || fail "the upstream manifest was not cached"

step "a binary rock packed from the installed tree, uploaded with a plain PUT"
lr env "$(config 5.4)" luarocks-5.4 --tree /work/trees/5.4 pack carrack-e2e-base 1.1-1
ls "$work/src"/carrack-e2e-base-1.1-1.*.rock
binary=$(cd "$work/src" && ls carrack-e2e-base-1.1-1.*.rock | grep -v src.rock | head -1)
status=$(curl -s -o "$work/put.out" -w '%{http_code}' -X PUT -H "Authorization: Bearer $writer" \
  --data-binary "@$work/src/$binary" "$base/luarocks/acme/rocks/$binary")
[ "$status" = 201 ] || { cat "$work/put.out"; fail "PUT of $binary returned $status"; }
status=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $reader" \
  --data-binary "@$work/src/$binary" "$base/luarocks/acme/rocks/$binary")
[ "$status" = 403 ] || fail "a read-only PUT returned $status"
arch=${binary#carrack-e2e-base-1.1-1.}
arch=${arch%.rock}
manifest manifest-5.4 | grep -A8 '\["1.1-1"\]' | grep -q "arch = \"$arch\"" || fail "the manifest lacks the $arch rock"
lr env "$(config 5.4)" luarocks-5.4 --tree /work/trees/binary install --server="$hosted_auth" carrack-e2e-base 1.1-1 \
  | tee "$work/binary.out"
grep -q "GET /luarocks/acme/rocks/$binary\|$binary" "$work/carrack.log" "$work/binary.out" >/dev/null ||
  fail "the binary rock was not downloaded"

step "a deleted version leaves the manifest, and its number cannot be uploaded again"
api DELETE /orgs/acme/registries/rocks/packages/carrack-e2e-base/versions/1.1-1 >/dev/null
manifest manifest-5.4 | grep -q '\["1.1-1"\]' && fail "the deleted version is still in the manifest"
if lr env "$(config 5.4)" luarocks-5.4 --tree /work/trees/deleted install --server="$hosted_auth" carrack-e2e-base 1.1-1 \
  >"$work/deleted-install.out" 2>&1; then
  fail "the deleted version installed"
fi
grep -qi "no results" "$work/deleted-install.out" || { cat "$work/deleted-install.out"; fail "expected no results"; }
lr env "$(config 5.4)" luarocks-5.4 --tree /work/trees/deleted install --server="$hosted_auth" carrack-e2e-base
if lr luarocks-5.4 upload --server="$hosted" --temp-key="$writer" "$base11" >"$work/deleted.out" 2>&1; then
  fail "a deleted version was uploaded again"
fi
cat "$work/deleted.out"
grep -q "a deleted version cannot be uploaded again" "$work/deleted.out" || fail "unexpected error for the deleted version"

step "search and sizes"
api GET "/orgs/acme/packages?q=e2e-app" | jq -e '.packages | map(.name) | index("carrack-e2e-app") != null' >/dev/null ||
  fail "search missed carrack-e2e-app"
api GET /orgs/acme/registries/rocks/packages/carrack-e2e-app/versions | tee "$work/versions.json" |
  jq -e '.[0].metadata.files.src.size > 0 and .[0].total_size > .[0].size' >/dev/null ||
  fail "the version lacks its source rock or its size"

step "audit chain"
api GET /orgs/acme/audit | jq -r '.[] | "\(.action) \(.target) \(.details.file // "")"'
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"
grep -q "$writer" "$work/carrack.log" && fail "the API key was logged"

echo
echo "luarocks e2e passed"
