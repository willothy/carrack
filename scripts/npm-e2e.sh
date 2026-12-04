#!/usr/bin/env bash
# Exercises the npm format with the real npm CLI against a fresh Gantry: publish
# (unscoped and scoped), install, dist-tags, deprecate, unpublish, whoami, and a
# read-only token refused on publish. Needs node and a built `gantry`
# (cargo build -p gantry-server). Leaves ~/.npmrc and the npm cache alone.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
gantry=${GANTRY_BIN:-$root/target/debug/gantry}
port=${PORT:-5066}
work=$(mktemp -d)
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; rm -rf "$work"' EXIT
base="http://localhost:$port"

token=$("$gantry" token generate)
GANTRY_DATA_DIR="$work/data" GANTRY_LISTEN="127.0.0.1:$port" GANTRY_PUBLIC_URL="$base" \
  GANTRY_BOOTSTRAP_TOKEN="$token" GANTRY_DEFAULT_ORG=acme "$gantry" >"$work/gantry.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' -d "$3"
}
secret() { node -pe 'JSON.parse(require("fs").readFileSync(0)).secret'; }
api POST /orgs/acme/registries '{"slug":"js","format":"npm"}' >/dev/null
writer=$(api POST /orgs/acme/tokens '{"name":"ci","grants":[{"registries":"js","actions":["read","write","delete"]}]}' | secret)
reader=$(api POST /orgs/acme/tokens '{"name":"reader","grants":[{"registries":"js","actions":["read"]}]}' | secret)

for who in writer reader; do
  printf 'registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "${!who}" >"$work/$who.npmrc"
done
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
# Separate caches, so installs download what publishes packed instead of reusing it.
as() { local who=$1; shift; npm_config_userconfig="$work/$who.npmrc" npm_config_cache="$work/cache-$who" npm "$@"; }
step() { printf '\n== %s\n' "$*"; }
expect_fail() {
  local pattern=$1; shift
  if output=$("$@" 2>&1); then echo "expected failure: $*"; exit 1; fi
  grep -q -- "$pattern" <<<"$output" || { echo "$output"; echo "missing: $pattern"; exit 1; }
  grep -m1 -- "$pattern" <<<"$output"
}
package() {
  mkdir -p "$work/src/$1"
  cat >"$work/src/$1/package.json"
  echo "$2" >"$work/src/$1/index.js"
}
publish() { (cd "$work/src/$2" && as "$1" publish "${@:3}"); }

step "ping and whoami"
as writer ping
test "$(as writer whoami)" = ci
expect_fail "does not support npm login" as writer login

step "publish gantry-hello 1.0.0, then 1.1.0 under the beta tag"
package hello-1.0.0 'module.exports = () => "hello from 1.0.0";' <<<'{"name":"gantry-hello","version":"1.0.0","main":"index.js"}'
package hello-1.1.0 'module.exports = () => "hello from 1.1.0";' <<<'{"name":"gantry-hello","version":"1.1.0","main":"index.js"}'
publish writer hello-1.0.0
publish writer hello-1.1.0 --tag beta
expect_fail "previously published version" publish writer hello-1.0.0

step "publish the scoped @acme/greet, which depends on gantry-hello"
package greet-1.0.0 'module.exports = () => require("gantry-hello")() + " via @acme/greet";' \
  <<<'{"name":"@acme/greet","version":"1.0.0","main":"index.js","dependencies":{"gantry-hello":"^1.0.0"}}'
publish writer greet-1.0.0

step "a read-only token cannot publish"
package greet-1.0.1 'module.exports = () => "nope";' <<<'{"name":"@acme/greet","version":"1.0.1","main":"index.js"}'
expect_fail "E403" publish reader greet-1.0.1

step "install both in a fresh project with the read-only token"
mkdir "$work/app"
(cd "$work/app" && echo '{"name":"app","version":"0.0.0"}' >package.json && as reader install @acme/greet)
test "$(cd "$work/app" && node -p 'require("@acme/greet")()')" = "hello from 1.0.0 via @acme/greet"
(cd "$work/app" && as reader install gantry-hello@beta)
test "$(cd "$work/app" && node -p 'require("gantry-hello")()')" = "hello from 1.1.0"

step "dist-tags"
as writer dist-tag add gantry-hello@1.0.0 stable
as writer dist-tag ls gantry-hello
test "$(as reader view gantry-hello dist-tags.stable)" = 1.0.0
as writer dist-tag rm gantry-hello stable
as writer dist-tag ls gantry-hello
test -z "$(as reader view gantry-hello dist-tags.stable)"
expect_fail "E403" as reader dist-tag add gantry-hello@1.1.0 stable

step "deprecate"
as writer deprecate gantry-hello@1.0.0 "use 1.1.0"
test "$(as reader view gantry-hello@1.0.0 deprecated)" = "use 1.1.0"
(cd "$work/app" && rm -rf node_modules package-lock.json && as reader install gantry-hello@1.0.0 2>&1 | grep 'deprecated')
as writer deprecate gantry-hello@1.0.0 ""
test -z "$(as reader view gantry-hello@1.0.0 deprecated)"

step "unpublish one version"
expect_fail "E403" as reader unpublish gantry-hello@1.1.0
as writer unpublish gantry-hello@1.1.0
test "$(as reader view gantry-hello versions --json | node -pe '[].concat(JSON.parse(require("fs").readFileSync(0))).join()')" = 1.0.0
test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $reader" "$base/npm/acme/js/gantry-hello/-/gantry-hello-1.1.0.tgz")" = 404
as reader view gantry-hello dist-tags --json

step "a scope mapping sends only @acme to gantry"
printf '@acme:registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "$reader" >"$work/scoped.npmrc"
test "$(as scoped view @acme/greet version)" = 1.0.0

step "unpublish a whole package"
as writer unpublish @acme/greet --force
expect_fail "E404" as reader view @acme/greet

step "audit chain"
api GET /orgs/acme/audit/verify '' && echo
echo "npm end-to-end checks passed"
