#!/usr/bin/env bash
# Exercises the npm format with the real npm CLI against a fresh Carrack: publish
# (unscoped and scoped), install, search, dist-tags, deprecate (and a concurrent
# one made against a stale _rev), unpublish and the refused republish, audit on
# a hosted registry and through a pull-through cache of npmjs, owner, access,
# star, whoami, and a read-only token refused on publish. Needs node, network
# access to registry.npmjs.org, and a built `carrack` (cargo build -p
# carrack-server). Leaves ~/.npmrc and the npm cache alone.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5066}
work=$(mktemp -d)
trap '{ kill $(jobs -p) && wait; } 2>/dev/null || true; rm -rf "$work"' EXIT
base="http://localhost:$port"

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' -d "$3"
}
secret() { node -pe 'JSON.parse(require("fs").readFileSync(0)).secret'; }
api POST /orgs/acme/registries '{"slug":"js","format":"npm"}' >/dev/null
api POST /orgs/acme/registries '{"slug":"npmjs","format":"npm","upstream":{"url":"https://registry.npmjs.org","ttl":"1h"}}' >/dev/null
writer=$(api POST /orgs/acme/tokens '{"name":"ci","grants":[{"registries":"js","actions":["read","write","delete"]}]}' | secret)
reader=$(api POST /orgs/acme/tokens '{"name":"reader","grants":[{"registries":"js","actions":["read"]}]}' | secret)
narrow=$(api POST /orgs/acme/tokens '{"name":"narrow","grants":[{"registries":"js","packages":"@acme/*","actions":["read"]}]}' | secret)
proxy=$(api POST /orgs/acme/tokens '{"name":"proxy","grants":[{"registries":"npmjs","actions":["read"]}]}' | secret)

for who in writer reader narrow; do
  printf 'registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "${!who}" >"$work/$who.npmrc"
done
printf 'registry=%s/npm/acme/npmjs/\n//localhost:%s/npm/acme/npmjs/:_authToken=%s\n' "$base" "$port" "$proxy" >"$work/proxy.npmrc"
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

step "publish carrack-hello 1.0.0, then 1.1.0 under the beta tag"
package hello-1.0.0 'module.exports = () => "hello from 1.0.0";' <<<'{"name":"carrack-hello","version":"1.0.0","main":"index.js"}'
package hello-1.1.0 'module.exports = () => "hello from 1.1.0";' <<<'{"name":"carrack-hello","version":"1.1.0","main":"index.js"}'
publish writer hello-1.0.0
publish writer hello-1.1.0 --tag beta
expect_fail "previously published version" publish writer hello-1.0.0

step "publish the scoped @acme/greet, which depends on carrack-hello"
package greet-1.0.0 'module.exports = () => require("carrack-hello")() + " via @acme/greet";' \
  <<<'{"name":"@acme/greet","version":"1.0.0","main":"index.js","dependencies":{"carrack-hello":"^1.0.0"}}'
publish writer greet-1.0.0

step "a read-only token cannot publish"
package greet-1.0.1 'module.exports = () => "nope";' <<<'{"name":"@acme/greet","version":"1.0.1","main":"index.js"}'
expect_fail "E403" publish reader greet-1.0.1

step "install both in a fresh project with the read-only token"
mkdir "$work/app"
(cd "$work/app" && echo '{"name":"app","version":"0.0.0"}' >package.json && as reader install @acme/greet)
test "$(cd "$work/app" && node -p 'require("@acme/greet")()')" = "hello from 1.0.0 via @acme/greet"
(cd "$work/app" && as reader install carrack-hello@beta)
test "$(cd "$work/app" && node -p 'require("carrack-hello")()')" = "hello from 1.1.0"

step "search finds what each token can read"
as reader search carrack
names() { node -pe 'JSON.parse(require("fs").readFileSync(0)).map(p => p.name).join()'; }
test "$(as reader search --json hello | names)" = carrack-hello
test "$(as reader search --json greet | names)" = @acme/greet
test "$(as narrow search --json e | names)" = @acme/greet

step "npm audit on a hosted registry finds nothing, and npm install stays quiet"
(cd "$work/app" && as reader audit) | tee "$work/audit.out"
grep -q "found 0 vulnerabilities" "$work/audit.out"
(cd "$work/app" && rm -rf node_modules && npm_config_audit=true as reader install 2>&1) | tee "$work/install.out"
grep -q "found 0 vulnerabilities" "$work/install.out"

step "dist-tags"
as writer dist-tag add carrack-hello@1.0.0 stable
as writer dist-tag ls carrack-hello
test "$(as reader view carrack-hello dist-tags.stable)" = 1.0.0
as writer dist-tag rm carrack-hello stable
as writer dist-tag ls carrack-hello
test -z "$(as reader view carrack-hello dist-tags.stable)"
expect_fail "E403" as reader dist-tag add carrack-hello@1.1.0 stable

step "deprecate"
as writer deprecate carrack-hello@1.0.0 "use 1.1.0"
test "$(as reader view carrack-hello@1.0.0 deprecated)" = "use 1.1.0"
(cd "$work/app" && rm -rf node_modules package-lock.json && as reader install carrack-hello@1.0.0 2>&1 | grep 'deprecated')
as writer deprecate carrack-hello@1.0.0 ""
test -z "$(as reader view carrack-hello@1.0.0 deprecated)"

step "two deprecations read the same _rev; the one written second is refused"
# A proxy in front of Carrack holds the first deprecation's PUT until a second
# deprecation, started after it, has been applied, then lets it through.
cat >"$work/hold.js" <<'EOF'
const http = require("http"), fs = require("fs");
const [listen, target, marker] = process.argv.slice(2);
let held = null, released = false;
const forward = ([req, body, res], then) => {
  const upstream = http.request({ host: "127.0.0.1", port: target, method: req.method, path: req.url, headers: req.headers }, (r) => {
    res.writeHead(r.statusCode, r.headers);
    r.pipe(res);
    r.on("end", () => then && then());
  });
  upstream.end(body);
};
http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const request = [req, Buffer.concat(chunks), res];
    if (req.method !== "PUT" || released) return forward(request);
    if (!held) { held = request; fs.writeFileSync(marker, ""); return; }
    released = true;
    forward(request, () => forward(held));
  });
}).listen(listen, "127.0.0.1");
EOF
hold=$((port + 1))
node "$work/hold.js" "$hold" "$port" "$work/held" &
printf 'registry=http://localhost:%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$hold" "$hold" "$writer" >"$work/hold.npmrc"
for _ in $(seq 50); do curl -s -o /dev/null "http://localhost:$hold/npm/acme/js/-/ping" && break; sleep 0.1; done
deprecate_via_hold() {
  npm_config_userconfig="$work/hold.npmrc" npm_config_cache="$work/cache-hold-$1" npm deprecate carrack-hello@1.0.0 "from $1"
}
deprecate_via_hold first >"$work/first.out" 2>&1 &
first=$!
for _ in $(seq 100); do [ -f "$work/held" ] && break; sleep 0.1; done
[ -f "$work/held" ] || { cat "$work/first.out"; echo "the first deprecation never arrived"; exit 1; }
deprecate_via_hold second
if wait "$first"; then echo "the deprecation made against a stale _rev succeeded"; exit 1; fi
grep -m1 "409 Conflict" "$work/first.out"
test "$(as reader view carrack-hello@1.0.0 deprecated)" = "from second"
as writer deprecate carrack-hello@1.0.0 ""

step "unpublish one version"
expect_fail "E403" as reader unpublish carrack-hello@1.1.0
as writer unpublish carrack-hello@1.1.0
test "$(as reader view carrack-hello versions --json | node -pe '[].concat(JSON.parse(require("fs").readFileSync(0))).join()')" = 1.0.0
test "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $reader" "$base/npm/acme/js/carrack-hello/-/carrack-hello-1.1.0.tgz")" = 404
as reader view carrack-hello dist-tags --json

step "an unpublished version number cannot be published again"
expect_fail "Cannot publish over previously published version \"1.1.0\"" publish writer hello-1.1.0

step "a scope mapping sends only @acme to carrack"
printf '@acme:registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "$reader" >"$work/scoped.npmrc"
test "$(as scoped view @acme/greet version)" = 1.0.0

step "unpublish a whole package"
as writer unpublish @acme/greet --force
expect_fail "E404" as reader view @acme/greet
expect_fail "@acme/greet was unpublished" as reader view @acme/greet
expect_fail "Cannot publish over previously published version" publish writer greet-1.0.0

step "owner, access, and star say that Carrack grants decide"
expect_fail "does not track npm package owners" as writer owner ls carrack-hello
expect_fail "does not track npm package owners" as writer owner add bob carrack-hello
expect_fail "does not manage npm access" as writer access list collaborators carrack-hello
expect_fail "does not manage npm access" as writer access list packages
test "$(as reader access get status carrack-hello)" = "carrack-hello: private"
expect_fail "does not support stars" as writer star carrack-hello

step "npm audit through a pull-through cache of npmjs reports npmjs's advisories"
mkdir "$work/old"
(cd "$work/old" && echo '{"name":"old","version":"0.0.0"}' >package.json && as proxy install lodash@4.17.20)
(cd "$work/old" && as proxy audit --json >"$work/proxy-audit.json") && { echo "lodash 4.17.20 audited clean"; exit 1; }
node -e 'const r = JSON.parse(require("fs").readFileSync(process.argv[1])); if (!r.vulnerabilities.lodash) process.exit(1); console.log("lodash:", r.vulnerabilities.lodash.severity)' "$work/proxy-audit.json"

step "audit chain"
api GET /orgs/acme/audit/verify '' && echo
echo "npm end-to-end checks passed"
