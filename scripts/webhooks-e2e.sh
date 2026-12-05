#!/usr/bin/env bash
# Webhooks and audit export end to end with the real clients: docker, npm, and
# cargo publish to a carrack whose webhooks point at a receiver that checks every
# Carrack-Signature (and fails its first request, so a delivery is retried), and
# whose audit log streams to the bucket and to a Splunk-style collector. Then a
# restart mid-stream, more publishes, and `carrack audit verify-export` over the
# exported objects: every chain verifies offline from genesis to the server's
# head, and the collector got every event once, in chain order.
# Needs docker, node, npm, cargo, jq, and a built carrack (cargo build -p
# carrack-server). Set CARRACK_DATABASE_URL to run on Postgres.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5211}
hooks_port=$((port + 1))
siem_port=$((port + 4))
host="localhost:$port"
base="http://$host"
work=$(mktemp -d)
objects="$work/data/objects"
local_images() {
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$host/" | xargs docker rmi -f >/dev/null 2>&1 || true
}
server=
helpers=()
cleanup() {
  local status=$?
  [ "$status" -eq 0 ] || tail -30 "$work/carrack.log" 2>/dev/null || true
  { [ -n "$server" ] && kill "$server" && wait "$server"; } 2>/dev/null || true
  kill "${helpers[@]}" 2>/dev/null || true
  local_images
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# The webhook receiver: each path has its own secret (a file named after it);
# it records every request with whether its signature verified, and answers
# the very first request with a 500.
cat >"$work/receiver.mjs" <<'EOF'
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
const [port, dir] = process.argv.slice(2);
let n = 0;
http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks);
    const name = req.url.slice(1);
    const secret = fs.readFileSync(`${dir}/${name}.secret`, "utf8").trim();
    const header = req.headers["carrack-signature"] ?? "";
    const t = /t=(\d+)/.exec(header)?.[1];
    const expected = crypto.createHmac("sha256", secret).update(`${t}.`).update(raw).digest("hex");
    const signed = [...header.matchAll(/v1=([0-9a-f]+)/g)].some((m) => m[1] === expected);
    const fresh = Math.abs(Date.now() / 1000 - Number(t)) < 300;
    const first = ++n === 1;
    const record = { n, hook: name, signed: signed && fresh, failed: first, event: req.headers["carrack-event"],
      id: req.headers["carrack-event-id"], body: JSON.parse(raw) };
    fs.appendFileSync(`${dir}/received.jsonl`, JSON.stringify(record) + "\n");
    res.writeHead(first ? 500 : signed && fresh ? 200 : 401);
    res.end(first ? "not yet" : "ok");
  });
}).listen(Number(port), "127.0.0.1");
EOF
# A Splunk HTTP Event Collector stand-in: checks the token, keeps the events.
cat >"$work/siem.mjs" <<'EOF'
import fs from "node:fs";
import http from "node:http";
const [port, file, token] = process.argv.slice(2);
http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    if (req.headers.authorization !== `Splunk ${token}` || req.url !== "/services/collector/event") {
      res.writeHead(403);
      return res.end();
    }
    fs.appendFileSync(file, Buffer.concat(chunks));
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"text":"Success","code":0}');
  });
}).listen(Number(port), "127.0.0.1");
EOF
mkdir -p "$work/hooks"
node "$work/receiver.mjs" "$hooks_port" "$work/hooks" &
helpers+=($!)
siem_token=$(openssl rand -hex 16)
node "$work/siem.mjs" "$siem_port" "$work/siem.jsonl" "$siem_token" &
helpers+=($!)
# Both must listen before carrack sends anything (node starts slowly on CI runners).
for helper_port in "$hooks_port" "$siem_port"; do
  for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$helper_port") 2>/dev/null && break; sleep 0.1; done
done

token=$("$carrack" token generate)
key=$(openssl rand -base64 32)
start() {
  CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
    CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_ENCRYPTION_KEY="$key" \
    CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.0/8 CARRACK_WEBHOOK_FIRST_RETRY=1s \
    CARRACK_AUDIT_EXPORT_BUCKET=true CARRACK_AUDIT_EXPORT_ROLL_EVENTS=4 CARRACK_AUDIT_EXPORT_ROLL_AFTER=2s \
    CARRACK_AUDIT_EXPORT_URL="http://127.0.0.1:$siem_port/services/collector/event" \
    CARRACK_AUDIT_EXPORT_FORMAT=splunk CARRACK_AUDIT_EXPORT_TOKEN="$siem_token" \
    "$carrack" >>"$work/carrack.log" 2>&1 &
  server=$!
  for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && return; sleep 0.2; done
  fail "carrack did not start"
}
stop() {
  kill "$server" && wait "$server" || true
  server=
}
start

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
for registry in 'c oci' 'js npm' 'crates cargo'; do
  set -- $registry
  api POST /orgs/acme/registries "{\"slug\":\"$1\",\"format\":\"$2\"}" >/dev/null
done

step "webhooks: everything, and npm publishes only"
all=$(api POST /orgs/acme/webhooks \
  "{\"url\":\"http://127.0.0.1:$hooks_port/all\",\"events\":[\"version.*\",\"tag.*\",\"package.delete\",\"token.*\"]}")
jq -r .secret <<<"$all" >"$work/hooks/all.secret"
all_id=$(jq -r .id <<<"$all")
js=$(api POST /orgs/acme/webhooks \
  "{\"url\":\"http://127.0.0.1:$hooks_port/js\",\"events\":[\"version.publish\"],\"filter\":\"js/*\"}")
jq -r .secret <<<"$js" >"$work/hooks/js.secret"
js_id=$(jq -r .id <<<"$js")
api GET /orgs/acme/webhooks | jq -e 'all(.[]; has("secret") | not)' >/dev/null || fail "a listing shows a secret"
writer=$(api POST /orgs/acme/tokens \
  '{"name":"writer","grants":[{"registries":"*","actions":["read","write","delete"]}],"user_bound":false}' | jq -r .secret)

# Waits until the receiver has recorded `$2` on hook `$1` (a jq filter over its records).
received() {
  for _ in $(seq 150); do
    [ -f "$work/hooks/received.jsonl" ] && jq -se "[.[] | select(.hook == \"$1\" and .failed == false) | $2] | length > 0" \
      "$work/hooks/received.jsonl" >/dev/null && return
    sleep 0.2
  done
  fail "hook $1 never received $2"
}

step "docker: push an image"
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG" "$work/image"
printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$host" "$(printf 'ci:%s' "$writer" | base64 | tr -d '\n')" >"$DOCKER_CONFIG/config.json"
# Keep buildx: the legacy builder is deprecated and hangs on some engines.
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
date +%s%N >"$work/image/stamp.txt"
printf 'FROM scratch\nCOPY stamp.txt /stamp.txt\n' >"$work/image/Dockerfile"
docker build -q -t "$host/acme/c/app:1" "$work/image" >/dev/null
docker push -q "$host/acme/c/app:1"
received all 'select(.event == "version.publish" and .body.registry == "c" and .body.package == "app" and .body.data.tag == "1")'

step "npm: publish, then move a dist-tag"
printf 'registry=%s/npm/acme/js/\n//%s/npm/acme/js/:_authToken=%s\n' "$base" "$host" "$writer" >"$work/npmrc"
export npm_config_userconfig="$work/npmrc" npm_config_cache="$work/npm-cache"
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
npm_publish() {
  mkdir -p "$work/npm/$1"
  printf '{"name":"carrack-hooks","version":"%s","main":"index.js","license":"MIT"}\n' "$1" >"$work/npm/$1/package.json"
  echo "module.exports = \"$1\";" >"$work/npm/$1/index.js"
  (cd "$work/npm/$1" && npm publish >/dev/null)
}
npm_publish 1.0.0
npm dist-tag add carrack-hooks@1.0.0 stable >/dev/null
received all 'select(.event == "version.publish" and .body.package == "carrack-hooks" and .body.version == "1.0.0")'
received all 'select(.event == "tag.set" and .body.tag == "stable" and .body.data.version == "1.0.0")'
received js 'select(.event == "version.publish" and .body.package == "carrack-hooks")'

step "cargo: publish and yank a crate"
export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME" "$work/crate/src"
cat >"$CARGO_HOME/config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+$base/cargo/acme/crates/index/"
EOF
cat >"$work/crate/Cargo.toml" <<EOF
[package]
name = "carrack-hooks"
version = "0.1.0"
edition = "2021"
license = "MIT"
description = "Carrack webhooks e2e crate"
EOF
echo 'pub fn hi() {}' >"$work/crate/src/lib.rs"
echo "$writer" | cargo login --registry acme 2>/dev/null
(cd "$work/crate" && cargo publish -q --registry acme --allow-dirty)
(cd "$work/crate" && cargo yank -q --registry acme --version 0.1.0)
received all 'select(.event == "version.publish" and .body.registry == "crates" and .body.version == "0.1.0")'
received all 'select(.event == "version.yank" and .body.package == "carrack-hooks")'
received all 'select(.event == "token.create")'

step "every delivery was signed, the first was retried, and the filter held"
records="$work/hooks/received.jsonl"
jq -se 'all(.[]; .signed)' "$records" >/dev/null || fail "a request did not verify: $(jq -c 'select(.signed | not)' "$records")"
first=$(jq -sr '.[0].id' "$records")
jq -se --arg id "$first" '[.[] | select(.id == $id)] | length >= 2 and (.[0].failed) and (.[-1].failed | not)' \
  "$records" >/dev/null || fail "the failed first delivery was not retried"
jq -se '[.[] | select(.hook == "js")] | all(.body.registry == "js")' "$records" >/dev/null || fail "the js/* filter leaked"
duplicates=$(jq -sr '[.[] | select(.failed | not) | .hook + " " + .id] | group_by(.) | map(select(length > 1)) | length' "$records")
[ "$duplicates" = 0 ] || fail "$duplicates events were delivered twice"
log=$(api GET "/orgs/acme/webhooks/$all_id/deliveries?limit=100")
jq -e --arg id "$first" '[.[] | select(.event_id == $id)] | (map(.status) | index(500)) and .[0].status == 200' <<<"$log" >/dev/null ||
  fail "the delivery log lacks the retry: $(jq -c --arg id "$first" '[.[] | select(.event_id == $id)]' <<<"$log")"
jq -e 'all(.[]; .latency_ms >= 0)' <<<"$log" >/dev/null
jq -r '.[] | "\(.at) \(.event_type) \(.status) \(.latency_ms)ms"' <<<"$log" | head -12

step "ping, redeliver, and rotate the secret"
ping=$(api POST "/orgs/acme/webhooks/$js_id/ping")
jq -e '.success and .status == 200 and .event_type == "ping"' <<<"$ping" >/dev/null || fail "ping: $ping"
delivery=$(api GET "/orgs/acme/webhooks/$js_id/deliveries" | jq -r '[.[] | select(.event_type == "version.publish")][0].delivery_id')
before=$(wc -l <"$records")
api POST "/orgs/acme/webhooks/$js_id/deliveries/$delivery/redeliver" >/dev/null
for _ in $(seq 50); do [ "$(wc -l <"$records")" -gt "$before" ] && break; sleep 0.2; done
tail -1 "$records" | jq -e '.hook == "js" and .event == "version.publish" and .signed' >/dev/null || fail "redelivery"
api POST "/orgs/acme/webhooks/$js_id/secret" '{"previous_valid_for":"1h"}' | jq -r .secret >"$work/hooks/js.secret.new"
# The receiver still has the old secret: the old signature alongside the new one verifies.
api POST "/orgs/acme/webhooks/$js_id/ping" | jq -e '.success' >/dev/null || fail "ping signed with the old secret too"
mv "$work/hooks/js.secret.new" "$work/hooks/js.secret"
api POST "/orgs/acme/webhooks/$js_id/ping" | jq -e '.success' >/dev/null || fail "ping signed with the new secret"

step "restart carrack mid-export, then publish more"
sleep 3
stop
start
npm_publish 1.0.1
npm dist-tag rm carrack-hooks stable >/dev/null
docker build -q -t "$host/acme/c/app:2" "$work/image" >/dev/null
docker push -q "$host/acme/c/app:2"
received all 'select(.event == "tag.delete" and .body.tag == "stable")'

step "the exported objects verify offline and reach each chain's head"
head_of() { api GET "$1?limit=1" | jq -r '.[0].hash'; }
acme_id=$(api GET /orgs | jq -r '.[] | select(.slug == "acme") | .id')
acme_head=$(head_of /orgs/acme/audit)
instance_head=$(head_of /audit)
for _ in $(seq 100); do
  if "$carrack" audit verify-export --json "$objects" >"$work/verify.json" 2>/dev/null &&
    jq -e --arg a "$acme_id" --arg ah "$acme_head" --arg ih "$instance_head" \
      'any(.[]; .chain == $a and .head == $ah) and any(.[]; .chain == "instance" and .head == $ih)' \
      "$work/verify.json" >/dev/null; then
    break
  fi
  sleep 0.3
done
"$carrack" audit verify-export "$objects"
jq -e --arg a "$acme_id" --arg ah "$acme_head" 'any(.[]; .chain == $a and .head == $ah)' "$work/verify.json" >/dev/null ||
  fail "the bucket export did not reach acme's head"
find "$objects/audit" -name '*.jsonl' | sed "s|$objects/||" | sort | head -8
objects_count=$(find "$objects/audit/$acme_id" -name '*.jsonl' | wc -l | tr -d ' ')
[ "$objects_count" -gt 2 ] || fail "acme's chain did not roll into several objects"
cp -R "$objects/audit" "$work/tampered"
victim=$(find "$work/tampered/$acme_id" -name '*.jsonl' | sort | sed -n 2p)
sed -i.bak '1s/"version.publish"/"version.delete"/; 1s/"tag.set"/"tag.delete"/; 1s/"token.create"/"token.revoke"/' "$victim"
rm -f "$victim.bak"
if "$carrack" audit verify-export "$work/tampered" 2>"$work/tampered.err"; then fail "a tampered export verified"; fi
grep -q "FAILED" "$work/tampered.err" || fail "no failure reported for the tampered export"

step "the collector got every event once, in chain order"
total=$(( $(api GET "/orgs/acme/audit?limit=1000" | jq length) + $(api GET "/audit?limit=1000" | jq length) ))
for _ in $(seq 100); do
  [ -f "$work/siem.jsonl" ] && [ "$(jq -s length "$work/siem.jsonl")" -ge "$total" ] && break
  sleep 0.3
done
jq -se --argjson total "$total" '
  length == $total and
  (map(.event) | group_by(.org_id) | all(
    . as $chain | (.[0].prev_hash == "0000000000000000000000000000000000000000000000000000000000000000") and
    all(range(1; $chain | length); $chain[.].prev_hash == $chain[. - 1].hash and $chain[.].seq > $chain[. - 1].seq)))' \
  "$work/siem.jsonl" >/dev/null || fail "the collector's events do not form complete chains ($(jq -s length "$work/siem.jsonl") of $total)"
echo "collector: $total events, every chain linked from genesis"

echo
echo "webhooks e2e passed"
