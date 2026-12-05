#!/usr/bin/env bash
# SCIM provisioning end to end, with the real docker, npm, and cargo clients, in both deployment shapes:
#
# 1. Full self-host: a Carrack with its own SSO (Dex in Docker). A SCIM client (curl, sending Okta's payloads from
#    crates/server/tests/fixtures/scim) provisions ada@example.com and a group; ada's first sign-in through Dex
#    claims the pending user. With a personal token she pulls an image, installs an npm package, and fetches a
#    crate. SCIM deactivates her, and the very next docker pull, npm install, and cargo fetch with that token fail.
#    Reactivating does not bring the token back.
# 2. Cloud mode: carrack-cloud on Postgres and the hosted server (CARRACK_CLOUD_PRIMARY). The SCIM client talks to
#    the cloud's endpoint, which relays to the server. ada signs in to the cloud with an email link, which claims
#    the pending user; the same pull, install, fetch, and deactivation follow.
#
# Needs docker, jq, node/npm, cargo, openssl, and built binaries (cargo build -p carrack-server -p carrack-cloud).
# Ports: Dex 5234, self-hosted carrack 5235, Postgres 5236, carrack-cloud 5237, hosted server 5238.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
cloud_bin=${CARRACK_CLOUD_BIN:-$root/target/debug/carrack-cloud}
dex_port=${DEX_PORT:-5234}
self_port=${SELF_PORT:-5235}
pg_port=${PG_PORT:-5236}
cloud_port=${CLOUD_PORT:-5237}
hosted_port=${HOSTED_PORT:-5238}
dex=${DEX_CONTAINER:-carrack-scim-e2e-dex-$$}
pg=${PG_CONTAINER:-carrack-scim-e2e-pg-$$}
dex_image=${DEX_IMAGE:-ghcr.io/dexidp/dex:v2.43.1}
fixtures="$root/crates/server/tests/fixtures/scim/okta"
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do { kill "$pid" && wait "$pid"; } 2>/dev/null || true; done
  docker rm -f "$dex" "$pg" >/dev/null 2>&1 || true
  for port in "$self_port" "$hosted_port"; do
    docker images --format '{{.Repository}}:{{.Tag}}' | grep "^localhost:$port/" | xargs docker rmi -f >/dev/null 2>&1 || true
  done
  rm -rf "$work"
}
trap cleanup EXIT
dashboard="http://localhost:5239"
issuer="http://localhost:$dex_port/dex"
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; for log in "$work"/*.log; do echo "--- $log"; tail -n 30 "$log"; done; exit 1; }
wait_for() { for _ in $(seq 150); do curl -sf "$1" >/dev/null && return; sleep 0.2; done; fail "$1 did not come up"; }
pkce() {
  verifier=$(openssl rand -base64 48 | tr -d '=+/\n')
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
}
param() { sed -nE "s/.*[?&]$1=([^&]+).*/\1/p" <<<"$2"; }
jar="$work/cookies"
redirect() { curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$@"; }
api() {
  local base=$1 cred=$2 method=$3 path=$4
  curl -sf -X "$method" "$base/api/v1$path" -H "Authorization: Bearer $cred" -H 'content-type: application/json' ${5:+-d "$5"}
}

# A SCIM request as Okta sends it; prints the body, fails on an error status.
scim() {
  local endpoint=$1 token=$2 method=$3 path=$4 body=${5:-}
  curl -sf -X "$method" "$endpoint$path" -H "Authorization: Bearer $token" -H 'accept: application/scim+json' \
    ${body:+-H 'content-type: application/scim+json' -d "$body"}
}

# Finishes a sign-in at a server (redirects until the pretend dashboard) and prints the session.
redeem_session() {
  local base=$1 next=$2
  while [[ $next != "$dashboard"* ]]; do
    [[ -n $next ]] || fail "the sign-in at $base stopped before the dashboard"
    next=$(redirect "$next")
  done
  [[ -n $(param code "$next") ]] || fail "the sign-in was refused: $next"
  curl -sf "$base/auth/token" -H 'content-type: application/json' \
    -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token
}

cargo_home() {
  mkdir -p "$1"
  printf '[registry]\nglobal-credential-providers = ["cargo:token"]\n\n[registries.acme]\nindex = "sparse+http://localhost:%s/cargo/acme/crates/index/"\n' "$2" >"$1/config.toml"
}

# Publishes an image, an npm package, and a crate to org acme with the admin token.
seed() {
  local base=$1 port=$2 admin=$3
  for registry in '{"slug":"containers","format":"oci"}' '{"slug":"js","format":"npm"}' '{"slug":"crates","format":"cargo"}'; do
    api "$base" "$admin" POST /orgs/acme/registries "$registry" >/dev/null
  done
  local dir="$work/seed-$port"
  mkdir -p "$dir/image" "$dir/pkg" "$dir/crate/src" "$dir/docker"
  [ -d "$HOME/.docker/cli-plugins" ] && ln -sfn "$HOME/.docker/cli-plugins" "$dir/docker/cli-plugins"
  echo "$admin" | DOCKER_CONFIG="$dir/docker" docker login "localhost:$port" -u admin --password-stdin >/dev/null
  echo "provisioned" >"$dir/image/hello.txt"
  printf 'FROM scratch\nCOPY hello.txt /hello.txt\n' >"$dir/image/Dockerfile"
  DOCKER_CONFIG="$dir/docker" docker build -q -t "localhost:$port/acme/containers/hello:1" "$dir/image" >/dev/null
  DOCKER_CONFIG="$dir/docker" docker push -q "localhost:$port/acme/containers/hello:1" >/dev/null
  docker rmi -f "localhost:$port/acme/containers/hello:1" >/dev/null
  printf 'registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "$admin" >"$dir/npmrc"
  printf '{"name":"scim-hello","version":"1.0.0","main":"index.js"}\n' >"$dir/pkg/package.json"
  echo 'module.exports = "hello"' >"$dir/pkg/index.js"
  (cd "$dir/pkg" && npm_config_userconfig="$dir/npmrc" npm_config_cache="$dir/npm-cache" npm publish >"$dir/npm.log" 2>&1) \
    || { cat "$dir/npm.log"; fail "npm publish"; }
  cargo_home "$dir/cargo" "$port"
  printf '[package]\nname = "scim-hello"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\ndescription = "x"\n' >"$dir/crate/Cargo.toml"
  echo 'pub fn hello() {}' >"$dir/crate/src/lib.rs"
  (cd "$dir/crate" && CARGO_HOME="$dir/cargo" CARGO_REGISTRIES_ACME_TOKEN="$admin" \
    cargo publish -q --registry acme --allow-dirty --no-verify >"$dir/publish.log" 2>&1) \
    || { cat "$dir/publish.log"; fail "cargo publish"; }
}

# Pulls, installs, and fetches with a credential, each from an empty cache. Prints "ok" or "refused" per client.
clients() {
  local base=$1 port=$2 credential=$3 run
  run="$work/run-$port-$RANDOM"
  mkdir -p "$run/docker" "$run/npm" "$run/app/src"
  [ -d "$HOME/.docker/cli-plugins" ] && ln -sfn "$HOME/.docker/cli-plugins" "$run/docker/cli-plugins"
  local docker_result=refused npm_result=refused cargo_result=refused
  if echo "$credential" | DOCKER_CONFIG="$run/docker" docker login "localhost:$port" -u ada --password-stdin >"$run/login.log" 2>&1 \
    && DOCKER_CONFIG="$run/docker" docker pull -q "localhost:$port/acme/containers/hello:1" >"$run/docker.log" 2>&1; then
    docker_result=ok
  fi
  docker rmi -f "localhost:$port/acme/containers/hello:1" >/dev/null 2>&1 || true
  printf 'registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$base" "$port" "$credential" >"$run/npmrc"
  printf '{"name":"app","version":"1.0.0","private":true}\n' >"$run/npm/package.json"
  if (cd "$run/npm" && npm_config_userconfig="$run/npmrc" npm_config_cache="$run/npm-cache" npm install scim-hello >"$run/npm.log" 2>&1); then
    npm_result=ok
  fi
  cargo_home "$run/cargo" "$port"
  printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nscim-hello = { version = "0.1", registry = "acme" }\n' >"$run/app/Cargo.toml"
  echo 'fn main() {}' >"$run/app/src/main.rs"
  if (cd "$run/app" && CARGO_HOME="$run/cargo" CARGO_REGISTRIES_ACME_TOKEN="$credential" cargo fetch >"$run/cargo.log" 2>&1); then
    cargo_result=ok
  fi
  echo "$docker_result $npm_result $cargo_result"
}

expect_clients() {
  local got
  got=$(clients "$1" "$2" "$3")
  echo "docker pull, npm install, cargo fetch: $got"
  [ "$got" = "$4" ] || fail "expected '$4' from the clients, got '$got'"
}

# Provisions ada and a group through a SCIM endpoint, gives the team read access, and prints ada's id.
provision() {
  local endpoint=$1 token=$2 base=$3 admin=$4 id group
  scim "$endpoint" "$token" GET '/Users?filter=userName%20eq%20%22ada%40example.com%22' | jq -e '.totalResults == 0' >/dev/null
  id=$(scim "$endpoint" "$token" POST /Users \
    "$(jq -c '.userName = "ada@example.com" | .emails[0].value = "ada@example.com"' "$fixtures/create-user.json")" | jq -r .id)
  group=$(scim "$endpoint" "$token" POST /Groups "$(cat "$fixtures/create-group.json")" | jq -r .id)
  scim "$endpoint" "$token" PATCH "/Groups/$group" "$(sed "s/{id}/$id/" "$fixtures/add-members.json")" >/dev/null
  api "$base" "$admin" PATCH /orgs/acme/teams/platform-engineering '{"grants":[{"actions":["read"]}]}' >/dev/null
  echo "$id"
}

deactivate_and_check() {
  local endpoint=$1 token=$2 base=$3 port=$4 id=$5 personal=$6 admin=$7
  step "SCIM deactivates ada (Okta's PATCH); the very next requests fail"
  scim "$endpoint" "$token" PATCH "/Users/$id" "$(cat "$fixtures/deactivate-user.json")" | jq -c '{userName, active}'
  expect_clients "$base" "$port" "$personal" "refused refused refused"
  step "SCIM reactivates ada; the revoked token stays revoked"
  scim "$endpoint" "$token" PATCH "/Users/$id" "$(cat "$fixtures/reactivate-user.json")" | jq -c '{userName, active}'
  expect_clients "$base" "$port" "$personal" "refused refused refused"
  step "audit"
  api "$base" "$admin" GET '/orgs/acme/audit?limit=200' \
    | jq -r 'reverse | .[] | select(.action | test("^(member|token|team|user)\\.")) | "\(.action) \(.actor.kind) \(.actor.name // "") \(.details.reason // .details.source // "")"'
  test "$(api "$base" "$admin" GET /orgs/acme/audit/verify | jq -r .broken_at)" = null || fail "audit chain"
}

#
# 1. Full self-host
#
step "self-host: start Dex at $issuer and Carrack at localhost:$self_port"
self="http://localhost:$self_port"
cat >"$work/dex.yaml" <<EOF
issuer: $issuer
storage:
  type: memory
web:
  http: 0.0.0.0:5556
oauth2:
  skipApprovalScreen: true
enablePasswordDB: true
staticPasswords:
  - email: ada@example.com
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: ada
    userID: 08a8684b-db88-4b73-90a9-3cd1661f5466
staticClients:
  - id: carrack
    name: Carrack
    secret: carrack-client-secret
    redirectURIs: ["$self/auth/callback"]
EOF
docker run -d --name "$dex" -p "127.0.0.1:$dex_port:5556" -v "$work/dex.yaml:/etc/dex/config.yaml:ro" \
  "$dex_image" dex serve /etc/dex/config.yaml >/dev/null
wait_for "$issuer/.well-known/openid-configuration"
self_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/self" CARRACK_LISTEN="127.0.0.1:$self_port" CARRACK_PUBLIC_URL="$self" \
  CARRACK_BOOTSTRAP_TOKEN="$self_admin" CARRACK_DEFAULT_ORG=acme CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  "$carrack" >"$work/self.log" 2>&1 &
self_pid=$!
pids+=($self_pid)
wait_for "$self/healthz"
api "$self" "$self_admin" PUT /orgs/acme/sso \
  "{\"issuer\":\"$issuer\",\"client_id\":\"carrack\",\"client_secret\":\"carrack-client-secret\"}" >/dev/null

step "self-host: publish an image, an npm package, and a crate"
seed "$self" "$self_port" "$self_admin"

step "self-host: create the SCIM token and provision ada and her group"
self_scim=$(api "$self" "$self_admin" POST /orgs/acme/scim/token | jq -r .secret)
self_endpoint=$(api "$self" "$self_admin" GET /orgs/acme/scim | jq -r .endpoint_url)
[ "$self_endpoint" = "$self/scim/v2/acme" ] || fail "endpoint $self_endpoint"
self_id=$(provision "$self_endpoint" "$self_scim" "$self" "$self_admin")
api "$self" "$self_admin" GET /orgs/acme/members | jq -c '.[] | {email: .user.email, pending, scim}'

step "self-host: ada signs in through Dex, claiming the pending user"
pkce
next=$(redirect -G "$self/auth/acme/login" --data-urlencode "redirect_uri=$dashboard/callback" --data-urlencode state=s \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
form=$(curl -s -o /dev/null -L -b "$jar" -c "$jar" -w '%{url_effective}' "$next")
next=$(redirect --data-urlencode login=ada@example.com --data-urlencode password=password "$form")
self_session=$(redeem_session "$self" "$next")
test "$(api "$self" "$self_session" GET /me | jq -r .user.id)" = "$self_id" || fail "the sign-in did not claim the SCIM user"
self_personal=$(api "$self" "$self_session" POST /orgs/acme/tokens '{"name":"laptop","grants":[{"actions":["read"]}]}' | jq -r .secret)
expect_clients "$self" "$self_port" "$self_personal" "ok ok ok"
deactivate_and_check "$self_endpoint" "$self_scim" "$self" "$self_port" "$self_id" "$self_personal" "$self_admin"
test "$(curl -s -o /dev/null -w '%{http_code}' "$self/api/v1/me" -H "Authorization: Bearer $self_session")" = 401 \
  || fail "the session survived the deactivation"

#
# 2. Cloud mode
#
step "cloud: start Postgres on $pg_port, carrack-cloud on $cloud_port, and the hosted server on $hosted_port"
cloud="http://localhost:$cloud_port"
hosted="http://localhost:$hosted_port"
docker run -d --name "$pg" -p "127.0.0.1:$pg_port:5432" -e POSTGRES_USER=carrack -e POSTGRES_PASSWORD=carrack \
  -e POSTGRES_DB=cloud postgres:17 >/dev/null
for _ in $(seq 100); do docker exec "$pg" pg_isready -U carrack -d cloud >/dev/null 2>&1 && break; sleep 0.3; done
sleep 1
client_secret=$(openssl rand -hex 24)
CARRACK_CLOUD_LISTEN="127.0.0.1:$cloud_port" CARRACK_CLOUD_PUBLIC_URL="$cloud" \
  CARRACK_CLOUD_DATABASE_URL="postgres://carrack:carrack@127.0.0.1:$pg_port/cloud" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_DEV=true \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 \
  CARRACK_CLOUD_PRIMARY_API_URL="$hosted" CARRACK_CLOUD_PRIMARY_CLIENT_ID=carrack-hosted \
  CARRACK_CLOUD_PRIMARY_CLIENT_SECRET="$client_secret" "$cloud_bin" >"$work/cloud.log" 2>&1 &
pids+=($!)
wait_for "$cloud/healthz"
hosted_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/hosted" CARRACK_LISTEN="127.0.0.1:$hosted_port" CARRACK_PUBLIC_URL="$hosted" \
  CARRACK_BOOTSTRAP_TOKEN="$hosted_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_URL="$cloud" CARRACK_CLOUD_PRIMARY=true \
  CARRACK_CLOUD_CLIENT_ID=carrack-hosted CARRACK_CLOUD_CLIENT_SECRET="$client_secret" \
  "$carrack" >"$work/hosted.log" 2>&1 &
pids+=($!)
wait_for "$hosted/healthz"
api "$hosted" "$hosted_admin" POST /orgs '{"slug":"acme"}' >/dev/null

step "cloud: publish an image, an npm package, and a crate"
seed "$hosted" "$hosted_port" "$hosted_admin"

step "cloud: provision ada through the cloud's SCIM endpoint"
hosted_scim=$(api "$hosted" "$hosted_admin" POST /orgs/acme/scim/token | jq -r .secret)
cloud_endpoint=$(api "$hosted" "$hosted_admin" GET /orgs/acme/scim | jq -r .endpoint_url)
[ "$cloud_endpoint" = "$cloud/scim/v2/carrack-hosted/acme" ] || fail "endpoint $cloud_endpoint"
hosted_id=$(provision "$cloud_endpoint" "$hosted_scim" "$hosted" "$hosted_admin")
test "$(docker exec "$pg" psql -U carrack -d cloud -tAc "SELECT count(*) FROM users WHERE email = 'ada@example.com'")" = 0 \
  || fail "SCIM created a cloud account"

step "cloud: ada signs in to the cloud with an email link, claiming the pending user"
rm -f "$jar"
curl -sf -b "$jar" -c "$jar" "$cloud/login/email" --data-urlencode email=ada@example.com >/dev/null
link=$(grep -oE "$cloud/login/email/verify\?token=[A-Za-z0-9_-]+" "$work/cloud.log" | tail -n1)
redirect "$cloud/login/email/verify" --data-urlencode "token=$(param token "$link")" >/dev/null
pkce
next=$(redirect -G "$hosted/auth/login" --data-urlencode "redirect_uri=$dashboard/callback" --data-urlencode state=s \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
hosted_session=$(redeem_session "$hosted" "$next")
test "$(api "$hosted" "$hosted_session" GET /me | jq -r .user.id)" = "$hosted_id" || fail "the cloud sign-in did not claim the SCIM user"
hosted_personal=$(api "$hosted" "$hosted_session" POST /orgs/acme/tokens '{"name":"laptop","grants":[{"actions":["read"]}]}' | jq -r .secret)
expect_clients "$hosted" "$hosted_port" "$hosted_personal" "ok ok ok"
deactivate_and_check "$cloud_endpoint" "$hosted_scim" "$hosted" "$hosted_port" "$hosted_id" "$hosted_personal" "$hosted_admin"
test "$(api "$hosted" "$hosted_session" GET /orgs | jq length)" = 1 || fail "the reactivated member lost the org"

echo
echo "SCIM end-to-end passed (self-host and cloud mode)"
