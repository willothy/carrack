#!/usr/bin/env bash
# Carrack Cloud end to end: carrack-cloud on Postgres, a hosted registry server
# (CARRACK_CLOUD_PRIMARY), and a linked self-hosted one that registers itself
# with a tenant's registration token, each with its own data. curl plays the
# browser: sign in to the cloud with an email link (the dev mailer logs it),
# get a dashboard token through the OIDC code flow, then sign in to both
# servers through the cloud. The sessions push an image with docker to the
# hosted server and publish a package with npm to the linked one.
# Needs docker, jq, node/npm, openssl, and built binaries
# (cargo build -p carrack-server -p carrack-cloud).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
cloud_bin=${CARRACK_CLOUD_BIN:-$root/target/debug/carrack-cloud}
cloud_port=${CLOUD_PORT:-5151}
hosted_port=${HOSTED_PORT:-5152}
linked_port=${LINKED_PORT:-5153}
dashboard_port=${DASHBOARD_PORT:-5159}
pg_port=${PG_PORT:-5450}
pg=${PG_CONTAINER:-carrack-cloud-e2e-$$}
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do { kill "$pid" && wait "$pid"; } 2>/dev/null || true; done
  docker rm -f "$pg" >/dev/null 2>&1 || true
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^localhost:$hosted_port/" | xargs docker rmi -f >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
cloud="http://localhost:$cloud_port"
hosted="http://localhost:$hosted_port"
linked="http://localhost:$linked_port"
dashboard="http://localhost:$dashboard_port"

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; for log in "$work"/*.log; do echo "--- $log"; tail -n 30 "$log"; done; exit 1; }
wait_for() { for _ in $(seq 100); do curl -sf "$1" >/dev/null && return; sleep 0.2; done; fail "$1 did not come up"; }
pkce() {
  verifier=$(openssl rand -base64 48 | tr -d '=+/\n')
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
}
param() { sed -nE "s/.*[?&]$1=([^&]+).*/\1/p" <<<"$2"; }

step "start Postgres on $pg_port"
docker run -d --name "$pg" -p "127.0.0.1:$pg_port:5432" -e POSTGRES_USER=carrack -e POSTGRES_PASSWORD=carrack \
  -e POSTGRES_DB=cloud postgres:17 >/dev/null
for _ in $(seq 100); do docker exec "$pg" pg_isready -U carrack -d cloud >/dev/null 2>&1 && break; sleep 0.3; done
sleep 1

step "start carrack-cloud at $cloud"
client_secret=$(openssl rand -hex 24)
CARRACK_CLOUD_LISTEN="127.0.0.1:$cloud_port" CARRACK_CLOUD_PUBLIC_URL="$cloud" \
  CARRACK_CLOUD_DATABASE_URL="postgres://carrack:carrack@127.0.0.1:$pg_port/cloud" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_DEV=true \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 CARRACK_CLOUD_TENANT_DOMAIN=carrack.localhost \
  CARRACK_CLOUD_PRIMARY_API_URL="$hosted" CARRACK_CLOUD_PRIMARY_CLIENT_ID=carrack-hosted \
  CARRACK_CLOUD_PRIMARY_CLIENT_SECRET="$client_secret" "$cloud_bin" >"$work/cloud.log" 2>&1 &
pids+=($!)
wait_for "$cloud/healthz"
curl -sf "$cloud/.well-known/openid-configuration" | jq -c '{issuer, authorization_endpoint}'

step "start the hosted server at $hosted"
hosted_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/hosted" CARRACK_LISTEN="127.0.0.1:$hosted_port" CARRACK_PUBLIC_URL="$hosted" \
  CARRACK_BOOTSTRAP_TOKEN="$hosted_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_URL="$cloud" CARRACK_CLOUD_PRIMARY=true \
  CARRACK_CLOUD_CLIENT_ID=carrack-hosted CARRACK_CLOUD_CLIENT_SECRET="$client_secret" \
  "$carrack" >"$work/hosted.log" 2>&1 &
pids+=($!)
wait_for "$hosted/healthz"
test "$(curl -sf "$hosted/auth/sso" | jq -c .)" = '{"enabled":true,"provider":"carrack-cloud"}' || fail "hosted SSO"

jar="$work/cookies"
redirect() { curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$@"; }

step "sign ada in to the cloud with an email link"
curl -sf -b "$jar" -c "$jar" "$cloud/login/email" --data-urlencode email=ada@example.com >/dev/null
link=$(grep -oE "$cloud/login/email/verify\?token=[A-Za-z0-9_-]+" "$work/cloud.log" | tail -n1)
[[ -n $link ]] || fail "no sign-in link in the cloud's log"
next=$(redirect "$cloud/login/email/verify" --data-urlencode "token=$(param token "$link")")
test "$next" = "$cloud/" || fail "the link did not sign in: $next"
curl -sf -b "$jar" "$cloud/" | grep -q 'Signed in as <strong>ada@example.com' || fail "no cloud session"

step "get a dashboard token (carrack-dashboard, PKCE, scope cloud)"
pkce
next=$(redirect -G "$cloud/oauth/authorize" --data-urlencode response_type=code \
  --data-urlencode client_id=carrack-dashboard --data-urlencode "redirect_uri=$dashboard/cloud/callback" \
  --data-urlencode scope=cloud --data-urlencode state=d1 --data-urlencode "code_challenge=$challenge" \
  --data-urlencode code_challenge_method=S256)
[[ $next == "$dashboard/cloud/callback?"* ]] || fail "authorize went to $next"
cloud_token=$(curl -sf "$cloud/oauth/token" -d grant_type=authorization_code --data-urlencode "code=$(param code "$next")" \
  --data-urlencode "redirect_uri=$dashboard/cloud/callback" -d client_id=carrack-dashboard \
  --data-urlencode "code_verifier=$verifier" | jq -r .access_token)
[[ $cloud_token == gtc_* ]] || fail "no cloud token"
capi() { curl -sf -X "$1" "$cloud/v1$2" -H "Authorization: Bearer $cloud_token" -H 'content-type: application/json' ${3:+-d "$3"}; }
capi GET /me | jq -c '{email: .user.email, tenants}'

step "create the tenant acme and start the linked server at $linked"
registration=$(capi POST /tenants '{"slug":"acme","display_name":"Acme"}' | jq -r .registration_token)
linked_admin=$("$carrack" token generate)
linked_key=$(openssl rand -base64 32)
linked_env=(CARRACK_DATA_DIR="$work/linked" CARRACK_LISTEN="127.0.0.1:$linked_port" CARRACK_PUBLIC_URL="$linked"
  CARRACK_ENCRYPTION_KEY="$linked_key" CARRACK_CLOUD_URL="$cloud" CARRACK_CLOUD_REGISTRATION_TOKEN="$registration")
env "${linked_env[@]}" CARRACK_BOOTSTRAP_TOKEN="$linked_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  "$carrack" >"$work/linked.log" 2>&1 &
linked_pid=$!
pids+=($linked_pid)
wait_for "$linked/healthz"
for _ in $(seq 100); do [[ $(curl -sf "$linked/auth/sso" | jq -r .enabled) == true ]] && break; sleep 0.2; done
[[ $(curl -sf "$linked/auth/sso" | jq -r .enabled) == true ]] || fail "the linked server did not register"
capi GET /tenants/acme/status | jq -c .
test "$(capi GET /tenants/acme/status | jq -r .state)" = active || fail "tenant not active"
test "$(curl -sf "$cloud/v1/tenants/acme" | jq -r .api_url)" = "$linked" || fail "public lookup"

# Signs the cloud user in to a server as the dashboard does; prints the session.
server_session() {
  local base=$1
  pkce
  local next
  next=$(redirect -G "$base/auth/login" --data-urlencode "redirect_uri=$dashboard/callback" \
    --data-urlencode state=s1 --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
  while [[ $next != "$dashboard"* ]]; do
    [[ -n $next ]] || fail "the sign-in at $base stopped before the dashboard"
    next=$(redirect "$next")
  done
  [[ $(param state "$next") == s1 ]] || fail "state mismatch"
  curl -sf "$base/auth/token" -H 'content-type: application/json' \
    -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token
}

step "sign ada in to both servers through the cloud"
hosted_session=$(server_session "$hosted")
linked_session=$(server_session "$linked")
[[ $hosted_session == gtu_* && $linked_session == gtu_* ]] || fail "no sessions"
api() { local base=$1 cred=$2 method=$3 path=$4; curl -sf -X "$method" "$base/api/v1$path" -H "Authorization: Bearer $cred" -H 'content-type: application/json' ${5:+-d "$5"}; }
api "$linked" "$linked_session" GET /me | jq -c '{kind, email: .user.email, memberships, session}'
test "$(api "$linked" "$linked_session" GET /orgs | jq length)" = 0 || fail "an uninvited user sees orgs"

step "hosted: ada creates an org and pushes an image with docker"
api "$hosted" "$hosted_session" POST /orgs '{"slug":"ada","name":"Ada"}' | jq -c '{slug, name}'
api "$hosted" "$hosted_session" POST /orgs/ada/registries '{"slug":"containers","format":"oci"}' >/dev/null
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG" "$work/image"
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
echo "$hosted_session" | docker login "localhost:$hosted_port" -u ada --password-stdin
echo "hello from carrack cloud" >"$work/image/hello.txt"
printf 'FROM scratch\nCOPY hello.txt /hello.txt\n' >"$work/image/Dockerfile"
docker build -q -t "localhost:$hosted_port/ada/containers/hello:1" "$work/image" >/dev/null
docker push -q "localhost:$hosted_port/ada/containers/hello:1"
api "$hosted" "$hosted_session" GET /orgs/ada/registries/containers/packages/hello/tags | jq -c '[.[] | .name]'

step "linked: an admin invites ada, she accepts, and publishes with npm"
api "$linked" "$linked_admin" POST /orgs '{"slug":"acme"}' >/dev/null
api "$linked" "$linked_admin" POST /orgs/acme/registries '{"slug":"js","format":"npm"}' >/dev/null
api "$linked" "$linked_admin" POST /orgs/acme/teams '{"slug":"web","name":"Web","grants":[{"registries":"js","actions":["read","write"]}]}' >/dev/null
api "$linked" "$linked_admin" POST /orgs/acme/invitations '{"email":"ada@example.com","role":"member","teams":["web"]}' | jq -c '{email, role, teams}'
invitation=$(api "$linked" "$linked_session" GET /invitations | jq -r '.[0].id')
api "$linked" "$linked_session" POST "/invitations/$invitation/accept" '{}' | jq -c '{org: .org.slug, role}'
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
printf 'registry=%s/npm/acme/js/\n//localhost:%s/npm/acme/js/:_authToken=%s\n' "$linked" "$linked_port" "$linked_session" >"$work/npmrc"
mkdir -p "$work/pkg"
printf '{"name":"cloud-hello","version":"1.0.0","main":"index.js"}\n' >"$work/pkg/package.json"
echo 'module.exports = "hello"' >"$work/pkg/index.js"
(cd "$work/pkg" && npm_config_userconfig="$work/npmrc" npm_config_cache="$work/npm-cache" npm publish)
test "$(npm_config_userconfig="$work/npmrc" npm_config_cache="$work/npm-cache2" npm view cloud-hello version)" = 1.0.0 || fail "npm view"

step "an uninvited user gets nothing on the linked server"
rm -f "$jar"
curl -sf -b "$jar" -c "$jar" "$cloud/login/email" --data-urlencode email=eve@elsewhere.example >/dev/null
link=$(grep -oE "$cloud/login/email/verify\?token=[A-Za-z0-9_-]+" "$work/cloud.log" | tail -n1)
redirect "$cloud/login/email/verify" --data-urlencode "token=$(param token "$link")" >/dev/null
eve=$(server_session "$linked")
test "$(api "$linked" "$eve" GET /orgs | jq length)" = 0 || fail "eve sees orgs"
code=$(curl -s -o /dev/null -w '%{http_code}' "$linked/npm/acme/js/cloud-hello" -H "Authorization: Bearer $eve")
[[ $code == 403 || $code == 404 ]] || fail "eve read the package ($code)"
echo "eve's read: $code"

step "the linked server holds a key, not a secret: its assertions work once"
# Stop it: the embedded database has one user at a time.
kill "$linked_pid" && wait "$linked_pid" 2>/dev/null || true
assertion=$(env "${linked_env[@]}" "$carrack" cloud client-assertion 2>>"$work/assertion.log") || fail "client-assertion"
redeem() {
  curl -s -o "$work/redeem.json" -w '%{http_code}' "$cloud/oauth/token" -d grant_type=authorization_code \
    -d code=no-such-code -d redirect_uri="$linked/auth/callback" \
    --data-urlencode client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
    --data-urlencode "client_assertion=$assertion"
}
# invalid_grant: the client authenticated, and the code is bogus.
test "$(redeem)" = 400 && jq -e '.error == "invalid_grant"' "$work/redeem.json" >/dev/null || fail "assertion: $(cat "$work/redeem.json")"
test "$(redeem)" = 401 && jq -e '.error == "invalid_client"' "$work/redeem.json" >/dev/null || fail "replay: $(cat "$work/redeem.json")"
echo "replayed assertion: $(jq -r .error_description "$work/redeem.json")"
env "${linked_env[@]}" CARRACK_BOOTSTRAP_TOKEN="$linked_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  "$carrack" >>"$work/linked.log" 2>&1 &
pids+=($!)
wait_for "$linked/healthz"

step "audit"
api "$linked" "$linked_admin" GET '/orgs/acme/audit?limit=50' | jq -r 'reverse | .[] | "\(.action) \(.actor.kind) \(.actor.name // "")"'
test "$(api "$linked" "$linked_admin" GET /orgs/acme/audit/verify | jq -r .broken_at)" = null || fail "audit chain"
echo
echo "Carrack Cloud end-to-end passed"
