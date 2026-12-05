#!/usr/bin/env bash
# Runs Carrack Cloud for dashboard development and the cloud Playwright tests, as scripts/cloud-e2e.sh sets it up:
# carrack-cloud on Postgres (dev mode: sign-in links go to its log), a hosted registry server (CARRACK_CLOUD_PRIMARY),
# and a linked server registered with a tenant's token. Every start is fresh. It seeds, through the real sign-in:
# - hosted: ada@example.com administers acme (Acme Inc., teams platform and web) and is a member of globex (Globex,
#   from grace@example.com); bill@initech.example invited her to initech (Initech).
# - linked: tenant umbrella (Umbrella), owned by ada in the cloud, with org umbrella that ada administers.
# The dashboard then runs with CARRACK_CLOUD_PRIMARY_HOST=localhost and CARRACK_CLOUD_TENANT_DOMAIN=carrack.localhost.
# Sign in as any email; the link is in $state/cloud.log. Needs docker, jq, curl, openssl, and
# cargo build -p carrack-server -p carrack-cloud.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
cloud_bin=${CARRACK_CLOUD_BIN:-$root/target/debug/carrack-cloud}
cloud_port=${CARRACK_DEV_CLOUD_PORT:-5581}
hosted_port=${CARRACK_DEV_HOSTED_PORT:-5582}
linked_port=${CARRACK_DEV_LINKED_PORT:-5583}
pg_port=${CARRACK_DEV_CLOUD_PG_PORT:-5584}
dashboard_port=${DASHBOARD_CLOUD_PORT:-3481}
state=${CARRACK_DEV_CLOUD_DIR:-$here/.carrack-cloud}
pg=${CARRACK_DEV_CLOUD_PG_CONTAINER:-carrack-dashboard-cloud-pg-$cloud_port}
cloud="http://localhost:$cloud_port"
hosted="http://localhost:$hosted_port"
linked="http://localhost:$linked_port"
dashboard="http://localhost:$dashboard_port"
linked_dashboard="http://umbrella.carrack.localhost:$dashboard_port"

rm -rf "$state"
mkdir -p "$state"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  docker rm -f "$pg" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
wait_for() { for _ in $(seq 150); do curl -sf "$1" >/dev/null && return; sleep 0.2; done; fail "$1 did not come up"; }
param() { sed -nE "s/.*[?&]$1=([^&]+).*/\1/p" <<<"$2"; }
pkce() {
  verifier=$(openssl rand -base64 48 | tr -d '=+/\n')
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
}

step "Postgres on $pg_port"
docker rm -f "$pg" >/dev/null 2>&1 || true
docker run -d --name "$pg" -p "127.0.0.1:$pg_port:5432" -e POSTGRES_USER=carrack -e POSTGRES_PASSWORD=carrack \
  -e POSTGRES_DB=cloud postgres:17 >/dev/null
# Over TCP: during initdb the server listens on its socket only, then restarts.
for _ in $(seq 200); do docker exec "$pg" pg_isready -h 127.0.0.1 -U carrack -d cloud >/dev/null 2>&1 && break; sleep 0.3; done

step "carrack-cloud at $cloud"
client_secret=$(openssl rand -hex 24)
CARRACK_CLOUD_LISTEN="127.0.0.1:$cloud_port" CARRACK_CLOUD_PUBLIC_URL="$cloud" \
  CARRACK_CLOUD_DATABASE_URL="postgres://carrack:carrack@127.0.0.1:$pg_port/cloud" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_DEV=true \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 CARRACK_CLOUD_TENANT_DOMAIN=carrack.localhost \
  CARRACK_CLOUD_PRIMARY_API_URL="$hosted" CARRACK_CLOUD_PRIMARY_CLIENT_ID=carrack-hosted \
  CARRACK_CLOUD_PRIMARY_CLIENT_SECRET="$client_secret" "$cloud_bin" >"$state/cloud.log" 2>&1 &
pids+=($!)
wait_for "$cloud/healthz"

step "hosted server at $hosted"
hosted_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$state/hosted" CARRACK_LISTEN="127.0.0.1:$hosted_port" CARRACK_PUBLIC_URL="$hosted" \
  CARRACK_BOOTSTRAP_TOKEN="$hosted_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_URL="$cloud" CARRACK_CLOUD_PRIMARY=true \
  CARRACK_CLOUD_CLIENT_ID=carrack-hosted CARRACK_CLOUD_CLIENT_SECRET="$client_secret" \
  "$carrack" >"$state/hosted.log" 2>&1 &
pids+=($!)
wait_for "$hosted/healthz"

redirect() { curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$@"; }

# Signs $1 in to the cloud with an email link, in cookie jar $state/$1.jar.
cloud_sign_in() {
  jar="$state/$1.jar"
  curl -sf -b "$jar" -c "$jar" "$cloud/login/email" --data-urlencode "email=$1" >/dev/null
  local link
  link=$(grep -F "$1" "$state/cloud.log" | grep -oE "$cloud/login/email/verify\?token=[A-Za-z0-9_-]+" | tail -n1)
  [[ -n $link ]] || fail "no sign-in link for $1"
  [[ $(redirect "$cloud/login/email/verify" --data-urlencode "token=$(param token "$link")") == "$cloud/" ]] || fail "$1 did not sign in"
}

# Signs the cloud user in jar $1 in to server $2 as the dashboard does; prints the session.
server_session() {
  jar="$state/$1.jar"
  pkce
  local next
  next=$(redirect -G "$2/auth/login" --data-urlencode "redirect_uri=$3/sso/callback" --data-urlencode state=s1 \
    --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
  while [[ $next != "$3"* ]]; do
    [[ -n $next ]] || fail "the sign-in at $2 stopped before the dashboard"
    next=$(redirect "$next")
  done
  curl -sf "$2/auth/token" -H 'content-type: application/json' \
    -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token
}
api() { curl -sf -X "$3" "$1/api/v1$4" -H "Authorization: Bearer $2" -H 'content-type: application/json' ${5:+-d "$5"}; }

step "sign ada, grace, and bill in to the cloud"
for who in ada@example.com grace@example.com bill@initech.example; do cloud_sign_in "$who"; done

step "tenant umbrella and the linked server at $linked"
jar="$state/ada@example.com.jar"
pkce
next=$(redirect -G "$cloud/oauth/authorize" --data-urlencode response_type=code --data-urlencode client_id=carrack-dashboard \
  --data-urlencode "redirect_uri=$dashboard/cloud/callback" --data-urlencode scope=cloud --data-urlencode state=d1 \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
cloud_token=$(curl -sf "$cloud/oauth/token" -d grant_type=authorization_code --data-urlencode "code=$(param code "$next")" \
  --data-urlencode "redirect_uri=$dashboard/cloud/callback" -d client_id=carrack-dashboard \
  --data-urlencode "code_verifier=$verifier" | jq -r .access_token)
[[ $cloud_token == gtc_* ]] || fail "no cloud token"
registration=$(curl -sf "$cloud/v1/tenants" -H "Authorization: Bearer $cloud_token" -H 'content-type: application/json' \
  -d '{"slug":"umbrella","display_name":"Umbrella"}' | jq -r .registration_token)
linked_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$state/linked" CARRACK_LISTEN="127.0.0.1:$linked_port" CARRACK_PUBLIC_URL="$linked" \
  CARRACK_BOOTSTRAP_TOKEN="$linked_admin" CARRACK_DASHBOARD_ORIGINS="$linked_dashboard" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_URL="$cloud" \
  CARRACK_CLOUD_REGISTRATION_TOKEN="$registration" "$carrack" >"$state/linked.log" 2>&1 &
pids+=($!)
wait_for "$linked/healthz"
for _ in $(seq 150); do [[ $(curl -sf "$linked/auth/sso" | jq -r .enabled) == true ]] && break; sleep 0.2; done
[[ $(curl -sf "$linked/auth/sso" | jq -r .enabled) == true ]] || fail "the linked server did not register"

step "seed the hosted server"
ada=$(server_session ada@example.com "$hosted" "$dashboard")
grace=$(server_session grace@example.com "$hosted" "$dashboard")
bill=$(server_session bill@initech.example "$hosted" "$dashboard")
api "$hosted" "$ada" POST /orgs '{"slug":"acme","name":"Acme Inc."}' >/dev/null
api "$hosted" "$ada" POST /orgs/acme/registries '{"slug":"containers","format":"oci","description":"Service images"}' >/dev/null
api "$hosted" "$ada" POST /orgs/acme/registries '{"slug":"js","format":"npm","description":"Internal npm packages"}' >/dev/null
api "$hosted" "$ada" POST /orgs/acme/teams '{"slug":"platform","name":"Platform","grants":[{"actions":["read","write"]}]}' >/dev/null
api "$hosted" "$ada" POST /orgs/acme/teams '{"slug":"web","name":"Web","grants":[{"registries":"js","actions":["read","write"]}]}' >/dev/null
api "$hosted" "$grace" POST /orgs '{"slug":"globex","name":"Globex"}' >/dev/null
invitation=$(api "$hosted" "$grace" POST /orgs/globex/invitations '{"email":"ada@example.com"}' | jq -r .id)
api "$hosted" "$ada" POST "/invitations/$invitation/accept" '{}' >/dev/null
api "$hosted" "$bill" POST /orgs '{"slug":"initech","name":"Initech"}' >/dev/null
api "$hosted" "$bill" POST /orgs/initech/invitations '{"email":"ada@example.com"}' >/dev/null

step "seed the linked server"
ada_linked=$(server_session ada@example.com "$linked" "$linked_dashboard")
api "$linked" "$linked_admin" POST /orgs '{"slug":"umbrella","name":"Umbrella"}' >/dev/null
invitation=$(api "$linked" "$linked_admin" POST /orgs/umbrella/invitations '{"email":"ada@example.com","role":"admin"}' | jq -r .id)
api "$linked" "$ada_linked" POST "/invitations/$invitation/accept" '{}' >/dev/null

echo "$hosted_admin" >"$state/hosted-admin-token"
echo "$linked_admin" >"$state/linked-admin-token"
touch "$state/seeded"
step "ready: dashboard at $dashboard (hosted) and $linked_dashboard (linked); sign-in links in $state/cloud.log"
wait
