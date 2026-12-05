#!/usr/bin/env bash
# Signs in to a fresh Carrack through a real OIDC provider: Dex in Docker with a
# static password user and a static client. The browser's part is played by
# curl: start the sign-in at Carrack, log in on Dex's password form, follow the
# redirects back to the (pretend) dashboard, and redeem the code with the PKCE
# verifier. The session then reads /api/v1/me, npm whoami, and logs out.
# Needs docker, jq, openssl, and a built `carrack` (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5089}
dex_port=${DEX_PORT:-5590}
dex_image=${DEX_IMAGE:-ghcr.io/dexidp/dex:v2.43.1}
work=$(mktemp -d)
dex=${DEX_CONTAINER:-carrack-sso-e2e-$$}
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; docker rm -f "$dex" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
base="http://localhost:$port"
issuer="http://localhost:$dex_port/dex"
dashboard="http://localhost:5091"

step() { printf '\n== %s\n' "$*"; }

step "start Dex at $issuer"
# The hash is bcrypt("password"), from Dex's example config.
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
    redirectURIs: ["$base/auth/callback"]
EOF
docker run -d --name "$dex" -p "127.0.0.1:$dex_port:5556" -v "$work/dex.yaml:/etc/dex/config.yaml:ro" \
  "$dex_image" dex serve /etc/dex/config.yaml >/dev/null
for _ in $(seq 100); do curl -sf "$issuer/.well-known/openid-configuration" >/dev/null && break; sleep 0.2; done

step "start Carrack at $base"
token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  local credential=$1 method=$2 path=$3
  curl -sf -X "$method" "$base/api/v1$path" -H "Authorization: Bearer $credential" \
    -H 'content-type: application/json' ${4:+-d "$4"}
}

step "configure the org's SSO connection and a team"
api "$token" PUT /orgs/acme/sso "{\"issuer\":\"$issuer\",\"client_id\":\"carrack\",\"client_secret\":\"carrack-client-secret\",\"allowed_domains\":[\"example.com\"]}" | jq -c .
api "$token" POST /orgs/acme/registries '{"slug":"js","format":"npm"}' >/dev/null
api "$token" POST /orgs/acme/teams '{"slug":"web","grants":[{"registries":"js","actions":["read","write"]}]}' >/dev/null
test "$(curl -sf "$base/auth/acme/sso" | jq -r .enabled)" = true

step "sign in as ada through Dex's password form"
verifier=$(openssl rand -base64 48 | tr -d '=+/\n')
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
jar="$work/cookies"
redirect() { curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$@"; }
next=$(redirect -G "$base/auth/acme/login" --data-urlencode "redirect_uri=$dashboard/callback" \
  --data-urlencode "state=dashboard-state" --data-urlencode "code_challenge=$challenge" \
  --data-urlencode "code_challenge_method=S256")
case $next in "$issuer"/*) ;; *) echo "expected a redirect to Dex, got: $next"; exit 1 ;; esac
# Dex sends the browser on to its password connector's form; post to it.
form=$(curl -s -o /dev/null -L -b "$jar" -c "$jar" -w '%{url_effective}' "$next")
next=$(redirect --data-urlencode login=ada@example.com --data-urlencode password=password "$form")
# Back through Dex's approval redirect and Carrack's callback, stopping at the dashboard.
while [[ $next != "$dashboard"* ]]; do
  [[ -n $next ]] || { echo "the sign-in stopped before reaching the dashboard"; cat "$work/carrack.log"; exit 1; }
  next=$(redirect "$next")
done
echo "dashboard callback: ${next%%code=*}code=…"
code=$(sed -E 's/.*[?&]code=([^&]+).*/\1/' <<<"$next")
test "$(sed -E 's/.*[?&]state=([^&]+).*/\1/' <<<"$next")" = dashboard-state

session=$(curl -sf "$base/auth/token" -H 'content-type: application/json' \
  -d "{\"code\":\"$code\",\"code_verifier\":\"$verifier\"}" | jq -r .token)
[[ $session == gtu_* ]] || { echo "no session"; exit 1; }
if curl -sf "$base/auth/token" -H 'content-type: application/json' \
  -d "{\"code\":\"$code\",\"code_verifier\":\"$verifier\"}" >/dev/null; then
  echo "a sign-in code worked twice"; exit 1
fi

step "use the session"
me=$(api "$session" GET /me)
jq -c '{kind, email: .user.email, memberships: [.memberships[] | {org: .org.slug, role}]}' <<<"$me"
test "$(jq -r .user.email <<<"$me")" = ada@example.com
user_id=$(jq -r .user.id <<<"$me")
api "$token" PUT "/orgs/acme/teams/web/members/$user_id" >/dev/null
test "$(curl -sf "$base/npm/acme/js/-/whoami" -H "Authorization: Bearer $session" | jq -r .username)" = ada@example.com
api "$session" POST /orgs/acme/tokens '{"name":"laptop","grants":[{"registries":"js","actions":["read"]}]}' \
  | jq -c '{name: .token.name, user_bound: (.token.user_id != null)}'

step "log out"
curl -sf -X POST "$base/auth/logout" -H "Authorization: Bearer $session"
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/v1/me" -H "Authorization: Bearer $session")" = 401

step "audit"
api "$token" GET '/orgs/acme/audit?limit=100' | jq -r 'reverse | .[] | "\(.action) \(.actor.kind) \(.actor.name // "")"'
test "$(api "$token" GET /orgs/acme/audit/verify | jq -r .broken_at)" = null
echo
echo "SSO end-to-end passed"
