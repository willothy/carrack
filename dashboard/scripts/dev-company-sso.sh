#!/usr/bin/env bash
# scripts/dev-cloud.sh plus what company single sign-on needs, for playwright.company-sso.config.ts: Keycloak with a
# realm (acme) holding ada@example.com (username ada, password "password"), and a DNS server (scripts/dev-dns.mjs)
# that Carrack Cloud verifies company domains against, answering TXT queries from $state/dns.json. Keycloak's admin
# URL is written to $state/keycloak-url. Needs what dev-cloud.sh needs, plus node.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
state=${CARRACK_DEV_COMPANY_SSO_DIR:-$here/.carrack-company-sso}
dns_port=${CARRACK_DEV_DNS_PORT:-5246}
keycloak_port=${CARRACK_DEV_KEYCLOAK_PORT:-8481}
keycloak=${CARRACK_DEV_KEYCLOAK_CONTAINER:-carrack-dashboard-keycloak-$keycloak_port}
kc="http://localhost:$keycloak_port"

rm -rf "$state" && mkdir -p "$state"
echo '{}' >"$state/dns.json"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker rm -f "$keycloak" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM

node "$here/scripts/dev-dns.mjs" "$dns_port" "$state/dns.json" >"$state/dns.log" 2>&1 &
pids+=($!)
docker rm -f "$keycloak" >/dev/null 2>&1 || true
docker run -d --name "$keycloak" -p "127.0.0.1:$keycloak_port:8080" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}" start-dev >/dev/null

CARRACK_CLOUD_DNS_SERVER="127.0.0.1:$dns_port" "$here/scripts/dev-cloud.sh" &
pids+=($!)

for _ in $(seq 300); do curl -sf "$kc/realms/master" >/dev/null && break; sleep 0.5; done
kc_token() {
  curl -sf "$kc/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli \
    -d username=admin -d password=admin | jq -r .access_token
}
kcapi() { curl -sf -X "$1" "$kc/admin$2" -H "Authorization: Bearer $(kc_token)" -H 'content-type: application/json' ${3:+-d "$3"}; }
kcapi POST /realms '{"realm":"acme","enabled":true}'
kcapi POST /realms/acme/users '{"username":"ada","email":"ada@example.com","emailVerified":true,"firstName":"Ada","lastName":"Lovelace","enabled":true,"credentials":[{"type":"password","value":"password","temporary":false}]}'
echo "$kc" >"$state/keycloak-url"
touch "$state/ready"
echo "company SSO dev environment ready: Keycloak $kc (ada / password), DNS 127.0.0.1:$dns_port"
wait "${pids[1]}"
