#!/usr/bin/env bash
# A fresh Carrack and Keycloak for the SAML Playwright tests (playwright.saml.config.ts). Keycloak's realm acme holds
# it@acme.test (username itadmin) and ada@acme.test (username ada), both with password "password" and in the group
# engineering, an OpenID Connect client, and a SAML client made from Carrack's SP metadata. The org acme signs in over
# OpenID Connect with Keycloak, making new people administrators, so the IT admin signs in to switch it to SAML.
# Keycloak's IdP metadata URL is written to CARRACK_DEV_SAML_DIR (dashboard/.carrack-saml). Needs a built carrack,
# docker, jq, curl, and openssl.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${CARRACK_DEV_SAML_PORT:-5248}
dashboard=${CARRACK_DEV_SAML_DASHBOARD:-http://localhost:5249}
keycloak_port=${CARRACK_DEV_KEYCLOAK_PORT:-8481}
keycloak=${CARRACK_DEV_KEYCLOAK_CONTAINER:-carrack-dashboard-keycloak-$port}
state=${CARRACK_DEV_SAML_DIR:-$here/.carrack-saml}
base="http://localhost:$port"
kc="http://localhost:$keycloak_port"

rm -rf "$state" && mkdir -p "$state"
token=$("$carrack" token generate)
docker rm -f "$keycloak" >/dev/null 2>&1 || true
docker run -d --name "$keycloak" -p "127.0.0.1:$keycloak_port:8080" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}" start-dev >/dev/null
CARRACK_DATA_DIR="$state/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 \
  "$carrack" >"$state/carrack.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; docker rm -f "$keycloak" >/dev/null 2>&1 || true' EXIT INT TERM

for _ in $(seq 300); do curl -sf "$kc/realms/master" >/dev/null && break; sleep 0.5; done
kc_token() {
  curl -sf "$kc/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli \
    -d username=admin -d password=admin | jq -r .access_token
}
kcapi() { curl -sf -X "$1" "$kc/admin$2" -H "Authorization: Bearer $(kc_token)" -H 'content-type: application/json' ${3:+-d "$3"}; }
kcapi POST /realms '{"realm":"acme","enabled":true}'
kcapi POST /realms/acme/groups '{"name":"engineering"}'
kcapi POST /realms/acme/users '{"username":"ada","email":"ada@acme.test","emailVerified":true,"firstName":"Ada","lastName":"Lovelace","enabled":true,"credentials":[{"type":"password","value":"password","temporary":false}]}'
kcapi POST /realms/acme/users '{"username":"itadmin","email":"it@acme.test","emailVerified":true,"firstName":"IT","lastName":"Admin","enabled":true,"credentials":[{"type":"password","value":"password","temporary":false}]}'
group=$(kcapi GET /realms/acme/groups | jq -r '.[0].id')
for user in ada itadmin; do
  id=$(kcapi GET "/realms/acme/users?username=$user&exact=true" | jq -r '.[0].id')
  kcapi PUT "/realms/acme/users/$id/groups/$group"
done
oidc_secret=$(openssl rand -hex 16)
kcapi POST /realms/acme/clients "{\"clientId\":\"carrack-oidc\",\"protocol\":\"openid-connect\",\"publicClient\":false,\"secret\":\"$oidc_secret\",\"standardFlowEnabled\":true,\"redirectUris\":[\"$base/auth/callback\"]}"
for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done
curl -sf -X PUT "$base/api/v1/orgs/acme/sso" -H "Authorization: Bearer $token" -H 'content-type: application/json' \
  -d "{\"protocol\":\"oidc\",\"issuer\":\"$kc/realms/acme\",\"client_id\":\"carrack-oidc\",\"client_secret\":\"$oidc_secret\",\"scopes\":[\"openid\",\"email\",\"profile\"],\"allowed_domains\":[\"acme.test\"],\"default_role\":\"admin\"}" >/dev/null
client=$(curl -sf "$base/auth/acme/saml/metadata" | curl -sf -X POST "$kc/admin/realms/acme/client-description-converter" \
  -H "Authorization: Bearer $(kc_token)" -H 'content-type: application/xml' --data-binary @-)
kcapi POST /realms/acme/clients "$(jq -c '.attributes += {"saml.client.signature":"false","saml.assertion.signature":"true","saml_name_id_format":"username","saml.force.name.id.format":"true"} | .frontchannelLogout = false | .protocolMappers = [
  {"name":"email","protocol":"saml","protocolMapper":"saml-user-property-mapper","config":{"user.attribute":"email","attribute.name":"email"}},
  {"name":"name","protocol":"saml","protocolMapper":"saml-user-property-mapper","config":{"user.attribute":"firstName","attribute.name":"name"}},
  {"name":"groups","protocol":"saml","protocolMapper":"saml-group-membership-mapper","config":{"attribute.name":"groups","full.path":"false"}}]' <<<"$client")"
echo "$kc/realms/acme/protocol/saml/descriptor" >"$state/idp-metadata-url"
touch "$state/ready"
echo "SAML dev environment ready: Carrack $base, Keycloak $kc (itadmin or ada / password)"
wait "$server"
