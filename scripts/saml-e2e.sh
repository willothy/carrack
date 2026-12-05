#!/usr/bin/env bash
# SAML sign-in and SSO enforcement end to end, through Keycloak in Docker.
#
# Self-hosted: a Carrack server is the service provider for the org acme. The
# Keycloak client is created from Carrack's SP metadata, Carrack reads
# Keycloak's IdP metadata by URL, and curl plays the browser: start the
# sign-in at Carrack, log in on Keycloak's form, post the signed response to
# Carrack's ACS, and redeem the code. The session creates a token that pulls an
# image with docker. Then the org verifies acme.test (a TXT record served by
# dnsmasq) and enforces SSO.
#
# Cloud mode: carrack-cloud is the service provider for the company Acme
# (SAML, verified acme.test) and a hosted registry server signs in through
# the cloud. ada signs in with company SSO and pulls with a token her session
# made. With company enforcement on, an email link for acme.test is refused;
# with the org's enforcement on, a session from an email link cannot act in
# the org while ada's company-SSO session can.
#
# Needs docker, jq, openssl, curl, and built binaries
# (cargo build -p carrack-server -p carrack-cloud). Ports: 5242-5249 and 8481.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
cloud_bin=${CARRACK_CLOUD_BIN:-$root/target/debug/carrack-cloud}
self_port=${SELF_PORT:-5242}
cloud_port=${CLOUD_PORT:-5243}
hosted_port=${HOSTED_PORT:-5244}
dashboard_port=${DASHBOARD_PORT:-5245}
pg_port=${PG_PORT:-5246}
dns_port=${DNS_PORT:-5247}
keycloak_port=${KEYCLOAK_PORT:-8481}
keycloak_image=${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}
prefix=${CONTAINER_PREFIX:-carrack-saml-e2e-$$}
keycloak="$prefix-keycloak" pg="$prefix-pg" dns="$prefix-dns"
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do { kill "$pid" && wait "$pid"; } 2>/dev/null || true; done
  docker rm -f "$keycloak" "$pg" "$dns" >/dev/null 2>&1 || true
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^localhost:($self_port|$hosted_port)/" | xargs docker rmi -f >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
self="http://localhost:$self_port"
cloud="http://localhost:$cloud_port"
hosted="http://localhost:$hosted_port"
dashboard="http://localhost:$dashboard_port"
kc="http://localhost:$keycloak_port"

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; for log in "$work"/*.log; do echo "--- $log"; tail -n 30 "$log"; done; exit 1; }
wait_for() { for _ in $(seq 300); do curl -sf "$1" >/dev/null && return; sleep 0.5; done; fail "$1 did not come up"; }
pkce() {
  verifier=$(openssl rand -base64 48 | tr -d '=+/\n')
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
}
param() { sed -nE "s/.*[?&]$1=([^&]+).*/\1/p" <<<"$2"; }
urldecode() { printf '%b' "${1//%/\\x}"; }
html() { sed -e 's/&amp;/\&/g' -e 's/&#x3d;/=/g' -e 's/&#61;/=/g' -e 's/&quot;/"/g'; }
# The value of the hidden input $1 in the HTML file $2.
hidden() { grep -oE "name=\"$1\" value=\"[^\"]*\"" "$2" | head -n1 | sed -E 's/.*value="([^"]*)"/\1/' | html; }
api() {
  local base=$1 credential=$2 method=$3 path=$4
  curl -sf -X "$method" "$base/api/v1$path" -H "Authorization: Bearer $credential" \
    -H 'content-type: application/json' ${5:+-d "$5"}
}
status() {
  local base=$1 credential=$2 method=$3 path=$4
  curl -s -o /dev/null -w '%{http_code}' -X "$method" "$base/api/v1$path" -H "Authorization: Bearer $credential" \
    -H 'content-type: application/json' ${5:+-d "$5"}
}

# Serves TXT records ("name=value" arguments) on $dns_port.
serve_txt() {
  docker rm -f "$dns" >/dev/null 2>&1 || true
  local records=()
  for record in "$@"; do records+=("--txt-record=${record%%=*},\"${record#*=}\""); done
  docker run -d --name "$dns" -p "127.0.0.1:$dns_port:53/udp" -p "127.0.0.1:$dns_port:53/tcp" alpine:3.20 \
    sh -c "apk add -q --no-cache dnsmasq >/dev/null && exec dnsmasq -k --no-resolv --no-hosts --log-facility=- --log-queries ${records[*]}" >/dev/null
  for _ in $(seq 60); do docker logs "$dns" 2>&1 | grep -q 'started' && return; sleep 0.5; done
  fail "dnsmasq did not start"
}

step "start Keycloak at $kc"
docker run -d --name "$keycloak" -p "127.0.0.1:$keycloak_port:8080" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$keycloak_image" start-dev >/dev/null
wait_for "$kc/realms/master"
kc_token() {
  curl -sf "$kc/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli \
    -d username=admin -d password=admin | jq -r .access_token
}
kcapi() {
  local method=$1 path=$2
  curl -sf -X "$method" "$kc/admin$path" -H "Authorization: Bearer $(kc_token)" -H 'content-type: application/json' \
    ${3:+-d "$3"}
}
kcapi POST /realms '{"realm":"acme","enabled":true}'
kcapi POST /realms/acme/groups '{"name":"engineering"}'
for person in ada:Ada carol:Carol; do
  user=${person%%:*}
  kcapi POST /realms/acme/users "{\"username\":\"$user\",\"email\":\"$user@acme.test\",\"emailVerified\":true,\"firstName\":\"${person#*:}\",\"lastName\":\"Test\",\"enabled\":true,\"credentials\":[{\"type\":\"password\",\"value\":\"password\",\"temporary\":false}]}"
done
ada_kc=$(kcapi GET '/realms/acme/users?username=ada&exact=true' | jq -r '.[0].id')
group=$(kcapi GET /realms/acme/groups | jq -r '.[] | select(.name == "engineering") | .id')
kcapi PUT "/realms/acme/users/$ada_kc/groups/$group"
idp_metadata="$kc/realms/acme/protocol/saml/descriptor"

# Creates the Keycloak client for an SP from its metadata (Keycloak's import
# converts it), then has Keycloak sign assertions with RSA-SHA256, skip
# request signatures, use usernames as persistent NameIDs, and send email,
# name, and groups.
add_saml_client() {
  local metadata_url=$1
  curl -sf "$metadata_url" >"$work/sp.xml"
  local client
  client=$(curl -sf -X POST "$kc/admin/realms/acme/client-description-converter" -H "Authorization: Bearer $(kc_token)" \
    -H 'content-type: application/xml' --data-binary @"$work/sp.xml")
  client=$(jq -c '.attributes += {"saml.client.signature":"false","saml.assertion.signature":"true","saml.server.signature":"true","saml.signature.algorithm":"RSA_SHA256","saml_name_id_format":"username","saml.force.name.id.format":"true","saml.authnstatement":"true"} | .frontchannelLogout = false | .protocolMappers = [
      {"name":"email","protocol":"saml","protocolMapper":"saml-user-property-mapper","config":{"user.attribute":"email","attribute.name":"email","attribute.nameformat":"Basic"}},
      {"name":"name","protocol":"saml","protocolMapper":"saml-user-property-mapper","config":{"user.attribute":"firstName","attribute.name":"name","attribute.nameformat":"Basic"}},
      {"name":"groups","protocol":"saml","protocolMapper":"saml-group-membership-mapper","config":{"attribute.name":"groups","full.path":"false","single":"false","attribute.nameformat":"Basic"}}]' <<<"$client")
  kcapi POST /realms/acme/clients "$client"
}

# Plays the browser from a URL that leads to Keycloak until Keycloak posts
# its response to an ACS, logging in as $2 if Keycloak asks. Leaves the
# response's form in $work/post.html and prints the ACS URL.
keycloak_login() {
  local url=$1 user=$2 jar=$3
  curl -s -L -b "$jar" -c "$jar" -o "$work/page.html" "$url"
  if grep -q 'id="kc-form-login"' "$work/page.html"; then
    local action
    action=$(grep -oE 'id="kc-form-login"[^>]*action="[^"]*"' "$work/page.html" | sed -E 's/.*action="([^"]*)"/\1/' | html)
    curl -s -b "$jar" -c "$jar" -o "$work/page.html" --data-urlencode "username=$user" \
      --data-urlencode password=password "$action"
  fi
  grep -q 'name="SAMLResponse"' "$work/page.html" || fail "Keycloak did not post a response: $(head -c 600 "$work/page.html")"
  cp "$work/page.html" "$work/post.html"
  # SAML_CAPTURE=<dir> keeps each response and the IdP metadata, for test vectors.
  if [[ -n ${SAML_CAPTURE:-} ]]; then
    hidden SAMLResponse "$work/post.html" | openssl base64 -d -A >"$SAML_CAPTURE/response-$(date +%s).xml"
    curl -sf "$idp_metadata" >"$SAML_CAPTURE/idp-metadata.xml"
  fi
  grep -oE '<form[^>]*action="[^"]*"' "$work/post.html" | head -n1 | sed -E 's/.*action="([^"]*)"/\1/' | html
}

# Posts the response in $work/post.html to its ACS; prints the redirect.
post_response() {
  local acs=$1 jar=$2
  local relay
  relay=$(hidden RelayState "$work/post.html")
  curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$acs" \
    --data-urlencode "SAMLResponse=$(hidden SAMLResponse "$work/post.html")" ${relay:+--data-urlencode "RelayState=$relay"}
}

# A tiny image to push and pull.
mkdir -p "$work/image" "$work/docker"
printf 'hello\n' >"$work/image/hello.txt"
printf 'FROM scratch\nCOPY hello.txt /\n' >"$work/image/Dockerfile"
export DOCKER_CONFIG="$work/docker"
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
push_image() {
  local host=$1 credential=$2 ref=$3
  echo "$credential" | docker login "$host" -u admin --password-stdin >/dev/null
  docker build -q -t "$host/$ref" "$work/image" >/dev/null
  docker push -q "$host/$ref" >/dev/null
  docker rmi -f "$host/$ref" >/dev/null
  docker logout "$host" >/dev/null
}
pull_image() {
  local host=$1 credential=$2 ref=$3
  echo "$credential" | docker login "$host" -u ci --password-stdin >/dev/null
  docker pull -q "$host/$ref" >/dev/null || fail "docker pull $host/$ref"
  docker rmi -f "$host/$ref" >/dev/null
  docker logout "$host" >/dev/null
}

########################################################################
step "self-hosted: start Carrack at $self"
self_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/self" CARRACK_LISTEN="127.0.0.1:$self_port" CARRACK_PUBLIC_URL="$self" \
  CARRACK_BOOTSTRAP_TOKEN="$self_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 CARRACK_DNS_SERVER="127.0.0.1:$dns_port" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" "$carrack" >"$work/self.log" 2>&1 &
pids+=($!)
wait_for "$self/healthz"
api "$self" "$self_admin" POST /orgs '{"slug":"acme"}' >/dev/null
api "$self" "$self_admin" POST /orgs/acme/registries '{"slug":"containers","format":"oci"}' >/dev/null
api "$self" "$self_admin" POST /orgs/acme/teams \
  '{"slug":"eng","name":"Engineering","idp_group":"engineering","grants":[{"registries":"containers","actions":["read"]}]}' >/dev/null
push_image "localhost:$self_port" "$self_admin" acme/containers/hello:1

step "self-hosted: connect Keycloak by metadata URL, from Carrack's SP metadata"
add_saml_client "$self/auth/acme/saml/metadata"
api "$self" "$self_admin" PUT /orgs/acme/sso "{\"protocol\":\"saml\",\"metadata_url\":\"$idp_metadata\",\"groups_attribute\":\"groups\",\"allowed_domains\":[\"acme.test\"]}" \
  | jq -c '{protocol, idp_entity_id, sso_url, acs_url, certificates: [.certificates[].sha256[0:23]]}'

# Signs in at a server through its login URL ($1 base, $2 path); prints the session.
sso_session() {
  local base=$1 path=$2 user=$3 jar=$4
  pkce
  local next acs
  next=$(curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' -G "$base$path" \
    --data-urlencode "redirect_uri=$dashboard/sso/callback" --data-urlencode state=dashboard-state \
    --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
  [[ -n $next ]] || fail "no redirect from $base$path"
  echo "$next" >"$work/start.url"
  acs=$(keycloak_login "$next" "$user" "$jar")
  next=$(post_response "$acs" "$jar")
  # Through the cloud's redirects (cloud mode) to the dashboard.
  while [[ $next != "$dashboard"* ]]; do
    [[ -n $next ]] || fail "the sign-in stopped before the dashboard"
    next=$(curl -s -o /dev/null -b "$jar" -c "$jar" -w '%{redirect_url}' "$next")
  done
  [[ -z $(param error "$next") ]] || fail "sign-in refused: $(urldecode "$(param error_description "$next")")"
  test "$(param state "$next")" = dashboard-state || fail "state"
  curl -sf "$base/auth/token" -H 'content-type: application/json' \
    -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token
}

step "self-hosted: ada signs in through Keycloak"
self_jar="$work/self-jar"
ada=$(sso_session "$self" /auth/acme/login ada "$self_jar")
[[ $ada == gtu_* ]] || fail "no session"
api "$self" "$ada" GET /me | jq -c '{email: .user.email, name: .user.name, memberships: [.memberships[] | {org: .org.slug, role}]}'
test "$(api "$self" "$self_admin" GET /orgs/acme/teams/eng | jq -r '.members[0].source')" = idp || fail "team sync"

step "self-hosted: the session creates a token that pulls"
token=$(api "$self" "$ada" POST /orgs/acme/tokens '{"name":"ci","grants":[{"registries":"containers","actions":["read"]}]}' | jq -r .secret)
[[ $token == gty_* ]] || fail "no token"
pull_image "localhost:$self_port" "$token" acme/containers/hello:1
echo "pulled acme/containers/hello:1 with ada's token"

step "self-hosted: a replayed response is refused"
replay=$(post_response "$(grep -oE '<form[^>]*action="[^"]*"' "$work/post.html" | head -n1 | sed -E 's/.*action="([^"]*)"/\1/' | html)" "$self_jar" || true)
echo "replay: ${replay:-refused with no redirect}"
[[ -z $replay || -n $(param error "$replay") ]] || fail "a response worked twice"

step "self-hosted: verify acme.test and enforce SSO"
domain=$(api "$self" "$self_admin" POST /orgs/acme/sso/domains '{"domain":"acme.test"}')
serve_txt "$(jq -r .txt_record.name <<<"$domain")=$(jq -r .txt_record.value <<<"$domain")"
api "$self" "$self_admin" POST /orgs/acme/sso/domains/acme.test/verify | jq -c '{domain, verified}'
api "$self" "$self_admin" PUT /orgs/acme/sso/enforcement '{"enforced":true}' | jq -c .
test "$(status "$self" "$ada" GET /orgs/acme/registries)" = 200 || fail "ada's SSO session was shut out"
echo "ada's session still works under enforcement"

########################################################################
step "cloud mode: start Postgres, carrack-cloud at $cloud, and the hosted server at $hosted"
docker run -d --name "$pg" -p "127.0.0.1:$pg_port:5432" -e POSTGRES_USER=carrack -e POSTGRES_PASSWORD=carrack \
  -e POSTGRES_DB=cloud postgres:17 >/dev/null
for _ in $(seq 100); do docker exec "$pg" pg_isready -U carrack -d cloud >/dev/null 2>&1 && break; sleep 0.3; done
sleep 1
client_secret=$(openssl rand -hex 24)
CARRACK_CLOUD_LISTEN="127.0.0.1:$cloud_port" CARRACK_CLOUD_PUBLIC_URL="$cloud" \
  CARRACK_CLOUD_DATABASE_URL="postgres://carrack:carrack@127.0.0.1:$pg_port/cloud" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_DEV=true CARRACK_CLOUD_DNS_SERVER="127.0.0.1:$dns_port" \
  CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 CARRACK_CLOUD_TENANT_DOMAIN=carrack.localhost \
  CARRACK_CLOUD_PRIMARY_API_URL="$hosted" CARRACK_CLOUD_PRIMARY_CLIENT_ID=carrack-hosted \
  CARRACK_CLOUD_PRIMARY_CLIENT_SECRET="$client_secret" "$cloud_bin" >"$work/cloud.log" 2>&1 &
pids+=($!)
wait_for "$cloud/healthz"
hosted_admin=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/hosted" CARRACK_LISTEN="127.0.0.1:$hosted_port" CARRACK_PUBLIC_URL="$hosted" \
  CARRACK_BOOTSTRAP_TOKEN="$hosted_admin" CARRACK_DASHBOARD_ORIGINS="$dashboard" CARRACK_DNS_SERVER="127.0.0.1:$dns_port" \
  CARRACK_ENCRYPTION_KEY="$(openssl rand -base64 32)" CARRACK_CLOUD_URL="$cloud" CARRACK_CLOUD_PRIMARY=true \
  CARRACK_CLOUD_CLIENT_ID=carrack-hosted CARRACK_CLOUD_CLIENT_SECRET="$client_secret" \
  "$carrack" >"$work/hosted.log" 2>&1 &
pids+=($!)
wait_for "$hosted/healthz"
for _ in $(seq 100); do [[ $(curl -sf "$hosted/auth/sso" | jq -r .enabled) == true ]] && break; sleep 0.2; done

# Signs a fresh browser in to the cloud with an email link; prints the jar.
email_sign_in() {
  local email=$1 jar="$work/jar-$1"
  curl -sf -b "$jar" -c "$jar" "$cloud/login/email" --data-urlencode "email=$email" >/dev/null
  local link
  link=$(grep -oE "$cloud/login/email/verify\?token=[A-Za-z0-9_-]+" "$work/cloud.log" | tail -n1)
  curl -s -o /dev/null -b "$jar" -c "$jar" "$cloud/login/email/verify" --data-urlencode "token=$(param token "$link")"
  echo "$jar"
}

step "cloud mode: the owner sets up the company Acme with Keycloak over SAML"
owner_jar=$(email_sign_in owner@ops.test)
pkce
next=$(curl -s -o /dev/null -b "$owner_jar" -w '%{redirect_url}' -G "$cloud/oauth/authorize" \
  --data-urlencode response_type=code --data-urlencode client_id=carrack-dashboard \
  --data-urlencode "redirect_uri=$dashboard/cloud/callback" --data-urlencode scope=cloud --data-urlencode state=d1 \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
owner_token=$(curl -sf "$cloud/oauth/token" -d grant_type=authorization_code --data-urlencode "code=$(param code "$next")" \
  --data-urlencode "redirect_uri=$dashboard/cloud/callback" -d client_id=carrack-dashboard \
  --data-urlencode "code_verifier=$verifier" | jq -r .access_token)
capi() { curl -sf -X "$1" "$cloud/v1$2" -H "Authorization: Bearer $owner_token" -H 'content-type: application/json' ${3:+-d "$3"}; }
company=$(capi POST /companies '{"name":"Acme"}' | jq -r .id)
add_saml_client "$cloud/login/saml/$company/metadata"
record=$(capi PUT "/companies/$company/sso" "{\"protocol\":\"saml\",\"metadata_url\":\"$idp_metadata\",\"domains\":[\"acme.test\"]}" \
  | jq -r '.domains[0].txt_record | "\(.name)=\(.value)"')
serve_txt "$(jq -r .txt_record.name <<<"$domain")=$(jq -r .txt_record.value <<<"$domain")" "$record"
capi POST "/companies/$company/domains/acme.test/verify" | jq -c '{sso: .sso.protocol, acs: .sso.acs_url, domains: [.domains[] | {domain, verified}]}'

step "cloud mode: ada signs in to the hosted server with company SSO"
ada_jar="$work/ada-jar"
# The hosted server sends her to the cloud, whose sign-in page offers company SSO.
pkce
next=$(curl -s -o /dev/null -b "$ada_jar" -c "$ada_jar" -w '%{redirect_url}' -G "$hosted/auth/login" \
  --data-urlencode "redirect_uri=$dashboard/sso/callback" --data-urlencode state=dashboard-state \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
login=$(curl -s -o /dev/null -b "$ada_jar" -c "$ada_jar" -w '%{redirect_url}' "$next")
[[ $login == "$cloud/login?"* ]] || fail "expected the cloud's sign-in page, got $login"
return_to=$(urldecode "$(param return_to "$login")")
next=$(curl -s -o /dev/null -b "$ada_jar" -c "$ada_jar" -w '%{redirect_url}' "$cloud/login/sso" \
  --data-urlencode email=ada@acme.test --data-urlencode "return_to=$return_to")
[[ $next == "$kc/"* ]] || fail "company SSO went to $next"
acs=$(keycloak_login "$next" ada "$ada_jar")
[[ $acs == "$cloud/login/saml/$company/acs" ]] || fail "Keycloak posted to $acs"
next=$(post_response "$acs" "$ada_jar")
while [[ $next != "$dashboard"* ]]; do
  [[ -n $next ]] || fail "the cloud sign-in stopped before the dashboard"
  next=$(curl -s -o /dev/null -b "$ada_jar" -c "$ada_jar" -w '%{redirect_url}' "$next")
done
cloud_ada=$(curl -sf "$hosted/auth/token" -H 'content-type: application/json' \
  -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token)
[[ $cloud_ada == gtu_* ]] || fail "no hosted session"
api "$hosted" "$cloud_ada" GET /me | jq -c '{email: .user.email, session: .session}'

step "cloud mode: ada creates an org; her session's token pulls"
api "$hosted" "$cloud_ada" POST /orgs '{"slug":"acme"}' >/dev/null
api "$hosted" "$cloud_ada" POST /orgs/acme/registries '{"slug":"containers","format":"oci"}' >/dev/null
push_image "localhost:$hosted_port" "$hosted_admin" acme/containers/hello:1
token=$(api "$hosted" "$cloud_ada" POST /orgs/acme/tokens '{"name":"ci","grants":[{"registries":"containers","actions":["read"]}]}' | jq -r .secret)
pull_image "localhost:$hosted_port" "$token" acme/containers/hello:1
echo "pulled acme/containers/hello:1 from the hosted server with ada's token"

step "cloud mode: the org enforces SSO; an email-link session cannot act in it"
domain=$(api "$hosted" "$cloud_ada" POST /orgs/acme/sso/domains '{"domain":"acme.test"}')
serve_txt "$(jq -r .txt_record.name <<<"$domain")=$(jq -r .txt_record.value <<<"$domain")" "$record"
api "$hosted" "$cloud_ada" POST /orgs/acme/sso/domains/acme.test/verify >/dev/null
api "$hosted" "$cloud_ada" PUT /orgs/acme/sso/enforcement '{"enforced":true}' | jq -c '{enforced, domains, provider}'
test "$(status "$hosted" "$cloud_ada" GET /orgs/acme/registries)" = 200 || fail "ada's company-SSO session was shut out"
api "$hosted" "$cloud_ada" POST /orgs/acme/invitations '{"email":"carol@acme.test"}' >/dev/null
carol_jar=$(email_sign_in carol@acme.test)
pkce
next=$(curl -s -o /dev/null -b "$carol_jar" -c "$carol_jar" -w '%{redirect_url}' -G "$hosted/auth/login" \
  --data-urlencode "redirect_uri=$dashboard/sso/callback" --data-urlencode state=s \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)
while [[ $next != "$dashboard"* ]]; do next=$(curl -s -o /dev/null -b "$carol_jar" -c "$carol_jar" -w '%{redirect_url}' "$next"); done
carol=$(curl -sf "$hosted/auth/token" -H 'content-type: application/json' \
  -d "{\"code\":\"$(param code "$next")\",\"code_verifier\":\"$verifier\"}" | jq -r .token)
invitation=$(api "$hosted" "$carol" GET /invitations | jq -r '.[0].id')
api "$hosted" "$carol" POST "/invitations/$invitation/accept" '{}' >/dev/null
api "$hosted" "$carol" GET /me | jq -c '[.memberships[] | {org: .org.slug, sso_required}]'
test "$(api "$hosted" "$carol" GET /me | jq -r '.memberships[0].sso_required')" = true || fail "sso_required"
test "$(status "$hosted" "$carol" GET /orgs/acme/registries)" = 404 || fail "carol's email-link session acted in the org"
echo "carol's email-link session is shut out of acme"

step "cloud mode: with company enforcement on, an email link for acme.test is refused"
capi PUT "/companies/$company/enforcement" '{"enforced":true}' | jq -c '{enforce_sso}'
links=$(grep -c "login/email/verify" "$work/cloud.log")
code=$(curl -s -o "$work/refused.html" -w '%{http_code}' "$cloud/login/email" --data-urlencode email=dave@acme.test)
test "$code" = 403 || fail "an email link was offered to an enforced domain ($code)"
grep -q "requires signing in with your company" "$work/refused.html" || fail "refusal page"
test "$(grep -c "login/email/verify" "$work/cloud.log")" = "$links" || fail "a link was sent"
echo "email link for dave@acme.test refused: $code"
test "$(curl -s -o /dev/null -w '%{http_code}' -b "$carol_jar" "$cloud/")" = 303 || fail "carol's cloud session survived"
echo "carol's email-link cloud session no longer works"
test "$(status "$hosted" "$cloud_ada" GET /orgs/acme/registries)" = 200 || fail "ada was shut out"

step "audit"
api "$self" "$self_admin" GET '/orgs/acme/audit?limit=100' | jq -r 'reverse | .[] | "\(.action) \(.actor.kind) \(.actor.name // "")"' | grep -E 'sso|auth.login|token' || true
test "$(api "$self" "$self_admin" GET /orgs/acme/audit/verify | jq -r .broken_at)" = null || fail "self-hosted audit chain"
test "$(api "$hosted" "$hosted_admin" GET /orgs/acme/audit/verify | jq -r .broken_at)" = null || fail "hosted audit chain"
echo
echo "SAML end-to-end passed"
