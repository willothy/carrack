#!/usr/bin/env bash
# Runs a local Carrack for dashboard development and seeds it once with OCI, npm, and cargo packages published by
# the real docker, npm, and cargo CLIs, following the flows in scripts/*-e2e.sh. It also runs Dex as the org's
# identity provider, like scripts/sso-e2e.sh, so single sign-on works: sign in to org acme as ada@example.com or
# grace@example.com with the password "password" (ada is acme's admin). State lives in dashboard/.carrack (delete it
# to reseed); an org admin token for the CLI is written to dashboard/.carrack/admin-token. CORS allows the dashboard at CARRACK_DEV_DASHBOARDS.
# Needs a built carrack (cargo build -p carrack-server), docker, node, cargo, jq, and openssl.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${CARRACK_DEV_PORT:-5480}
state=${CARRACK_DEV_DIR:-$here/.carrack}
dex_port=${CARRACK_DEV_DEX_PORT:-5591}
dashboards=${CARRACK_DEV_DASHBOARDS:-http://localhost:3480,http://localhost:3481}
base="http://localhost:$port"
host="localhost:$port"
issuer="http://localhost:$dex_port/dex"
dex=${CARRACK_DEV_DEX_CONTAINER:-carrack-dashboard-dex-$port}

mkdir -p "$state"
[ -f "$state/bootstrap-token" ] || "$carrack" token generate >"$state/bootstrap-token"
[ -f "$state/encryption-key" ] || openssl rand -base64 32 >"$state/encryption-key"
token=$(cat "$state/bootstrap-token")

# The hash is bcrypt("password"), from Dex's example config.
# lin signs her other sessions out in e2e/account.spec.ts, so no other test uses her. The second redirect URI is
# the fresh server e2e/setup.spec.ts sets up. (Dex drops static clients from a config with comments in it.)
cat >"$state/dex.yaml" <<EOF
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
  - email: grace@example.com
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: grace
    userID: 41f3bd3e-6b0e-4b8a-9d55-2f6a2a1c7d10
  - email: lin@example.com
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: lin
    userID: 5c0e2b7a-91d4-4c39-8f0e-6d3b1f2a7e44
staticClients:
  - id: carrack
    name: Carrack
    secret: carrack-client-secret
    redirectURIs: ["$base/auth/callback", "http://localhost:${CARRACK_DEV_SETUP_PORT:-5586}/auth/callback"]
EOF
docker rm -f "$dex" >/dev/null 2>&1 || true
docker run -d --name "$dex" -p "127.0.0.1:$dex_port:5556" -v "$state/dex.yaml:/etc/dex/config.yaml:ro" \
  "${DEX_IMAGE:-ghcr.io/dexidp/dex:v2.43.1}" dex serve /etc/dex/config.yaml >/dev/null

CARRACK_DATA_DIR="$state/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_DASHBOARD_ORIGINS="$dashboards" \
  CARRACK_ENCRYPTION_KEY="$(cat "$state/encryption-key")" CARRACK_OUTBOUND_ALLOW_CIDRS=127.0.0.1/32,::1/128 "$carrack" &
server=$!
trap 'kill "$server" 2>/dev/null || true; docker rm -f "$dex" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 100); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done
for _ in $(seq 100); do curl -sf "$issuer/.well-known/openid-configuration" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
step() { printf '\n== %s\n' "$*"; }

seed_oci() {
  step "OCI: build tiny images and push them with docker"
  export DOCKER_CONFIG="$state/docker"
  mkdir -p "$DOCKER_CONFIG"
  # A fresh DOCKER_CONFIG loses the buildx plugin, and the legacy builder hangs on some engines.
  [ -e "$HOME/.docker/cli-plugins" ] && ln -sfn "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
  echo "$writer" | docker login "$host" -u seed --password-stdin
  image() {
    local ref=$1 content=$2 dir
    dir=$(mktemp -d)
    echo "$content" >"$dir/release.txt"
    printf 'FROM scratch\nCOPY release.txt /release.txt\nLABEL org.opencontainers.image.description="%s"\n' "$content" >"$dir/Dockerfile"
    docker build -q -t "$host/acme/$ref" "$dir" >/dev/null
    docker push -q "$host/acme/$ref"
    rm -rf "$dir"
  }
  image containers/api:v1.0.0 "api 1.0.0"
  image containers/api:v1.1.0 "api 1.1.0"
  docker tag "$host/acme/containers/api:v1.1.0" "$host/acme/containers/api:latest"
  docker push -q "$host/acme/containers/api:latest"
  image containers/team/worker:2026.12.1 "worker 2026.12.1"
  image containers/team/worker:2026.12.2 "worker 2026.12.2"
  image base-images/runtime:3 "runtime 3"
  image containers/api:v1.2.0-rc.1 "api 1.2.0-rc.1"
  # Untag the release candidate, so retention has an untagged manifest to judge.
  curl -sf -u "seed:$token" -X DELETE "$base/v2/acme/containers/api/manifests/v1.2.0-rc.1" >/dev/null

  step "OCI: a multi-platform image (an image per platform, then an index over both)"
  for arch in amd64 arm64; do
    dir=$(mktemp -d)
    awk -v a="$arch" 'BEGIN { for (i = 0; i < 6000; i++) printf "%s line %d of the web bundle\n", a, i }' >"$dir/bundle.txt"
    echo "web 1.0.0 for $arch" >"$dir/release.txt"
    printf 'FROM scratch\nCOPY bundle.txt /srv/bundle.txt\nCOPY release.txt /release.txt\n' >"$dir/Dockerfile"
    docker build -q --platform "linux/$arch" -t "$host/acme/containers/web:1.0.0-$arch" "$dir" >/dev/null
    docker push -q "$host/acme/containers/web:1.0.0-$arch"
    rm -rf "$dir"
  done
  manifests=$(for arch in amd64 arm64; do
    digest=$(curl -sf -u "seed:$writer" -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
      -o "$state/web-$arch.json" -D - "$base/v2/acme/containers/web/manifests/1.0.0-$arch" |
      awk 'tolower($1) == "docker-content-digest:" { gsub("\r", "", $2); print $2 }')
    jq -n --arg d "$digest" --arg a "$arch" --argjson s "$(wc -c <"$state/web-$arch.json" | tr -d ' ')" \
      '{mediaType: "application/vnd.docker.distribution.manifest.v2+json", digest: $d, size: $s, platform: {os: "linux", architecture: $a}}'
  done | jq -s .)
  jq -n --argjson m "$manifests" '{schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests: $m}' >"$state/web-index.json"
  curl -sf -u "seed:$writer" -X PUT -H 'Content-Type: application/vnd.oci.image.index.v1+json' \
    --data-binary @"$state/web-index.json" "$base/v2/acme/containers/web/manifests/1.0.0" >/dev/null
  curl -sf -u "seed:$writer" -X PUT -H 'Content-Type: application/vnd.oci.image.index.v1+json' \
    --data-binary @"$state/web-index.json" "$base/v2/acme/containers/web/manifests/latest" >/dev/null
}

seed_npm() {
  step "npm: publish, dist-tag, and deprecate with npm"
  local npmrc="$state/npmrc" src
  printf 'registry=%s/npm/acme/js/\n//%s/npm/acme/js/:_authToken=%s\n' "$base" "$host" "$writer" >"$npmrc"
  export npm_config_userconfig="$npmrc" npm_config_cache="$state/npm-cache"
  export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
  publish() {
    src=$(mktemp -d)
    printf '{"name":"%s","version":"%s","main":"index.js","description":"%s","license":"MIT"}\n' "$1" "$2" "$3" >"$src/package.json"
    echo "module.exports = () => \"$1 $2\";" >"$src/index.js"
    (cd "$src" && npm publish "${@:4}" >/dev/null)
    rm -rf "$src"
  }
  publish carrack-hello 1.0.0 "Says hello"
  publish carrack-hello 1.1.0 "Says hello"
  publish carrack-hello 2.0.0-beta.1 "Says hello, louder" --tag beta
  publish @acme/greet 1.0.0 "Greets people"
  publish @acme/greet 1.0.1 "Greets people"
  publish @acme/ui-tokens 0.4.0 "Design tokens"
  npm dist-tag add carrack-hello@1.0.0 legacy >/dev/null
  npm deprecate carrack-hello@1.0.0 "1.0.0 leaks memory; upgrade to 1.1.0"
}

seed_cargo() {
  step "cargo: publish and yank with cargo"
  export CARGO_HOME="$state/cargo-home"
  mkdir -p "$CARGO_HOME"
  cat >"$CARGO_HOME/config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+$base/cargo/acme/crates/index/"
EOF
  echo "$writer" | cargo login --registry acme
  krate() {
    local src
    src=$(mktemp -d)
    mkdir -p "$src/src"
    printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\nlicense = "MIT"\ndescription = "%s"\n%s\n' \
      "$1" "$2" "$3" "${4:-}" >"$src/Cargo.toml"
    echo 'pub fn version() -> &'"'"'static str { env!("CARGO_PKG_VERSION") }' >"$src/src/lib.rs"
    (cd "$src" && cargo publish --registry acme --no-verify --allow-dirty -q)
    rm -rf "$src"
  }
  krate acme-core 0.1.0 "Shared types"
  krate acme-core 0.2.0 "Shared types"
  krate acme-cli 0.1.0 "Command line" $'[dependencies]\nacme-core = { version = "0.2", registry = "acme" }'
  cargo yank --registry acme acme-core --version 0.1.0
}

if [ ! -f "$state/seeded" ]; then
  step "registries and tokens"
  api POST /orgs '{"slug":"globex","name":"Globex"}' >/dev/null
  api POST /orgs/acme/registries '{"slug":"containers","format":"oci","description":"Service images"}' >/dev/null
  api POST /orgs/acme/registries '{"slug":"base-images","format":"oci","visibility":"public","description":"Public base images"}' >/dev/null
  api POST /orgs/acme/registries '{"slug":"js","format":"npm","description":"Internal npm packages"}' >/dev/null
  api POST /orgs/acme/registries '{"slug":"crates","format":"cargo","description":"Internal crates"}' >/dev/null
  api POST /orgs/globex/registries '{"slug":"images","format":"oci"}' >/dev/null
  api POST /orgs/acme/tokens '{"name":"dashboard","description":"Org administrator for local dashboard development","grants":[{"actions":["admin"]}]}' |
    jq -r .secret >"$state/admin-token"
  writer=$(api POST /orgs/acme/tokens '{"name":"seed","description":"Publishes the seed packages","grants":[{"actions":["read","write"]}]}' | jq -r .secret)
  expires=$(date -u -v+90d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+90 days' +%Y-%m-%dT%H:%M:%SZ)
  api POST /orgs/acme/tokens "{\"name\":\"deploy-pull\",\"grants\":[{\"registries\":\"containers\",\"actions\":[\"read\"]}],\"allowed_cidrs\":[\"10.0.0.0/8\"],\"expires_at\":\"$expires\"}" >/dev/null
  old=$(api POST /orgs/acme/tokens '{"name":"old-ci","grants":[{"registries":"js","packages":"@acme/*","actions":["read","write"]}]}' | jq -r .token.id)
  api DELETE "/orgs/acme/tokens/$old" >/dev/null
  seed_oci
  seed_npm
  seed_cargo
  touch "$state/seeded"
  step "seeded; sign in to org acme through single sign-on as ada@example.com (password: password)"
fi

if [ ! -f "$state/sso-seeded" ]; then
  step "single sign-on through Dex, teams, and a trust policy"
  api PUT /orgs/acme/sso "{\"issuer\":\"$issuer\",\"client_id\":\"carrack\",\"client_secret\":\"carrack-client-secret\",\"allowed_domains\":[\"example.com\"]}" >/dev/null
  api POST /orgs/acme/teams '{"slug":"platform","name":"Platform","idp_group":"eng-platform","grants":[{"actions":["read","write"]}]}' >/dev/null
  api POST /orgs/acme/teams '{"slug":"web","name":"Web","grants":[{"registries":"js","packages":"@acme/*","actions":["read","write"]}]}' >/dev/null
  # ada administers acme from her first sign-in; the e2e helpers also grant her the instance administrator role.
  api POST /orgs/acme/invitations '{"email":"ada@example.com","role":"admin"}' >/dev/null
  api POST /orgs/acme/trust-policies '{"name":"release workflow","issuer":"https://token.actions.githubusercontent.com","claims":{"repository":"acme/*","ref":"refs/heads/main"},"grants":[{"registries":"js","actions":["read","write"]}]}' >/dev/null
  touch "$state/sso-seeded"
fi

wait "$server"
