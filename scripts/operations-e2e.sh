#!/usr/bin/env bash
# Operations end to end: a carrack on Postgres and MinIO, exporting traces to a
# Jaeger all-in-one, with metrics on their own listener. Checks that
#  - docker retries uploads refused for want of an upload slot (503) and the push lands;
#  - /metrics names routes, never images, digests, or tokens;
#  - a docker push is one trace in Jaeger, with metadata and storage spans, and its
#    trace id is in the JSON logs;
#  - npm prints the 429 message once failed authentication is rate limited, and docker
#    login prints it too;
#  - /readyz fails while Postgres or the bucket is down and recovers after;
#  - SIGTERM fails /readyz, lets a docker push in flight finish, and exits cleanly,
#    and the pushed image pulls from a restarted server.
# Containers are named ${PREFIX}-postgres, -minio, and -jaeger and removed on exit.
# Needs docker, node/npm, curl, jq, and a built carrack (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5171}
metrics_port=${METRICS_PORT:-5172}
pg_port=${PG_PORT:-5173}
minio_port=${MINIO_PORT:-5174}
jaeger_ui_port=${JAEGER_UI_PORT:-16686}
jaeger_otlp_port=${JAEGER_OTLP_PORT:-4317}
prefix=${PREFIX:-carrack-ops-e2e}
host="localhost:$port"
base="http://$host"
metrics="http://127.0.0.1:$metrics_port"
jaeger="http://127.0.0.1:$jaeger_ui_port"
work=$(mktemp -d)
server=
local_images() {
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$host/" | xargs docker rmi -f >/dev/null 2>&1 || true
}
cleanup() {
  { kill "$server" && wait "$server"; } 2>/dev/null || true
  docker rm -f "$prefix-postgres" "$prefix-minio" "$prefix-jaeger" >/dev/null 2>&1 || true
  local_images
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  tail -20 "$work/carrack.log" >&2 || true
  exit 1
}
# Polls until the command succeeds, up to $1 tenths of a second.
until_ok() {
  local tries=$1; shift
  for _ in $(seq "$tries"); do "$@" >/dev/null 2>&1 && return; sleep 0.1; done
  return 1
}

step "start Postgres, MinIO, and Jaeger"
docker rm -f "$prefix-postgres" "$prefix-minio" "$prefix-jaeger" >/dev/null 2>&1 || true
docker run -d --name "$prefix-postgres" -p "127.0.0.1:$pg_port:5432" -e POSTGRES_USER=carrack \
  -e POSTGRES_PASSWORD=carrack -e POSTGRES_DB=carrack postgres:17 >/dev/null
docker run -d --name "$prefix-minio" -p "127.0.0.1:$minio_port:9000" -e MINIO_ROOT_USER=carrack \
  -e MINIO_ROOT_PASSWORD=carrackcarrack cgr.dev/chainguard/minio:latest server /tmp/data >/dev/null
docker run -d --name "$prefix-jaeger" -p "127.0.0.1:$jaeger_ui_port:16686" -p "127.0.0.1:$jaeger_otlp_port:4317" \
  jaegertracing/all-in-one:latest >/dev/null
until_ok 300 docker exec "$prefix-postgres" pg_isready -U carrack -d carrack || fail "Postgres did not start"
until_ok 300 curl -sf "http://127.0.0.1:$minio_port/minio/health/live" || fail "MinIO did not start"
curl -sf --aws-sigv4 aws:amz:us-east-1:s3 --user carrack:carrackcarrack -X PUT "http://127.0.0.1:$minio_port/carrack"
until_ok 300 curl -sf "$jaeger/api/services" || fail "Jaeger did not start"

export AWS_ENDPOINT="http://127.0.0.1:$minio_port" AWS_ALLOW_HTTP=true AWS_REGION=us-east-1 \
  AWS_ACCESS_KEY_ID=carrack AWS_SECRET_ACCESS_KEY=carrackcarrack
token=$("$carrack" token generate)
# Extra settings for one start go in $@.
start() {
  env CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
    CARRACK_DATABASE_URL="postgres://carrack:carrack@127.0.0.1:$pg_port/carrack" CARRACK_STORAGE_URL=s3://carrack \
    CARRACK_METRICS_LISTEN="127.0.0.1:$metrics_port" CARRACK_OTEL_ENDPOINT="http://127.0.0.1:$jaeger_otlp_port" \
    CARRACK_LOG_JSON=true RUST_LOG=info,tower_http=debug CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme \
    "$@" "$carrack" >>"$work/carrack.log" 2>&1 &
  server=$!
  until_ok 300 curl -sf "$base/readyz" || fail "carrack did not become ready"
}
api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' -d "$3"
}
metric() { curl -sf "$metrics/metrics" | grep -F "$1" | grep -v '^#' | awk '{ sum += $NF } END { print sum + 0 }'; }

start CARRACK_UPLOAD_CONCURRENCY=1 CARRACK_AUTH_FAILURE_RATE_LIMIT=4/1m
api POST /orgs/acme/registries '{"slug":"containers","format":"oci"}' >/dev/null
api POST /orgs/acme/registries '{"slug":"js","format":"npm"}' >/dev/null

step "docker: push three layers through one upload slot; docker retries the 503s"
export DOCKER_CONFIG="$work/docker"
mkdir -p "$DOCKER_CONFIG"
[ -d "$HOME/.docker/cli-plugins" ] && ln -s "$HOME/.docker/cli-plugins" "$DOCKER_CONFIG/cli-plugins"
echo "$token" | docker login "$host" -u ci --password-stdin >/dev/null
mkdir "$work/three"
for i in 1 2 3; do head -c 20000000 /dev/urandom >"$work/three/layer$i"; done
printf 'FROM scratch\nCOPY layer1 /1\nCOPY layer2 /2\nCOPY layer3 /3\n' >"$work/three/Dockerfile"
docker build -q -t "$host/acme/containers/zebra-widget:1" "$work/three" >/dev/null
docker push "$host/acme/containers/zebra-widget:1" >"$work/push.log" 2>&1 || { cat "$work/push.log"; fail "push failed"; }
grep -m1 'Retrying in' "$work/push.log" || fail "docker never had to retry"
refused=$(metric 'carrack_uploads_refused_total{format="oci"}')
[ "$refused" -gt 0 ] || fail "no upload was refused"
echo "uploads refused and retried: $refused"
docker rmi -f "$host/acme/containers/zebra-widget:1" >/dev/null
docker pull -q "$host/acme/containers/zebra-widget:1" >/dev/null

step "metrics: routes, not names, digests, or tokens"
curl -sf "$metrics/metrics" >"$work/metrics.txt"
for series in \
  'carrack_http_requests_total{format="oci",route="/v2/{name}/manifests/{reference}",method="PUT",status="201"}' \
  'carrack_meta_query_duration_seconds_count{backend="postgres",op="publish",outcome="ok"}' \
  'carrack_storage_operation_duration_seconds_count{op="put",outcome="ok"}' \
  'carrack_http_response_bytes_total{format="oci"}' 'carrack_build_info{version='; do
  grep -qF "$series" "$work/metrics.txt" || fail "no $series"
done
grep -qE 'carrack_http_requests_total\{format="oci",route="/v2/\{name\}/blobs/uploads/[^"]*",method="[A-Z]+",status="503"\}' \
  "$work/metrics.txt" || fail "no 503 for an upload"
layer_digest=$(sha256sum "$work/three/layer1" 2>/dev/null || shasum -a 256 "$work/three/layer1")
for secret in zebra acme "$token" "${layer_digest%% *}"; do
  if grep -v '^#' "$work/metrics.txt" | grep -qF -- "$secret"; then fail "$secret appears in /metrics"; fi
done
echo "$(grep -vc '^#' "$work/metrics.txt") series; none name an image, digest, or token"

step "tracing: the push is in Jaeger with metadata and storage spans, and its trace id is in the logs"
trace_id=$(grep '"message":"finished processing request"' "$work/carrack.log" | grep '"otel.name":"PUT /v2/{name}/manifests/{reference}"' |
  head -1 | jq -r '.span.trace_id')
[ -n "$trace_id" ] && [ "$trace_id" != null ] || fail "no trace id in the manifest PUT's log line"
# The request span ends last, after the spans inside it.
until_ok 200 sh -c "curl -sf '$jaeger/api/traces/$trace_id' |
  jq -e '.data[0].spans | any(.operationName == \"PUT /v2/{name}/manifests/{reference}\")'" ||
  fail "trace $trace_id never reached Jaeger"
curl -sf "$jaeger/api/traces/$trace_id" | jq -r '.data[0].spans[].operationName' | sort | uniq -c
spans=$(curl -sf "$jaeger/api/traces/$trace_id" | jq -r '.data[0].spans[].operationName')
grep -qx 'PUT /v2/{name}/manifests/{reference}' <<<"$spans" || fail "no request span"
grep -qx 'meta.publish' <<<"$spans" || fail "no metadata span"
grep -q '^storage\.' <<<"$spans" || fail "no storage span"

step "npm: failed authentication is rate limited and npm prints why"
printf 'registry=%s/npm/acme/js/\n//%s/npm/acme/js/:_authToken=not-a-token\n' "$base" "$host" >"$work/bad.npmrc"
export npm_config_userconfig="$work/bad.npmrc" npm_config_cache="$work/npm-cache" npm_config_fetch_retries=0
if output=$(npm whoami 2>&1); then fail "a bad token signed in"; fi
grep -q E401 <<<"$output" || { echo "$output"; fail "expected E401"; }
for _ in $(seq 10); do
  if output=$(npm whoami 2>&1); then fail "a bad token signed in"; fi
  grep -q E429 <<<"$output" && break
  grep -q E401 <<<"$output" || { echo "$output"; fail "expected E401 or E429"; }
done
grep -q 'too many failed authentication attempts' <<<"$output" || { echo "$output"; fail "npm did not print the 429"; }
grep -m1 'too many failed' <<<"$output"
unset npm_config_userconfig

step "docker login: refused with the same message while the limit lasts"
if output=$(echo wrong | docker login "$host" -u ci --password-stdin 2>&1); then fail "docker login succeeded"; fi
grep -qi 'toomanyrequests\|too many failed' <<<"$output" || { echo "$output"; fail "docker did not print the 429"; }
grep -m1 -i 'too many' <<<"$output"
[ "$(metric 'carrack_rate_limited_total{format="oci",limit="auth_failures"}')" -gt 0 ] || fail "no OCI 429 counted"

step "readyz: Postgres down, then back"
docker stop "$prefix-postgres" >/dev/null
until_ok 300 sh -c "! curl -sf '$base/readyz'" || fail "/readyz stayed ready without Postgres"
curl -s "$base/readyz" | jq -c .
curl -s "$base/readyz" | jq -e '.checks.metadata == "failing" and .checks.storage == "ok"' >/dev/null
curl -sf "$base/healthz" >/dev/null || fail "/healthz failed without Postgres"
docker start "$prefix-postgres" >/dev/null
until_ok 600 curl -sf "$base/readyz" || fail "/readyz did not recover with Postgres"
echo "ready again"

step "readyz: the bucket down, then back"
docker stop "$prefix-minio" >/dev/null
until_ok 300 sh -c "! curl -sf '$base/readyz'" || fail "/readyz stayed ready without the bucket"
curl -s "$base/readyz" | jq -c .
curl -s "$base/readyz" | jq -e '.checks.storage == "failing" and .checks.metadata == "ok"' >/dev/null
docker start "$prefix-minio" >/dev/null
until_ok 600 curl -sf "$base/readyz" || fail "/readyz did not recover with the bucket"
echo "ready again"

step "shutdown: SIGTERM during a docker push fails /readyz and the push still lands"
kill -TERM "$server" && wait "$server" || fail "carrack exited with an error"
start CARRACK_SHUTDOWN_DELAY=60s CARRACK_SHUTDOWN_TIMEOUT=60s
mkdir "$work/big"
head -c 400000000 /dev/urandom >"$work/big/layer"
printf 'FROM scratch\nCOPY layer /layer\n' >"$work/big/Dockerfile"
docker build -q -t "$host/acme/containers/big:1" "$work/big" >/dev/null
docker push -q "$host/acme/containers/big:1" >"$work/big-push.log" 2>&1 &
push=$!
until_ok 600 sh -c "curl -sf '$metrics/metrics' | grep -q 'carrack_uploads_in_flight{format=\"oci\"} 1'" ||
  fail "the push never started uploading"
kill -TERM "$server"
echo "SIGTERM with an upload in flight"
until_ok 50 sh -c "curl -s '$metrics/readyz' | jq -e '.checks.shutdown == \"draining\"'" || fail "/readyz did not report draining"
curl -s -o /dev/null -w '/readyz: %{http_code}\n' "$metrics/readyz"
wait "$push" || { cat "$work/big-push.log"; fail "the push failed during shutdown"; }
echo "the push finished"
# A second SIGTERM ends the delay, which outlasts the push.
kill -TERM "$server"
wait "$server" || fail "carrack exited with an error"
grep -q 'waiting for requests in flight' "$work/carrack.log" || fail "carrack did not drain"
start
docker rmi -f "$host/acme/containers/big:1" >/dev/null
docker pull -q "$host/acme/containers/big:1" >/dev/null
echo "the image pushed during shutdown pulls from the restarted server"

printf '\nok\n'
