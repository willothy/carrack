#!/usr/bin/env bash
# Drives the real Python clients against a fresh Carrack: twine, uv publish, and
# poetry publish three projects (one with an extra that pulls another, one with a
# requires-python constraint no interpreter meets); pip and uv install them from
# the JSON and HTML simple API; credentials are refused when missing or wrong, a
# read-only token cannot upload, a filename cannot be uploaded twice (uv publish
# --check-url skips it); a yanked release is skipped unless pinned; a deleted
# release is gone and its filenames cannot be reused; and pip and uv install
# through a pull-through cache of pypi.org. With CARRACK_STORAGE_REDIRECTS=on (and
# CARRACK_STORAGE_URL and AWS_* for a bucket that presigns), files redirect to it.
# Needs uv, jq, network access (PyPI, for build backends, twine, poetry, and the
# cache), and a built carrack (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5351}
base="http://localhost:$port"
work=$(mktemp -d)
cleanup() {
  local status=$?
  { kill "$server" && wait "$server"; } 2>/dev/null || true
  [ "$status" = 0 ] || { echo "carrack log:"; tail -n 30 "$work/carrack.log"; } >&2
  chmod -R u+w "$work"
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# Keep the clients away from the user's own configuration and caches.
export HOME="$work/home" UV_CACHE_DIR="$work/uv-cache" PIP_CONFIG_FILE=/dev/null PIP_NO_CACHE_DIR=1
export PIP_DISABLE_PIP_VERSION_CHECK=1 UV_NO_CONFIG=1 PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
mkdir -p "$HOME"

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="$base" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme CARRACK_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)" \
  "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "$base/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -X "$1" "$base/api/v1$2" -H "Authorization: Bearer $token" -H 'content-type: application/json' ${3:+-d "$3"}
}
api POST /orgs/acme/registries '{"slug":"py","format":"pypi"}' >/dev/null
api POST /orgs/acme/registries '{"slug":"pypi-org","format":"pypi","upstream":{"url":"https://pypi.org/simple","ttl":"1h"}}' >/dev/null
writer=$(api POST /orgs/acme/tokens '{"name":"writer","grants":[{"registries":"py","actions":["read","write"]}]}' | jq -r .secret)
reader=$(api POST /orgs/acme/tokens '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)
upload_url="$base/pypi/acme/py/legacy/"
index="http://__token__:$reader@localhost:$port/pypi/acme/py/simple/"

step "tools: twine and poetry in their own environment"
uv venv -q "$work/tools"
uv pip install -q --python "$work/tools/bin/python" twine poetry build
export PATH="$work/tools/bin:$PATH"
twine --version | head -n1
poetry --version
uv --version

# A project built with hatchling: name, version, requires-python, extras, dependencies.
project() {
  local dir=$1 name=$2 version=$3 requires=$4 deps=$5 extras=$6 module
  module=$(echo "$name" | tr '.-' '__' | tr '[:upper:]' '[:lower:]')
  rm -rf "$dir" && mkdir -p "$dir/src/$module"
  echo "VERSION = \"$version\"" >"$dir/src/$module/__init__.py"
  cat >"$dir/pyproject.toml" <<EOF
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "$name"
version = "$version"
description = "Carrack PyPI e2e $name"
requires-python = "$requires"
dependencies = [$deps]

[project.optional-dependencies]
$extras

[tool.hatch.build.targets.wheel]
packages = ["src/$module"]
EOF
  # pyproject-build, unlike uv build, builds for a requires-python no interpreter here meets.
  (cd "$dir" && pyproject-build -q --installer uv --outdir dist . >/dev/null 2>&1)
}

step "poetry publish carrack-e2e-extra 1.0.0"
mkdir -p "$work/extra/carrack_e2e_extra"
echo 'VERSION = "1.0.0"' >"$work/extra/carrack_e2e_extra/__init__.py"
cat >"$work/extra/pyproject.toml" <<EOF
[project]
name = "carrack-e2e-extra"
version = "1.0.0"
description = "Carrack PyPI e2e extra"
requires-python = ">=3.8"

[build-system]
requires = ["poetry-core>=2.0"]
build-backend = "poetry.core.masonry.api"
EOF
(cd "$work/extra" && poetry config repositories.carrack "$upload_url" &&
  poetry publish --build -r carrack -u __token__ -p "$writer")

step "twine upload Carrack_E2E.Base 0.1.0, whose extra 'fast' needs carrack-e2e-extra"
project "$work/base" Carrack_E2E.Base 0.1.0 ">=3.8" "" 'fast = ["carrack-e2e-extra>=1"]'
ls "$work/base/dist"
TWINE_USERNAME=__token__ TWINE_PASSWORD="$writer" twine upload --non-interactive --repository-url "$upload_url" "$work/base/dist/"*

step "uv publish carrack-e2e-app 0.1.0, depending on carrack-e2e-base[fast]"
project "$work/app" carrack-e2e-app 0.1.0 ">=3.8" '"carrack-e2e-base[fast]>=0.1"' ""
uv publish --publish-url "$upload_url" --token "$writer" "$work/app/dist/"*

step "twine upload carrack-e2e-base 0.2.0, which requires Python 3.99"
project "$work/base2" carrack-e2e-base 0.2.0 ">=3.99" "" ""
TWINE_USERNAME=__token__ TWINE_PASSWORD="$writer" twine upload --non-interactive --repository-url "$upload_url" "$work/base2/dist/"*

step "the simple API in both forms"
curl -sf -u "__token__:$reader" "$base/pypi/acme/py/simple/carrack-e2e-base/" | tee "$work/page.html" | head -n 20
grep -q 'data-requires-python="&gt;=3.99"' "$work/page.html" || fail "no data-requires-python in the HTML page"
grep -q 'data-core-metadata="sha256=' "$work/page.html" || fail "no data-core-metadata in the HTML page"
curl -sf -u "__token__:$reader" -H 'Accept: application/vnd.pypi.simple.v1+json' "$base/pypi/acme/py/simple/Carrack_E2E.Base/" -L |
  tee "$work/page.json" | jq -c '{name, versions, files: [.files[] | {filename, "requires-python", yanked, size}]}'
jq -e '.versions == ["0.1.0", "0.2.0"] and (.files | length) == 4' "$work/page.json" >/dev/null || fail "unexpected JSON page"
wheel_url=$(jq -r '.files[] | select(.filename | endswith(".whl")) | .url' "$work/page.json" | head -n1)
curl -sf -u "__token__:$reader" "$wheel_url.metadata" | grep -q '^Provides-Extra: fast' || fail "the METADATA file lacks the extra"

consumer() {
  rm -rf "$work/venv"
  uv venv -q --seed "$work/venv"
}
# The version of a distribution installed in the consumer environment, or nothing.
installed() {
  "$work/venv/bin/python" -c "import importlib.metadata as m, sys
try: print(m.version(sys.argv[1]))
except m.PackageNotFoundError: pass" "$1"
}

step "pip installs carrack-e2e-app: base 0.1.0 (0.2.0 needs Python 3.99) and the extra"
consumer
"$work/venv/bin/pip" install -q --index-url "$index" carrack-e2e-app
[ "$(installed carrack-e2e-base)" = 0.1.0 ] || fail "pip did not pick base 0.1.0"
[ "$(installed carrack-e2e-extra)" = 1.0.0 ] || fail "pip did not install the extra"
"$work/venv/bin/python" -c 'import carrack_e2e_app, carrack_e2e_base, carrack_e2e_extra'

step "uv pip installs the same"
consumer
uv pip install -q --python "$work/venv/bin/python" --index-url "$index" carrack-e2e-app
uv pip freeze --python "$work/venv/bin/python" | grep -i carrack
[ "$(installed carrack-e2e-base)" = 0.1.0 ] || fail "uv did not pick base 0.1.0"
[ "$(installed carrack-e2e-extra)" = 1.0.0 ] || fail "uv did not install the extra"

step "poetry resolves and installs carrack-e2e-app with Carrack as its primary source"
mkdir -p "$work/poetry-consumer"
cat >"$work/poetry-consumer/pyproject.toml" <<EOF
[project]
name = "consumer"
version = "0.0.0"
requires-python = ">=3.8"
dependencies = ["carrack-e2e-app"]

[tool.poetry]
package-mode = false

[[tool.poetry.source]]
name = "carrack"
url = "$base/pypi/acme/py/simple/"
priority = "primary"
EOF
(cd "$work/poetry-consumer" && POETRY_VIRTUALENVS_IN_PROJECT=true POETRY_HTTP_BASIC_CARRACK_USERNAME=__token__ \
  POETRY_HTTP_BASIC_CARRACK_PASSWORD="$reader" poetry install --no-interaction)
grep -A1 'name = "carrack-e2e-base"' "$work/poetry-consumer/poetry.lock" | grep -q 'version = "0.1.0"' ||
  fail "poetry did not lock base 0.1.0"
grep -q 'name = "carrack-e2e-extra"' "$work/poetry-consumer/poetry.lock" || fail "poetry did not lock the extra"
"$work/poetry-consumer/.venv/bin/python" -c 'import carrack_e2e_app, carrack_e2e_extra'

if [ "${CARRACK_STORAGE_REDIRECTS:-off}" = on ]; then
  step "with CARRACK_STORAGE_REDIRECTS=on, files redirect to the bucket (which pip, uv, and poetry followed above)"
  redirect=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -u "__token__:$reader" "$wheel_url")
  echo "$redirect" | cut -c1-120
  case "$redirect" in "307 ${AWS_ENDPOINT:-http}"*) ;; *) fail "the wheel download did not redirect to the bucket" ;; esac
  metadata=$(curl -s -o /dev/null -w '%{http_code}' -u "__token__:$reader" "$wheel_url.metadata")
  [ "$metadata" = 200 ] || fail "the METADATA file returned $metadata instead of being served by carrack"
fi

step "anonymous and wrong credentials are refused"
status=$(curl -s -o /dev/null -w '%{http_code}' "$base/pypi/acme/py/simple/carrack-e2e-base/")
[ "$status" = 401 ] || fail "anonymous page returned $status"
consumer
if "$work/venv/bin/pip" install -q --no-input --index-url "$base/pypi/acme/py/simple/" carrack-e2e-base 2>"$work/anon.err"; then
  fail "pip installed without credentials"
fi
tail -n 3 "$work/anon.err"
if TWINE_USERNAME=__token__ TWINE_PASSWORD="cky_wrong_secret" twine upload --non-interactive --repository-url "$upload_url" \
  "$work/base2/dist/"*.whl 2>"$work/wrong.err" >&2; then
  fail "twine uploaded with a wrong token"
fi
grep -q "401" "$work/wrong.err" || { cat "$work/wrong.err"; fail "expected 401 for a wrong token"; }

step "a read-only token cannot upload"
project "$work/base3" carrack-e2e-base 0.3.0 ">=3.8" "" ""
if TWINE_USERNAME=__token__ TWINE_PASSWORD="$reader" twine upload --non-interactive --repository-url "$upload_url" \
  "$work/base3/dist/"* >"$work/reader.err" 2>&1; then
  fail "a read-only token uploaded"
fi
cat "$work/reader.err"
grep -q "403" "$work/reader.err" || fail "expected 403 for the read-only token"

step "a filename cannot be uploaded twice; uv publish --check-url skips it"
if TWINE_USERNAME=__token__ TWINE_PASSWORD="$writer" twine upload --non-interactive --repository-url "$upload_url" \
  "$work/base2/dist/"*.whl >"$work/again.err" 2>&1; then
  fail "the same file was uploaded twice"
fi
cat "$work/again.err"
grep -q "File already exists" "$work/again.err" || fail "unexpected error for a second upload"
uv publish --publish-url "$upload_url" --token "$writer" --check-url "$index" "$work/base2/dist/"*.whl 2>&1 |
  tee "$work/skip.out"
grep -qi "already exists" "$work/skip.out" || fail "uv publish did not skip the existing file"

step "publish and yank 0.1.1: installs skip it, an exact pin still gets it"
project "$work/base11" carrack-e2e-base 0.1.1 ">=3.8" "" ""
uv publish --publish-url "$upload_url" --username __token__ --password "$writer" "$work/base11/dist/"*
curl -sf -X POST -u "__token__:$writer" "$base/pypi/acme/py/projects/carrack-e2e-base/0.1.1/yank" \
  -d '{"reason":"broken build"}' | jq -c .
curl -sf -u "__token__:$reader" -H 'Accept: application/vnd.pypi.simple.v1+json' "$base/pypi/acme/py/simple/carrack-e2e-base/" |
  jq -e '[.files[] | select(.filename | contains("0.1.1")) | .yanked] == ["broken build", "broken build"]' >/dev/null ||
  fail "0.1.1 is not yanked in the JSON page"
consumer
"$work/venv/bin/pip" install -q --index-url "$index" carrack-e2e-base
[ "$(installed carrack-e2e-base)" = 0.1.0 ] || fail "pip installed the yanked 0.1.1"
uv pip install --python "$work/venv/bin/python" --index-url "$index" 'carrack-e2e-base==0.1.1' 2>&1 | tee "$work/pinned.out"
[ "$(installed carrack-e2e-base)" = 0.1.1 ] || fail "an exact pin did not install the yanked 0.1.1"
grep -q "broken build" "$work/pinned.out" || fail "uv did not show the yank reason"

step "unyank 0.1.1: installs pick it again"
curl -sf -X POST -u "__token__:$writer" "$base/pypi/acme/py/projects/carrack-e2e-base/0.1.1/unyank" | jq -c .
consumer
uv pip install -q --python "$work/venv/bin/python" --index-url "$index" carrack-e2e-base
[ "$(installed carrack-e2e-base)" = 0.1.1 ] || fail "uv did not pick the unyanked 0.1.1"

step "delete release 0.1.1: it cannot be installed, and its filenames cannot be uploaded again"
api DELETE /orgs/acme/registries/py/packages/carrack-e2e-base/versions/does-not-exist.whl >/dev/null 2>&1 &&
  fail "deleting an unknown file succeeded"
if curl -sf -X DELETE -u "__token__:$reader" "$base/pypi/acme/py/projects/carrack-e2e-base/0.1.1" >/dev/null; then
  fail "a read-only token deleted a release"
fi
curl -sf -X DELETE -H "Authorization: Bearer $token" "$base/pypi/acme/py/projects/carrack-e2e-base/0.1.1" | jq -c .
consumer
if uv pip install -q --python "$work/venv/bin/python" --index-url "$index" 'carrack-e2e-base==0.1.1' 2>"$work/gone.err"; then
  fail "the deleted 0.1.1 was installed"
fi
tail -n 3 "$work/gone.err"
if uv publish --publish-url "$upload_url" --token "$writer" "$work/base11/dist/"* >"$work/reuse.err" 2>&1; then
  fail "a deleted filename was uploaded again"
fi
cat "$work/reuse.err"
grep -q "already been used" "$work/reuse.err" || fail "unexpected error for a deleted filename"

step "pull-through cache of pypi.org: pip and uv install idna and six; the second run is served from the cache"
proxy="http://__token__:$reader@localhost:$port/pypi/acme/pypi-org/simple/"
consumer
"$work/venv/bin/pip" install -q --index-url "$proxy" 'idna==3.10' 'six==1.17.0'
"$work/venv/bin/python" -c 'import idna, six'
cached=$(api GET "/orgs/acme/audit?action=version.cache&limit=100" | jq 'length')
echo "$cached files cached"
[ "$cached" -ge 2 ] || fail "the cache recorded nothing"
consumer
uv pip install -q --python "$work/venv/bin/python" --index-url "$proxy" 'idna==3.10' 'six==1.17.0'
[ "$(api GET "/orgs/acme/audit?action=version.cache&limit=100" | jq 'length')" = "$cached" ] ||
  fail "the second install fetched files from the upstream again"
curl -sf -D - -o /dev/null -u "__token__:$reader" "$base/pypi/acme/pypi-org/simple/six/" | grep -i '^x-carrack-cache'
api GET /orgs/acme/registries/pypi-org/packages | jq -r '.packages[] | "\(.name) \(.latest_version)"'
if TWINE_USERNAME=__token__ TWINE_PASSWORD="$token" twine upload --non-interactive \
  --repository-url "$base/pypi/acme/pypi-org/legacy/" "$work/base3/dist/"*.whl >"$work/cache.err" 2>&1; then
  fail "a pull-through cache took an upload"
fi
grep -q "403" "$work/cache.err" || { cat "$work/cache.err"; fail "expected 403 from the cache"; }

step "audit chain"
api GET /orgs/acme/audit | jq -r '.[] | "\(.action) \(.target)"' | head -n 30
api GET /orgs/acme/audit/verify | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"

echo
echo "pypi e2e passed"
