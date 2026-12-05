#!/usr/bin/env bash
# Drives the real cargo CLI against a fresh Carrack: publish two crates where one
# depends on the other through the registry, build a project that uses them,
# yank and unyank, refuse a deleted version's number, and check that a
# read-only token cannot publish.
# Needs jq and a built carrack binary (cargo build -p carrack-server).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5077}
work=$(mktemp -d)
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; rm -rf "$work"' EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="http://localhost:$port" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "localhost:$port/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -H "Authorization: Bearer $token" -H 'content-type: application/json' "$@"
}
api -X POST "localhost:$port/api/v1/orgs/acme/registries" -d '{"slug":"crates","format":"cargo"}' >/dev/null
writer=$(api -X POST "localhost:$port/api/v1/orgs/acme/tokens" \
  -d '{"name":"writer","grants":[{"registries":"crates","actions":["read","write"]}]}' | jq -r .secret)
reader=$(api -X POST "localhost:$port/api/v1/orgs/acme/tokens" \
  -d '{"name":"reader","grants":[{"registries":"crates","actions":["read"]}]}' | jq -r .secret)

export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME"
cat >"$CARGO_HOME/config.toml" <<EOF
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+http://localhost:$port/cargo/acme/crates/index/"
EOF
cargo --version

step "anonymous requests to the private index are refused"
status=$(curl -s -o /dev/null -w '%{http_code}' "localhost:$port/cargo/acme/crates/index/config.json")
[ "$status" = 401 ] || fail "anonymous config.json returned $status"

step "cargo login"
echo "$writer" | cargo login --registry acme

base_crate() {
  local version=$1
  mkdir -p "$work/base/src"
  cat >"$work/base/Cargo.toml" <<EOF
[package]
name = "carrack-e2e-base"
version = "$version"
edition = "2021"
license = "MIT"
description = "Carrack cargo e2e base crate"
EOF
  echo "pub fn version() -> &'static str { \"$version\" }" >"$work/base/src/lib.rs"
}

step "publish carrack-e2e-base 0.1.0"
base_crate 0.1.0
(cd "$work/base" && cargo publish --registry acme)

step "publish carrack_e2e_app 0.1.0, depending on the base crate through the registry under a renamed key"
mkdir -p "$work/app/src"
cat >"$work/app/Cargo.toml" <<EOF
[package]
name = "carrack_e2e_app"
version = "0.1.0"
edition = "2021"
license = "MIT"
description = "Carrack cargo e2e app crate"

[dependencies]
base = { package = "carrack-e2e-base", version = "0.1", registry = "acme" }

[features]
default = ["loud"]
loud = []
EOF
echo 'pub fn describe() -> String { format!("app uses base {}", base::version()) }' >"$work/app/src/lib.rs"
(cd "$work/app" && cargo publish --registry acme)

step "publish carrack-e2e-base 0.1.1"
base_crate 0.1.1
(cd "$work/base" && cargo publish --registry acme)

step "republishing 0.1.1 is refused"
if (cd "$work/base" && cargo publish --registry acme 2>"$work/republish.err"); then fail "republish succeeded"; fi
cat "$work/republish.err"
grep -q "already exists" "$work/republish.err" || fail "unexpected republish error"

consumer() {
  rm -rf "$work/consumer"
  mkdir -p "$work/consumer/src"
  cat >"$work/consumer/Cargo.toml" <<EOF
[package]
name = "consumer"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
carrack_e2e_app = { version = "0.1", registry = "acme" }
EOF
  echo 'fn main() { println!("{}", carrack_e2e_app::describe()); }' >"$work/consumer/src/main.rs"
  (cd "$work/consumer" && cargo run -q)
}

step "a fresh project builds against both crates"
out=$(consumer); echo "$out"
[ "$out" = "app uses base 0.1.1" ] || fail "expected base 0.1.1"
cp "$work/consumer/Cargo.lock" "$work/locked.lock"

step "yank 0.1.1: new resolution skips it"
cargo yank --registry acme carrack-e2e-base --version 0.1.1
curl -sf -H "Authorization: $writer" "localhost:$port/cargo/acme/crates/index/ca/rr/carrack-e2e-base"
out=$(consumer); echo "$out"
[ "$out" = "app uses base 0.1.0" ] || fail "expected the yanked 0.1.1 to be skipped"

step "an existing lockfile still downloads the yanked version"
cp "$work/locked.lock" "$work/consumer/Cargo.lock"
rm -rf "$CARGO_HOME/registry/cache" "$CARGO_HOME/registry/src"
out=$(cd "$work/consumer" && cargo run -q --locked); echo "$out"
[ "$out" = "app uses base 0.1.1" ] || fail "expected the locked, yanked 0.1.1"

step "unyank 0.1.1: new resolution picks it again"
cargo yank --registry acme carrack-e2e-base --version 0.1.1 --undo
out=$(consumer); echo "$out"
[ "$out" = "app uses base 0.1.1" ] || fail "expected base 0.1.1 after unyank"

step "cargo search"
cargo search --registry acme e2e_BASE | tee "$work/search.out"
grep -q 'carrack-e2e-base = "0.1.1"' "$work/search.out" || fail "search missed the base crate"

step "cargo owner explains that owners are Carrack token grants"
if cargo owner --registry acme --list carrack-e2e-base 2>"$work/owner.err"; then fail "owner --list succeeded"; fi
cat "$work/owner.err"
grep -q "token grants" "$work/owner.err" || fail "unexpected owner error"

step "a deleted version's number cannot be published again"
base_crate 0.1.3
(cd "$work/base" && cargo publish --registry acme)
api -X DELETE "localhost:$port/api/v1/orgs/acme/registries/crates/packages/carrack-e2e-base/versions/0.1.3"
curl -sf -H "Authorization: $writer" "localhost:$port/cargo/acme/crates/index/ca/rr/carrack-e2e-base" |
  grep -q '"vers":"0.1.3"' && fail "the deleted 0.1.3 is still in the index"
if (cd "$work/base" && cargo publish --registry acme 2>"$work/deleted.err"); then fail "a deleted version was published again"; fi
cat "$work/deleted.err"
grep -q "a deleted version cannot be published again" "$work/deleted.err" || fail "unexpected error for the deleted version"

step "a read-only token cannot publish"
base_crate 0.1.2
if (cd "$work/base" && CARGO_REGISTRIES_ACME_TOKEN="$reader" cargo publish --registry acme 2>"$work/reader.err"); then
  fail "read-only token published"
fi
cat "$work/reader.err"
grep -q "403" "$work/reader.err" || fail "expected 403 for the read-only token"

step "audit chain"
api "localhost:$port/api/v1/orgs/acme/audit" | jq -r '.[] | "\(.action) \(.target)"'
api "localhost:$port/api/v1/orgs/acme/audit/verify" | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"

echo
echo "cargo e2e passed"
