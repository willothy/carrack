#!/usr/bin/env bash
# Drives the real go command against a fresh Carrack: publish private modules
# with `carrack go publish` (one depending on rsc.io/quote, which resolves
# through a pull-through cache of proxy.golang.org, verified against
# sum.golang.org), then go get, go mod download, and go build them over HTTPS
# with .netrc and with GOAUTH; a retracted version, a module with only a
# pseudo-version, a deleted version, auth failures, and a read-only token
# refused on publish.
#
# The go command sends credentials only over HTTPS, so a small TLS proxy (built
# here with go) fronts the server with a throwaway certificate. Go trusts it
# through SSL_CERT_FILE, which it ignores on macOS, so there the go command
# runs in a golang container (GO_E2E_DOCKER=1, the default on macOS).
# Needs go, jq, curl, network access, a built carrack (cargo build -p
# carrack-server), and on macOS docker.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5371}
tls_port=${TLS_PORT:-5372}
image=${GO_IMAGE:-golang:1.25-alpine}
docker_mode=${GO_E2E_DOCKER:-$([ "$(uname)" = Darwin ] && echo 1 || echo 0)}
container_prefix=${GO_E2E_CONTAINER:-carrack-go-e2e}
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
cleanup() {
  for pid in "${server:-}" "${tls:-}"; do
    [ -n "$pid" ] && { kill "$pid" && wait "$pid"; } 2>/dev/null || true
  done
  [ -n "${GO_E2E_KEEP:-}" ] && { echo "kept $work"; return; }
  chmod -R u+w "$work" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; [ -f "$work/carrack.log" ] && tail -n 40 "$work/carrack.log" >&2; exit 1; }

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="https://localhost:$tls_port" \
  CARRACK_GO_PRIVATE=corp.example CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "localhost:$port/healthz" >/dev/null && break; sleep 0.2; done

step "start a TLS proxy in front of the server"
mkdir -p "$work/tls"
cat >"$work/tls/main.go" <<'GO'
// A TLS terminator with a throwaway self-signed certificate.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func main() {
	listen, backend, certFile := os.Args[1], os.Args[2], os.Args[3]
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "carrack go e2e"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		panic(err)
	}
	target, _ := url.Parse(backend)
	proxy := httputil.NewSingleHostReverseProxy(target)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	server := &http.Server{Addr: listen, Handler: proxy, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	panic(server.ListenAndServeTLS("", ""))
}
GO
(cd "$work/tls" && go mod init tlsproxy >/dev/null 2>&1 && GOFLAGS= go build -o "$work/tlsproxy" .)
"$work/tlsproxy" "127.0.0.1:$tls_port" "http://127.0.0.1:$port" "$work/ca.pem" >"$work/tls.log" 2>&1 &
tls=$!
for _ in $(seq 50); do [ -f "$work/ca.pem" ] && curl -sf --cacert "$work/ca.pem" "https://localhost:$tls_port/healthz" >/dev/null && break; sleep 0.2; done
base="https://localhost:$tls_port"

api() {
  curl -sf -H "Authorization: Bearer $token" -H 'content-type: application/json' "$@"
}
api -X POST "localhost:$port/api/v1/orgs/acme/registries" -d '{"slug":"mods","format":"go"}' >/dev/null
api -X POST "localhost:$port/api/v1/orgs/acme/registries" \
  -d '{"slug":"golang","format":"go","upstream":{"url":"https://proxy.golang.org","ttl":"1h"}}' >/dev/null
writer=$(api -X POST "localhost:$port/api/v1/orgs/acme/tokens" \
  -d '{"name":"writer","grants":[{"registries":"*","actions":["read","write"]}]}' | jq -r .secret)
reader=$(api -X POST "localhost:$port/api/v1/orgs/acme/tokens" \
  -d '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)

# The go command's environment: the hosted registry first, then the cache.
# GOPRIVATE keeps corp.example out of the checksum database; GONOPROXY=none
# keeps it going through GOPROXY rather than straight to its VCS.
export HOME="$work/home" GOPATH="$work/gopath" GOCACHE="$work/gocache" GOMODCACHE="$work/modcache"
export GOPROXY="$base/go/acme/mods,$base/go/acme/golang" GOPRIVATE=corp.example GONOPROXY=none
export GOFLAGS=-mod=mod GOTOOLCHAIN=local SSL_CERT_FILE="$work/ca.pem" NETRC="$work/netrc" CGO_ENABLED=0
unset GONOSUMDB GONOSUMCHECK GOSUMDB GOAUTH GOINSECURE
mkdir -p "$HOME"
printf 'machine localhost:%s\nlogin go\npassword %s\n' "$tls_port" "$reader" >"$NETRC"

# go <dir> <args...>: the go command in <dir>, natively or in a container.
gocmd() {
  local dir=$1
  shift
  if [ "$docker_mode" = 1 ]; then
    local vars=() var
    for var in HOME GOPATH GOCACHE GOMODCACHE GOPROXY GOPRIVATE GONOPROXY GONOSUMDB GOSUMDB GOFLAGS GOTOOLCHAIN \
      SSL_CERT_FILE NETRC GOAUTH CGO_ENABLED; do
      [ -n "${!var+x}" ] && vars+=(-e "$var")
    done
    docker run --rm --network host --user "$(id -u):$(id -g)" -v "$work:$work" -w "$dir" "${vars[@]}" \
      --name "$container_prefix-$RANDOM$RANDOM" "$image" go "$@"
  else
    (cd "$dir" && go "$@")
  fi
}
gocmd "$work" version

publish() { # publish <dir> <version> [token]
  "$carrack" go publish --registry "http://localhost:$port/go/acme/mods" --token "${3:-$writer}" --version "$2" "$1"
}

greet() { # greet <version> [message]: the greet module's source at <version>
  rm -rf "$work/greet"
  mkdir -p "$work/greet"
  cat >"$work/greet/go.mod" <<GOMOD
module corp.example/greet

go 1.22

require rsc.io/quote v1.5.2
GOMOD
  [ -n "${3:-}" ] && printf '\n%s\n' "$3" >>"$work/greet/go.mod"
  cat >"$work/greet/greet.go" <<GOSRC
package greet

import "rsc.io/quote"

func Hello() string { return "greet $1 (${2:-ok}): " + quote.Hello() }
GOSRC
  [ -f "$work/greet.sum" ] && cp "$work/greet.sum" "$work/greet/go.sum"
  mkdir -p "$work/greet/.git" "$work/greet/vendor/rsc.io/quote"
  echo "ref: refs/heads/main" >"$work/greet/.git/HEAD"
  echo "package quote" >"$work/greet/vendor/rsc.io/quote/quote.go"
}

step "anonymous requests to the private registry are refused"
status=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/ca.pem" "$base/go/acme/mods/corp.example/greet/@v/list")
[ "$status" = 401 ] || fail "anonymous list returned $status"

step "go mod tidy in the module resolves rsc.io/quote through the cache of proxy.golang.org"
greet v1.0.0
gocmd "$work/greet" mod tidy
cp "$work/greet/go.sum" "$work/greet.sum"
grep -q '^rsc.io/quote v1.5.2 h1:w5fcysjrx7yqtD/aO+QwRjYZOKnaM9Uh2b40tElTs3Y=$' "$work/greet.sum" || fail "unexpected go.sum"
grep -q '^golang.org/x/text v0.0.0-20170915032832-14c0d48ead0c ' "$work/greet.sum" || fail "the pseudo-versioned x/text is missing"
cache=$(curl -s -D - -o /dev/null --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/golang/rsc.io/quote/@v/v1.5.2.zip" |
  tr -d '\r' | awk -F': ' 'tolower($1) == "x-carrack-cache" { print $2 }')
[ "$cache" = hit ] || fail "rsc.io/quote's zip should be served from the cache, was: $cache"
api "localhost:$port/api/v1/orgs/acme/registries/golang/packages/rsc.io%2Fquote/versions" | jq -e '.[0].version == "v1.5.2"' >/dev/null ||
  fail "rsc.io/quote v1.5.2 is not a cached version"
api "localhost:$port/api/v1/orgs/acme/registries/golang/packages/golang.org%2Fx%2Ftext/versions" |
  jq -e '.[0].version == "v0.0.0-20170915032832-14c0d48ead0c"' >/dev/null || fail "x/text's pseudo-version is not cached"
status=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/golang/sumdb/sum.golang.org/supported")
[ "$status" = 200 ] || fail "the cache does not proxy sum.golang.org ($status)"

step "carrack go publish corp.example/greet v1.0.0, v1.0.1, and v1.1.0 (which retracts v1.0.1)"
publish "$work/greet" v1.0.0 | tee "$work/published"
grep -q '^corp.example/greet v1.0.0 h1:' "$work/published" || fail "publish printed no go.sum line"
greet v1.0.1 broken
publish "$work/greet" v1.0.1 >/dev/null
greet v1.1.0 ok 'retract v1.0.1 // Broken: prints the wrong greeting.'
publish "$work/greet" v1.1.0 >"$work/published-v1.1.0"
curl -sf --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/mods/corp.example/greet/@v/v1.1.0.zip" -o "$work/greet.zip"
unzip -l "$work/greet.zip" | grep -E '\.git|vendor/' && fail "the zip holds files the go command leaves out"

step "publish corp.example/tool at a pseudo-version only"
mkdir -p "$work/tool"
printf 'module corp.example/tool\n\ngo 1.22\n' >"$work/tool/go.mod"
printf 'package tool\n\nfunc Name() string { return "tool at a pseudo-version" }\n' >"$work/tool/tool.go"
pseudo=v0.0.0-20261205120000-abcdef123456
publish "$work/tool" "$pseudo" >/dev/null
[ -z "$(curl -sf --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/mods/corp.example/tool/@v/list")" ] ||
  fail "pseudo-versions must not be listed"

step "republishing v1.0.0 with different content is refused"
greet v1.0.0 changed
if publish "$work/greet" v1.0.0 2>"$work/republish.err"; then fail "republish succeeded"; fi
cat "$work/republish.err"
grep -q "409" "$work/republish.err" || fail "unexpected republish error"

step "a read-only token cannot publish"
greet v1.2.0
if publish "$work/greet" v1.2.0 "$reader" 2>"$work/reader.err"; then fail "read-only token published"; fi
cat "$work/reader.err"
grep -q "403" "$work/reader.err" || fail "expected 403 for the read-only token"

consumer() { # a fresh main module depending on greet and tool
  rm -rf "$work/app"
  mkdir -p "$work/app"
  cat >"$work/app/main.go" <<'GOSRC'
package main

import (
	"fmt"

	"corp.example/greet"
	"corp.example/tool"
)

func main() {
	fmt.Println(greet.Hello())
	fmt.Println(tool.Name())
}
GOSRC
  printf 'module example.com/app\n\ngo 1.22\n' >"$work/app/go.mod"
}

step "go get @latest picks v1.1.0 and the pseudo-version; go build and go run work (.netrc)"
consumer
gocmd "$work/app" get corp.example/greet@latest corp.example/tool@latest
grep -q "corp.example/greet v1.1.0" "$work/app/go.mod" || fail "expected greet v1.1.0"
grep -q "corp.example/tool $pseudo" "$work/app/go.mod" || fail "expected tool at $pseudo"
gocmd "$work/app" build ./...
out=$(gocmd "$work/app" run .); echo "$out"
# rsc.io/quote greets in the language of the environment's locale.
case "$(echo "$out" | head -1)" in "greet v1.1.0 (ok): "?*) ;; *) fail "unexpected output" ;; esac
# The go command hashes what it downloaded; Carrack's hashes must agree.
while read -r line; do
  grep -qxF "$line" "$work/app/go.sum" || fail "go.sum lacks Carrack's line: $line"
done <"$work/published-v1.1.0"

step "the retracted v1.0.1 is listed only with -retracted, and go get warns about it"
gocmd "$work/app" list -m -versions corp.example/greet | tee "$work/versions"
grep -qx "corp.example/greet v1.0.0 v1.1.0" "$work/versions" || fail "retracted version listed"
gocmd "$work/app" list -m -retracted -versions corp.example/greet | grep -qx "corp.example/greet v1.0.0 v1.0.1 v1.1.0" ||
  fail "-retracted should list v1.0.1"
gocmd "$work/app" get corp.example/greet@v1.0.1 2>&1 | tee "$work/retracted.out"
grep -q "retracted by module author: Broken: prints the wrong greeting." "$work/retracted.out" || fail "no retraction warning"

step "a fresh module cache downloads everything again, with GOAUTH instead of .netrc"
printf '#!/bin/sh\nprintf "%s/go/\\n\\nAuthorization: Bearer %s\\n\\n"\n' "$base" "$reader" >"$work/goauth.sh"
chmod +x "$work/goauth.sh"
GOMODCACHE="$work/modcache-goauth" NETRC=/dev/null GOAUTH="$work/goauth.sh" \
  gocmd "$work/app" mod download -json corp.example/greet@v1.1.0 rsc.io/quote@v1.5.2 | jq -r '.Path + " " + .Version + " " + .Sum'
cache=$(curl -s -D - -o /dev/null --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/golang/rsc.io/quote/@v/v1.5.2.mod" |
  tr -d '\r' | awk -F': ' 'tolower($1) == "x-carrack-cache" { print $2 }')
[ "$cache" = hit ] || fail "rsc.io/quote's go.mod should be a cache hit, was: $cache"

step "without credentials, or with a bad token, the go command gets 401"
rm -rf "$work/modcache-anon"
if GOMODCACHE="$work/modcache-anon" GOAUTH=off gocmd "$work/app" mod download corp.example/greet@v1.1.0 2>"$work/anon.err"; then
  fail "anonymous download succeeded"
fi
cat "$work/anon.err"
grep -q "401 Unauthorized" "$work/anon.err" || fail "expected 401 without credentials"
printf 'machine localhost:%s\nlogin go\npassword ckt_bogus\n' "$tls_port" >"$work/netrc-bad"
if GOMODCACHE="$work/modcache-anon" NETRC="$work/netrc-bad" gocmd "$work/app" mod download corp.example/greet@v1.1.0 2>"$work/bad.err"; then
  fail "a bad token downloaded"
fi
cat "$work/bad.err"
grep -q "401 Unauthorized" "$work/bad.err" || fail "expected 401 with a bad token"

step "a deleted version is gone for good: downloads fail and its number cannot be published again"
api -X DELETE "localhost:$port/api/v1/orgs/acme/registries/mods/packages/corp.example%2Fgreet/versions/v1.0.0"
status=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/ca.pem" -u "go:$reader" "$base/go/acme/mods/corp.example/greet/@v/v1.0.0.info")
[ "$status" = 403 ] || fail "the deleted version answered $status"
if GOMODCACHE="$work/modcache-deleted" gocmd "$work/app" mod download corp.example/greet@v1.0.0 2>"$work/deleted.err"; then
  fail "the deleted version downloaded"
fi
cat "$work/deleted.err"
grep -q "403 Forbidden" "$work/deleted.err" || fail "the go command should stop at the hosted registry"
grep -q "go/acme/golang" "$work/deleted.err" && fail "a deleted version of an owned module fell through to the cache"
greet v1.0.0
if publish "$work/greet" v1.0.0 2>"$work/tombstone.err"; then fail "a deleted version was published again"; fi
cat "$work/tombstone.err"
grep -q "cannot be published again" "$work/tombstone.err" || fail "unexpected error for the deleted version"
gocmd "$work/app" list -m -versions corp.example/greet | grep -qx "corp.example/greet v1.1.0" || fail "v1.0.0 is still listed"

step "a private path is never asked of proxy.golang.org (CARRACK_GO_PRIVATE)"
if GOMODCACHE="$work/modcache-private" gocmd "$work/app" mod download corp.example/unpublished@v1.0.0 2>"$work/private.err"; then
  fail "an unpublished private module downloaded"
fi
cat "$work/private.err"
grep -q "CARRACK_GO_PRIVATE" "$work/private.err" || fail "the cache should refuse private paths itself"

step "audit chain"
api "localhost:$port/api/v1/orgs/acme/audit?limit=200" | jq -r '.[] | "\(.action) \(.target)"' | sort | uniq -c
api "localhost:$port/api/v1/orgs/acme/audit/verify" | jq -e '.broken_at == null' >/dev/null || fail "audit chain broken"

echo
echo "go e2e passed"
