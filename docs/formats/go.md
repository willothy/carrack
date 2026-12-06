# Go modules

A Go registry serves the [module proxy protocol](https://go.dev/ref/mod#goproxy-protocol) at
`/go/<org>/<registry>`, which is what goes in `GOPROXY`. A hosted registry holds private modules published with
`carrack go publish`; a pull-through cache of `https://proxy.golang.org` serves public modules and checks every go.mod
file and zip against the checksum database (`sum.golang.org`) before anyone gets them.

## Create the registries

```sh
api() { curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' -d "$1"; }
api '{"slug": "mods", "format": "go"}'
api '{"slug": "golang", "format": "go", "upstream": {"url": "https://proxy.golang.org", "ttl": "1h"}}'
```

Or choose **Go** in the dashboard's **New registry** dialog; the registry's **Setup** tab shows these steps with
your host filled in.

## Configure go

```sh
go env -w GOPROXY=https://registry.example.com/go/acme/mods,https://registry.example.com/go/acme/golang
go env -w GOPRIVATE=example.com/acme GONOPROXY=none
```

- **GOPROXY** lists the hosted registry first and the cache second. A 404 or 410 sends the go command on to the next
  entry; any other error (401, 403, 5xx) stops it. The hosted registry answers 404 only for modules it has never
  held: a missing or deleted version of a module it has (or had) is 403, so the go command stops there instead of
  asking the next proxy. Use `https://proxy.golang.org` instead of the cache if you only want Carrack for private
  modules.
- **GOPRIVATE** names your private module path prefixes (comma-separated globs). It implies **GONOSUMDB**, so the go
  command does not ask the public checksum database about modules it has never seen, and **GONOPROXY**, which would
  send them straight to their version control host. `GONOPROXY=none` keeps them on GOPROXY. Setting only
  `GONOSUMDB=example.com/acme` does the same.
- **GOFLAGS** needs nothing special; `GOFLAGS=-mod=mod` helps in CI when go.sum is not committed.
- **Substitution through the fall-through.** For a module the hosted registry has never held (a typo, a module not
  published yet, a package path inside a module), the 404 sends the go command to the next proxy. If that is a cache
  of proxy.golang.org, anyone who can publish a public module at that path (a lapsed domain, a namespace on a code
  host you do not control) could answer with their own code, and the path itself leaves your network. Defend with:
  - `CARRACK_GO_PRIVATE=example.com/acme` on the server (GOPRIVATE syntax): caches answer 404 for those paths without
    asking their upstream, so a private path can only ever resolve to what you published;
  - private module paths on a domain you own;
  - only the hosted registry in GOPROXY on machines where neither is possible.

## Credentials

The go command sends credentials over HTTPS only, as Basic auth (it refuses even `user:token@` in an `http://`
GOPROXY), so a registry reached over plain HTTP must be public. Any login works; the password is a Carrack token
with `read` on the registries (`write` to publish).

With `~/.netrc` (or the file `NETRC` names); `machine` is the registry's host, with its port if it is not 443:

```
machine registry.example.com
login go
password cky_...
```

With [GOAUTH](https://pkg.go.dev/cmd/go#hdr-GOAUTH_environment_variable) (Go 1.24 and later), a command that
prints the URL prefixes the headers apply to, a blank line, the headers, and a blank line:

```sh
cat >~/bin/carrack-goauth <<'SH'
#!/bin/sh
printf 'https://registry.example.com/go/\n\nAuthorization: Bearer %s\n\n' "$(cat ~/.config/carrack/token)"
SH
chmod +x ~/bin/carrack-goauth
go env -w GOAUTH=~/bin/carrack-goauth   # or "netrc;~/bin/carrack-goauth"
```

Without credentials a private registry answers `401 Unauthorized` and the go command prints the server's hint.
Public registries (`"visibility": "public"`) serve reads to anyone.

## Publish

Go has no publish command. `carrack go publish` zips a module directory the way the go command does (leaving out
`.git` and other VCS directories, nested modules, vendored packages, and anything that is not a regular file),
checks it by the module zip rules, and uploads it:

```sh
export CARRACK_TOKEN=cky_...   # write on the registry
carrack go publish --registry https://registry.example.com/go/acme/mods --version v1.2.0 .
# corp.example/greet v1.2.0 h1:...
# corp.example/greet v1.2.0/go.mod h1:...
```

It prints the go.sum lines consumers will record. The module path comes from `go.mod` (or `--module`); `--output
greet.zip` writes the zip without uploading. The `carrack` binary is in every release, and the image works too:
`docker run --rm -v "$PWD:/src" -w /src -e CARRACK_TOKEN ghcr.io/willothy/carrack go publish --registry ... --version v1.2.0 .`

Under the hood it is one request, so curl works with any module zip:

```sh
curl -fsS -X PUT --data-binary @greet.zip -H "Authorization: Bearer $CARRACK_TOKEN" \
  https://registry.example.com/go/acme/mods/corp.example/greet/@v/v1.2.0.zip
```

Uppercase letters in the module path and version are case-encoded in the URL (`github.com/Azure/x` is
`github.com/!azure/x`), as everywhere in the protocol.

What the server checks before it records anything:

- The version is canonical (`v1.2.0`, `v1.2.0-rc.1`, a pseudo-version such as
  `v0.0.0-20261205120000-abcdef123456`, or `v2.1.0+incompatible`) and its major version matches the path: v0 or v1
  for `example.com/m`, v2 for `example.com/m/v2`, `+incompatible` only for v2 and up of a path without a suffix, and
  only for a zip without a go.mod.
- The zip follows [golang.org/x/mod/zip](https://pkg.go.dev/golang.org/x/mod/zip): every file under
  `<module>@<version>/`, valid and clean file names with no case-insensitive collisions, go.mod only at the root,
  at most 500 MiB uncompressed, go.mod and LICENSE at most 16 MiB each, and every entry's size and CRC-32 correct.
- The go.mod's `module` directive names the module being published.

`.info` (`{"Version", "Time"}`, the publish time, or the commit time a pseudo-version encodes) and `.mod` (the
zip's go.mod, or `module <path>` for a module without one) are derived from the zip.

Versions are immutable: publishing the same zip again is a no-op (200), a different zip for an existing version is
refused (409), and so is publishing the number of a deleted version, forever, because go.sum files and the checksum
database pin each version's hash. To withdraw a version, publish a newer one whose go.mod retracts it:

```
retract v1.0.1 // Prints the wrong greeting.
```

`go get @latest` then skips v1.0.1, `go list -m -versions` hides it (`-retracted` shows it), and `go get` of it
warns `retracted by module author`. The dashboard marks retracted versions and shows each version's go.sum hash.
`// Deprecated:` comments on the module directive show as deprecations.

### From CI with trusted publishing

Add a trust policy for the workflow (see the README's trusted publishing section), then exchange the job's OIDC
token for a 15-minute Carrack token and publish with it. In GitHub Actions:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v4
  - name: Publish
    env:
      REGISTRY: https://registry.example.com
    run: |
      jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$REGISTRY" | jq -r .value)
      export CARRACK_TOKEN=$(curl -s "$REGISTRY/auth/oidc/exchange" -H 'content-type: application/json' \
        -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token)
      docker run --rm -v "$PWD:/src" -w /src -e CARRACK_TOKEN ghcr.io/willothy/carrack \
        go publish --registry "$REGISTRY/go/acme/mods" --version "$GITHUB_REF_NAME" .
```

Run it on tag pushes (`on: push: tags: ['v*']`) so `$GITHUB_REF_NAME` is the version. The policy's grants need
`write` on the registry, and its claims should pin the repository (`repository_id`) and ref.

## The pull-through cache

| Request | Cached | Otherwise |
| --- | --- | --- |
| `@v/list`, `@latest` | served while younger than the registry's `ttl` | fetched with `If-None-Match`; with the upstream down, the versions cached so far (`stale`) |
| `@v/<version>.info` | served forever | fetched and kept; queries that are not canonical versions (branches, commits) are passed through uncached |
| `@v/<version>.mod` | served forever | fetched, checked against the checksum database's `<version>/go.mod` line, kept |
| `@v/<version>.zip` | served forever | fetched, checked by the module zip rules and against the database's zip line, recorded as a version |

Paths in `CARRACK_GO_PRIVATE` get 404 without an upstream request. An upstream 404 or 410 is passed on with the
upstream's message, so the go command moves to the next proxy and
prints the reason. Each cached zip is an ordinary version (audit event `version.cache`), so listings, search,
sizes, retention, and GC treat it like a publish; a pruned version is fetched again when someone asks for it.
Responses carry `x-carrack-cache: hit | miss | revalidated | stale`.

**The checksum database.** For each version a cache stores, Carrack looks up its record at
`CARRACK_GO_SUMDB_URL` (`https://sum.golang.org`) and checks, as the go command does:

1. the lookup's tree head is a note signed by the key in `CARRACK_GO_SUMDB` (the go command's key for sum.golang.org
   by default);
2. the record (the version's go.sum lines) is in that tree: its hash, combined with hashes read from the database's
   tiles, gives the signed root (RFC 6962);
3. the tree is consistent with the newest tree this cache verified before, which it keeps (an upstream entry,
   `sumdb-tree/<name>`, per cache): a larger tree must extend it and a smaller one must be its prefix, by a
   consistency proof built from tiles. So once a cache has seen the real log, a database that signs a forked view for
   it is refused, and the error is logged.

A go.mod or zip whose hash differs from the record is never served whole and never stored. What is not checked: the
first tree a cache sees is trusted on its signature alone, and caches do not gossip tree heads with each other or
with go clients, so a fork shown consistently to one cache from its first lookup on is not detected. Modules the database does not know (a cache of a private proxy) fail unless
`CARRACK_GO_NOSUMDB` lists their prefixes (GONOSUMDB syntax); `CARRACK_GO_SUMDB=off` turns the check off.

Caches also pass the database through at `/go/<org>/<cache>/sumdb/sum.golang.org/`. The go command asks each GOPROXY
entry for `sumdb/sum.golang.org/supported`; hosted registries answer 404, the cache answers 200, and the go command
then verifies go.sum lines through the cache instead of reaching sum.golang.org itself, which helps machines that
can only reach Carrack. The go command still checks every proof and signature on its own.

## Permissions, events, and the rest

- `read` lists, resolves, and downloads; `write` publishes; `delete` deletes versions and modules through the
  management API (`DELETE /api/v1/orgs/{org}/registries/{registry}/packages/{module}/versions/{version}`, with the
  module path URL-encoded). Package globs in grants match module paths, and `*` crosses `/`: `corp.example/*`
  covers `corp.example/a` and `corp.example/a/b/v2` alike, and `corp.example/team-*` covers
  `corp.example/team-x/anything`. Write globs with that in mind.
- Publishes and deletes are audited and send `version.publish`, `version.delete`, and `package.delete` webhooks
  with the module path as `package`.
- Every response carries `X-Content-Type-Options: nosniff`, since bodies come from publishers and upstreams.
- With `CARRACK_STORAGE_REDIRECTS`, zip downloads redirect to presigned URLs, which the go command follows
  (`scripts/redirect-e2e.sh` checks it); Go's HTTP client drops the `Authorization` header on redirects to another
  host, so the bucket never sees the token. `.info`, `.mod`, and lists are served directly.
- Metrics label requests `format="go"` and never name modules.

## Verifying

`scripts/go-e2e.sh` runs the real go command against a fresh server: publishing with `carrack go publish`, go mod
tidy through the cache of proxy.golang.org (verified against sum.golang.org), go get, go mod download, go build, and
go run over HTTPS with `.netrc` and with GOAUTH, a retracted version, a module with only a pseudo-version, a deleted
version, 401s without credentials or with a bad token, and a read-only token refused on publish.
`crates/server/tests/go.rs` covers the protocol and a cache against a fake proxy and checksum database, including a
tampered zip.
