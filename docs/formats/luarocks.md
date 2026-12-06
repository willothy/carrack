# LuaRocks

A `luarocks` registry is a rocks server for the [LuaRocks](https://luarocks.org) client (3.x): `luarocks install`,
`luarocks search`, and `luarocks upload` work against it as they do against luarocks.org. Registry
`<org>/<registry>` is served at:

```
https://registry.example.com/luarocks/<org>/<registry>
```

Create one from the dashboard (Registries, New registry, LuaRocks) or the API:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "rocks", "format": "luarocks"}'
```

## Installing

LuaRocks has no way to send a token in a header when it downloads, so a private registry takes the token as the
password in the server URL (HTTP Basic, which LuaRocks' LuaSocket client, curl, and wget all send). Any user name
works. Use a token with `read` on the registry; a public registry needs none.

```lua
-- ~/.luarocks/config-5.4.lua (or the file `luarocks config --user-config` names)
rocks_servers = {
   "https://token:<carrack token>@registry.example.com/luarocks/acme/rocks",
   "https://registry.example.com/luarocks/acme/luarocks-org",  -- a cache of luarocks.org, see below
}
```

```sh
luarocks install my-rock
luarocks install --server=https://token:$CARRACK_TOKEN@registry.example.com/luarocks/acme/rocks my-rock
luarocks search --server=https://token:$CARRACK_TOKEN@registry.example.com/luarocks/acme/rocks my-rock
```

LuaRocks prints the URL it downloads from (`Installing https://token:...@.../my-rock-1.0-1.src.rock`), token
included, so in CI use a short-lived, read-only token (trusted publishing, below, mints one) and keep build logs
private, or make the registry public. LuaRocks follows only 301 and 302 redirects, so presigned downloads are 302s
(see [Redirect downloads](../architecture.md#redirect-downloads)); with an `https` bucket, LuaRocks needs LuaSec or
curl to follow them.

## Uploading

`luarocks upload` speaks luarocks.org's upload API, and a Carrack token is the API key:

```sh
luarocks upload --server=https://registry.example.com/luarocks/acme/rocks --api-key=$CARRACK_TOKEN my-rock-1.0-1.rockspec
# or, without saving the key in ~/.luarocks/upload_config.lua:
luarocks upload --server=https://registry.example.com/luarocks/acme/rocks --temp-key=$CARRACK_TOKEN my-rock-1.0-1.rockspec
```

It uploads the rockspec, then packs and uploads the source rock (`--skip-pack` sends only the rockspec, and a
second argument names a `.src.rock` to send instead). `--sign` uploads `.asc` signatures, which `luarocks install
--verify` downloads. The key needs `write` on the rock's package.

Any file can also be uploaded with an authenticated `PUT` to its luarocks.org file name, which is how binary rocks
for other platforms are added:

```sh
curl -X PUT -H "Authorization: Bearer $CARRACK_TOKEN" --data-binary @my-rock-1.0-1.linux-x86_64.rock \
  https://registry.example.com/luarocks/acme/rocks/my-rock-1.0-1.linux-x86_64.rock
```

A rock uploaded before its rockspec publishes the rockspec packed inside it; a rock for a version already published
must hold that version's rockspec byte for byte, or it is refused with 409. Signatures (`<file>.asc`) need the file
they sign to be uploaded first. The key must be a token of the registry's org: another org's key is refused before
anything is read.

### From CI with trusted publishing

Exchange the CI job's OIDC token for a short-lived Carrack token (see the README's trusted publishing section) and
pass it as the key:

```sh
# In a GitHub Actions job with `permissions: id-token: write`, and a trust policy for the repository:
jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://registry.example.com" | jq -r .value)
token=$(curl -s https://registry.example.com/auth/oidc/exchange -H 'content-type: application/json' \
  -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token)
luarocks upload --server=https://registry.example.com/luarocks/acme/rocks --temp-key="$token" my-rock-1.0-1.rockspec
```

## Versions are immutable

A version is one rockspec revision (`1.0-1`). The rockspec and each rock under it can be uploaded once: uploading
the same file again succeeds without changing anything, and different content under a published revision (as
`luarocks upload --force` sends) is refused with `increment the revision`. A version deleted through the API, the
dashboard, or retention leaves the manifests at once, and its revision can never be uploaded again (see [Version
tombstones](../architecture.md#version-tombstones)); upload the next revision (`1.0-2`) instead. Rocks of a
deleted version stay installed wherever they were installed; `luarocks install my-rock 1.0-1` then finds nothing.

Versions that luarocks sorts as equal are one version: with `1.0-1` published or deleted, `1.0.0-1`, `1.0-01`, and
`1_0-1` are refused too, since luarocks asked for one may install the other.

## Manifests

The server answers every manifest LuaRocks asks for: `manifest`, `manifest-<lua>` (`manifest-5.1` through
`manifest-5.4` and later), and their `.zip` and `.json` forms (LuaJIT builds of LuaRocks ask for `.json` first). A
versioned manifest leaves out versions whose `lua` dependency rules that Lua out, as `luarocks-admin make-manifest`
does, so `luarocks install` on Lua 5.4 never picks a rock that needs `lua ~> 5.1`. Manifests carry `Last-Modified`
and `ETag` and answer `If-Modified-Since` and `If-None-Match` with 304. LuaRocks itself caches a manifest for a
minute (`cache_timeout`). A manifest lists only the rocks the caller's token may read, so a token limited to some
packages (`"packages": "team-*"`) sees only those.

Manifests are kept up to date from every change rather than built by listing the registry; see [LuaRocks
mapping](../architecture.md#luarocks-mapping).

## Rockspecs

Carrack reads rockspecs without running them. A rockspec may assign values (`package = "x"`), use `local`
variables, `..`, and table fields, as rockspecs do; one that calls a function or uses control flow (`if`, `for`)
is refused with the line where that starts. Package names and versions are lowercased, as on luarocks.org, and may
use letters, digits, `.`, `_`, and `-`; a version is `<version>-<revision>`. Reading one is bounded: a rockspec is at
most 1 MiB, nests at most 200 deep, may build at most 100,000 values and 8 MiB of strings, and is read in at most a
second, so no rockspec can exhaust the server.

## Pull-through cache of luarocks.org

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "luarocks-org", "format": "luarocks", "upstream": {"url": "https://luarocks.org", "ttl": "10m"}}'
```

List it in `rocks_servers` after your own registries, as above, so dependencies on public rocks resolve through it.
Manifests are cached for the TTL; the first request for a file of a version fetches the version's rockspec and the
file and keeps both. With luarocks.org down, cached manifests are served stale, and a manifest never cached lists the
rocks cached so far. The upstream's manifest lists every rock, so a token that may read only some packages gets the
manifest of the cached rocks it may read instead.

Cached files are trusted on first use. luarocks.org publishes no checksums, so Carrack can only check that a rock
holds the cached rockspec of its version (byte for byte) and keep what it was first sent; a later `--force` upload to
luarocks.org does not change a cached file, but a file tampered with before it was first cached is cached as sent.
Use an `https://` upstream: over `http://`, anyone on the path can change what is cached, and Carrack keeps it.

## What LuaRocks cannot do against a private server

- **Header authentication for downloads.** LuaRocks sends no `Authorization` header of its own; the token has to be
  in the server URL, and LuaRocks prints that URL. Uploads are not affected (the key is in the API path, which
  Carrack keeps out of its logs).
- **Namespaced rocks** (`luarocks install user/rock`, luarocks.org's per-user manifests) are not served.
- **Accounts on the server.** There is no luarocks.org-style account page; `luarocks upload` without a key points
  at `<server>/settings`, which does not exist. Create tokens in the dashboard.
