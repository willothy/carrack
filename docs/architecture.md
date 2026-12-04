# Architecture

Gantry is one Rust binary that serves several registry protocols over a shared package model. Blob content
lives in object storage; transactional metadata lives in an embedded Turso database.

```mermaid
flowchart LR
  clients[docker / npm / cargo] --> formats
  dashboard[Dashboard] --> api[Management API]
  subgraph gantry[gantry container]
    formats[Format routers: OCI, npm, cargo] --> core
    api --> core[gantry-core: model, auth, audit]
    core --> meta[(Turso metadata)]
    core --> blobs[Blob store]
  end
  blobs --> bucket[(Object storage)]
```

## Crates

| Crate | Role |
| --- | --- |
| `gantry-core` | Package model, digests, tokens and grants, audit chain, blob store, the `MetaStore` trait, the `Format` trait |
| `gantry-meta-turso` | `MetaStore` on embedded Turso |
| `gantry-oci` | OCI Distribution v1.1 |
| `gantry-npm` | The npm registry protocol |
| `gantry-cargo` | Cargo sparse registry and web API |
| `gantry-server` | The `gantry` binary, configuration, and the `/api/v1` management API |

Formats are crates implementing `Format`, registered in `gantry_server::app`.

## Package model

- An **org** owns **registries**. Each registry has one format (`oci`, `npm`, `cargo`) and a visibility
  (`private` or `public`, where public allows anonymous reads).
- A **package** is a named thing in a registry: an OCI repository, an npm package, a crate.
- A **version** is one immutable publish. `version` is the format's identifier (semver for npm and cargo, the
  manifest digest for OCI), `digest` the content digest of its primary artifact, and `metadata` the
  format-specific JSON the protocol layer needs to serve it (an npm packument entry, a cargo index line, an
  OCI manifest's media type and annotations). Publishing the same version with different content is a conflict.
- **Tags** point at versions: npm dist-tags, OCI tags.
- **Version refs** record what a version points at: `blob` (layers, tarballs), `manifest` (index entries),
  `subject` (OCI referrers). They drive referrers queries and, later, garbage collection.
- **Blobs** are content-addressed in the bucket at `blobs/<algorithm>/<xx>/<hex>` and shared across every
  registry, so the same layer or tarball is stored once. A package may only serve blobs linked to it.

## Object storage layout

| Key | Contents |
| --- | --- |
| `blobs/sha256/ab/abcd…` | Blob content |
| `uploads/<id>/<part>` | In-progress chunked uploads, deleted when finalized |

## Metadata durability

For now the metadata database is a local file in `GANTRY_DATA_DIR`, so that directory needs a persistent
volume. Blobs are written to the bucket before the metadata that references them, so losing the database
never corrupts blob storage, but it does lose the package index.

Planned, with the storage backends phase: Turso Cloud sync (Turso Cloud keeps databases on S3), shipping
Turso's change log to the bucket for self-hosted deployments, and a Postgres `MetaStore` for multi-replica
deployments.

## Authentication and authorization

- **API tokens** look like `gty_<id>_<secret>`. Only a SHA-256 of the secret is stored. A token belongs to an
  org (or is an instance token) and carries **grants**: registry glob, package glob, and actions (`read`,
  `write`, `delete`, `admin`). `admin` on all registries makes an org administrator. Tokens can expire and
  be limited to CIDR ranges, and every use is checked against revocation.
- **Session tokens** (`gts_…`) are short-lived HMAC-signed tokens minted for protocol handshakes such as OCI's
  bearer flow. They reference the API token that minted them, so revoking it revokes its sessions.
- Formats accept `Bearer`, `Basic` (the token as password), or a bare token header (cargo's style).
- Planned: OIDC sign-in for people with IdP group to team mapping, and trusted publishing that exchanges a CI
  provider's OIDC token for a short-lived Gantry token.

## Audit log

Every mutation records an event in the same transaction as the change. Events form a hash chain per org: each
hash covers the event (keys canonically sorted) and the previous hash, so editing or removing an event breaks
the chain. `GET /api/v1/orgs/{org}/audit/verify` recomputes it. Instance events (creating orgs) form their own
chain, readable by instance administrators at `/api/v1/audit`.

## OCI mapping

A repository `<org>/<registry>/<name>` is package `<name>` in an `oci` registry. Manifests are versions
keyed by digest and stored as blobs; tags are tags; layers are blobs linked to the package. Cross-repository
mounts link an existing blob without copying it. `/v2/token` implements the Docker bearer handshake.

## npm mapping

A registry is mounted at `/npm/<org>/<registry>/`, so `.npmrc` holds `registry=https://host/npm/acme/js/` (or
`@acme:registry=…`) and `//host/npm/acme/js/:_authToken=<gantry token>`. Package `<name>` (scoped names keep
their `@scope/`) is a package; each published version is a version whose `metadata` is the version manifest npm
sent, minus `dist.tarball`; dist-tags are tags. Tarballs are sha512 blobs linked to the package, verified against
the manifest's `integrity` and `shasum` before anything is recorded.

- Packuments are built from the versions and tags on each read, with tarball URLs under `GANTRY_PUBLIC_URL`;
  `Accept: application/vnd.npm.install-v1+json` gets the abbreviated form.
- Republishing a version is refused (403) like npmjs, rather than treated as a tag move.
- `npm deprecate` and `npm unpublish name@version` send back an edited packument; Gantry diffs it against the
  stored versions and tags. A changed `deprecated` message is written to the version's metadata
  (`MetaStore::set_version_metadata`), a missing version is deleted and its tarball unlinked, and changed
  dist-tags move. Other edits to published versions are ignored. `_rev` is reported but not checked.
- Permissions: `read` for packuments and tarballs, `write` for publish, dist-tags, and deprecation, `delete` for
  unpublishing a version or a whole package.
- `/-/whoami` returns the token's name. `npm login` and `npm adduser` get a 501 explaining how to configure a
  token from the management API.

## Cargo mapping

A `cargo` registry `<org>/<registry>` is served at `/cargo/<org>/<registry>/`: the sparse index under
`index/` and cargo's web API under `api/v1/crates`. A crate is a package and each published version a version:
`digest` is the `.crate` blob (also its index `cksum`) and `metadata` is the version's index line, translated
from cargo's publish metadata at publish time (renamed dependencies, `features2` and `v: 2` for `dep:` and
`?/` features). Index files are built from the versions on request, adding each version's yank state.

- Crate names match ignoring case and treating `-` and `_` alike, as on crates.io; the package keeps the
  name it was first published under, and publishing a differently spelled name is refused.
- Versions are immutable: republishing one, even with different build metadata, is refused. Yanking and
  unyanking need `write`; yanked versions stay downloadable for existing lockfiles.
- `config.json` sets `auth-required` for private registries, so cargo sends its token (the bare
  `Authorization` header) on index and download requests; anonymous requests get 401.
- There are no crate owners: who may publish is decided by token grants, and the owner endpoints say so.
- Search matches substrings of crate names.

## Management API

All under `/api/v1`, authenticated with an API token:

- `GET /me`, `GET|POST /orgs`, `GET /orgs/{org}`
- `GET|POST /orgs/{org}/registries`, `GET|DELETE /orgs/{org}/registries/{registry}`
- `GET /orgs/{org}/registries/{registry}/packages`, then `/{package}` (URL-encode slashes), `/versions`,
  `/versions/{version}`, `/tags`
- `GET|POST /orgs/{org}/tokens`, `DELETE /orgs/{org}/tokens/{id}`
- `GET /orgs/{org}/audit`, `GET /orgs/{org}/audit/verify`, `GET /audit`

## Roadmap

1. Core, Turso metadata, OCI, management API (this phase)
2. npm and cargo formats
3. OIDC SSO, teams and roles, trusted publishing
4. TanStack Start dashboard, self-hosted or hosted against any Gantry server
5. Upstream caching proxies, retention and garbage collection, SCIM, SAML, webhooks
