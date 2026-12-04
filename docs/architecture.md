# Architecture

Gantry is one Rust binary that serves several registry protocols over a shared package model. Blob content
lives in object storage; transactional metadata lives in an embedded Turso database whose snapshots are also
shipped to object storage, so a container can be replaced with nothing but the bucket.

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
  meta -- snapshots --> bucket
```

## Crates

| Crate | Role |
| --- | --- |
| `gantry-core` | Package model, digests, tokens and grants, audit chain, blob store, the `MetaStore` trait, the `Format` trait |
| `gantry-meta-turso` | `MetaStore` on embedded Turso; snapshot replication and the writer lease |
| `gantry-oci` | OCI Distribution v1.1 |
| `gantry-server` | The `gantry` binary, configuration, and the `/api/v1` management API |

New formats (`gantry-npm`, `gantry-cargo`) are crates implementing `Format`, added to `gantry_server::formats()`.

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
| `meta/snapshots/<millis>.db` | Metadata database snapshots |
| `meta/snapshots/LATEST` | Key of the newest snapshot |
| `meta/lease.json` | The writer lease |

## Metadata durability

The metadata database is a local file. Every `GANTRY_SNAPSHOT_INTERVAL` seconds, if anything was written, a
consistent copy is uploaded and `LATEST` moves to it; a graceful shutdown takes a final snapshot. On start,
if the local file is missing, the newest snapshot is restored. A crash therefore loses at most one interval of
metadata; blobs are never at risk because they are written before the metadata that references them.

A lease object in the bucket, taken and renewed with conditional writes, keeps two containers from writing
the same metadata. A new container waits for the old lease to expire (30 s) or be released; a container that
loses its lease shuts down. Stores without conditional updates (local disk) run without a lease.

Snapshots checkpoint the WAL and copy the file while holding the write connection, because `VACUUM INTO`
fails on turso 0.8's async I/O path. Planned: ship Turso's change log continuously (closing the loss window),
Turso Cloud sync, and a Postgres `MetaStore` for multi-replica deployments.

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
