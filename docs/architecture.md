# Architecture

Carrack is one Rust binary that serves several registry protocols over a shared package model. Blob content
lives in object storage; transactional metadata lives in an embedded Turso database (optionally logged to the
bucket or synced to Turso Cloud) or in Postgres.

```mermaid
flowchart LR
  clients[docker / npm / cargo / pip / go / mvn] --> formats
  dashboard[Dashboard] --> api[Management API]
  dashboard --> signin
  ci[CI jobs] --> signin
  subgraph carrack[carrack container]
    formats[Format routers: OCI, npm, cargo, PyPI, Go, Maven] --> core
    api --> core[carrack-core: model, auth, audit]
    signin[Sign-in: SSO, trusted publishing] --> core
    core --> meta[(Metadata: Turso or Postgres)]
    core --> blobs[Blob store]
  end
  signin --> idp[(OIDC providers)]
  blobs --> bucket[(Object storage)]
  meta -.->|change log, when logged| bucket
  meta -.-> cloud[(Turso Cloud, when synced)]
```

## Crates

| Crate | Role |
| --- | --- |
| `carrack-core` | Package model, digests, tokens and grants, audit chain, blob store, the `MetaStore` trait, the `Format` trait, encryption at rest, and what pull-through caches share (`upstream`) |
| `carrack-meta-turso` | `MetaStore` on embedded Turso, optionally logged to a bucket or synced to Turso Cloud |
| `carrack-meta-postgres` | `MetaStore` on Postgres, for several replicas |
| `carrack-meta-tests` | The behavioral `MetaStore` suite every backend runs, and test fixtures (not published) |
| `carrack-oci` | OCI Distribution v1.1, and verifying cosign signatures for signature policies |
| `carrack-npm` | The npm registry protocol |
| `carrack-cargo` | Cargo sparse registry and web API |
| `carrack-pypi` | The Python package index: the Simple Repository API and the legacy upload API |
| `carrack-go` | The Go module proxy protocol, module zip checks, and checksum database verification |
| `carrack-maven` | The Maven 2 repository layout, for mvn, Gradle, sbt, and coursier |
| `carrack-luarocks` | A LuaRocks rocks server and luarocks.org's upload API |
| `carrack-outbound` | The HTTP client for user-configured URLs, refusing addresses that are not public |
| `carrack-config` | Settings from flags, environment, and a TOML file; secret references that reload; the keyring and KMS clients (AWS KMS, Vault transit) |
| `carrack-oidc` | OIDC discovery, key caching through rotation, token verification, and the code flow with PKCE |
| `carrack-saml` | A SAML 2.0 service provider: IdP metadata, AuthnRequests, and strict response verification (pure Rust) |
| `carrack-server` | The `carrack` binary, configuration, the `/api/v1` management API, `/auth` sign-in, and cloud mode |
| `carrack-cloud` | The `carrack-cloud` binary: accounts, sign-in, the OpenID Connect provider, and the tenant registry (Postgres) |

Formats are crates implementing `Format`, registered in `carrack_server::app`. Downloads read blobs through
`BlobStore`, which can also presign them (see [Redirect downloads](#redirect-downloads)).

## Package model

- An **org** owns **registries**. Each registry has one format (`oci`, `npm`, `cargo`, `pypi`, `go`, `maven`, `luarocks`) and a visibility
  (`private` or `public`, where public allows anonymous reads). A registry with an **upstream** is a
  pull-through cache (below): hosted registries take publishes, caches take none.
- A **package** is a named thing in a registry: an OCI repository, an npm package, a crate, a Python project.
- A **version** is one immutable publish. `version` is the format's identifier (semver for npm and cargo, the
  manifest digest for OCI, the filename for PyPI, which keeps one version per file), `digest` the content digest of its primary artifact, and `metadata` the
  format-specific JSON the protocol layer needs to serve it (an npm packument entry, a cargo index line, an
  OCI manifest's media type and annotations). Publishing the same version with different content is a conflict.
- **Tags** point at versions: npm dist-tags, OCI tags.
- **Version refs** record what a version points at: `blob` (layers, tarballs), `manifest` (index entries),
  `subject` (OCI referrers). They drive referrers queries, retention, and garbage collection.
- **Blobs** are content-addressed in the bucket at `blobs/<algorithm>/<xx>/<hex>` and shared across every
  registry, so the same layer or tarball is stored once. A package may only serve blobs linked to it.

## Object storage layout

| Key | Contents |
| --- | --- |
| `blobs/sha256/ab/abcd…` | Blob content |
| `uploads/<id>/<part>` | In-progress chunked uploads, deleted when finalized or after `CARRACK_UPLOAD_TTL` idle |
| `meta/…` | The metadata change log, with `CARRACK_META_LOG=bucket` (see [Bucket change log](#bucket-change-log)) |
| `audit/<chain>/<date>/<first>-<last>.jsonl` | Exported audit events, with `CARRACK_AUDIT_EXPORT_BUCKET` (see [Audit export](#audit-export)) |
| `carrack-ready` | A marker each server writes at startup and `/readyz` checks with a `HEAD` (see [Operations](#operations)) |

## Redirect downloads

With `CARRACK_STORAGE_REDIRECTS=on`, Carrack answers blob downloads with a redirect to a short-lived presigned URL
for the object, so clients fetch the bytes from the bucket (or a CDN in front of it) and no Carrack replica carries
blob bandwidth. The store must presign URLs: S3 and S3-compatible stores (R2, MinIO, Tigris), GCS, and Azure.
Startup refuses `on` with local disk or memory storage.

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Carrack
  participant B as Bucket or CDN
  C->>G: GET blob (with credentials)
  G->>G: authorize as always; check the package links the blob
  G->>G: presign GET of blobs/<alg>/<xx>/<hex> for CARRACK_STORAGE_REDIRECT_TTL
  G-->>C: 307, Location: presigned URL, Cache-Control: no-store
  C->>B: GET presigned URL (no Carrack credentials)
  B-->>C: the bytes
```

| Request | Redirected |
| --- | --- |
| OCI blob `GET` without a `Range` header | yes (307, as the distribution spec allows), keeping `Docker-Content-Digest` |
| OCI blob `HEAD`, ranged `GET`, manifests | no: served by Carrack |
| npm tarball | yes (307) |
| cargo `.crate` download | yes (307) |
| PyPI file (wheel or sdist) | yes (307); its `.metadata` file is served by Carrack |
| Maven file (jar, POM, `.module`, `.asc`, ...) | yes (307); checksums and `maven-metadata.xml` are served by Carrack |
| LuaRocks rockspec, rock, or signature | yes (302: LuaRocks' own HTTP client follows only 301 and 302) |
| Pull-through cache miss | no: streamed while it is fetched and verified; the next request for it redirects |
| Packuments, index files, the management API | no |

- **Authorization first.** The redirect is the last step of the same handler that would have streamed the bytes,
  after the format's permission check and its lookup of what the package links, so a denied, anonymous, or unknown
  request gets the same 401, 403, or 404 as before and never sees a URL.
- **Scope.** A URL is signed for `GET` of that one object (object_store's `Signer`, SigV4 query signing on S3).
  Changing its path or query breaks the signature, and the bucket refuses it once the TTL (`CARRACK_STORAGE_REDIRECT_TTL`,
  default `5m`, 1s to 7d) runs out. A URL is a bearer capability while it lives: anyone it is passed to can fetch
  that object. Keep the TTL short; the client follows the redirect at once.
- **Signing failures** (a credential refresh error, say) are logged and the blob is streamed by Carrack instead.
- **Missing objects.** Carrack does not check the object before redirecting (that would cost a request per download),
  so a link whose object is gone surfaces as the bucket's 404 rather than `BLOB_UNKNOWN`.
- **Client credentials.** Clients drop their `Authorization` header when a redirect leaves the registry's host (docker,
  Go, and curl compare host and port; npm compares the host name). A bucket receiving both a header and a presigned
  query refuses the request, so the bucket endpoint must not share Carrack's host name.
- **CDN.** `CARRACK_STORAGE_PUBLIC_BASE_URL` replaces the scheme, host, and port of presigned URLs and puts its path
  before theirs, keeping the signed query. The CDN must forward the path and query to the bucket with the bucket
  endpoint's `Host` (what CloudFront does for an S3 origin). Presigned queries differ per request, so a CDN that
  caches by full URL caches nothing; one that caches by path alone serves a cached blob to anyone who knows its
  digest, without asking the bucket to check a signature. Choose that only if digests are not secret to you.
- **Response headers.** The bucket answers with the object's stored `Content-Type` (none is set when blobs are
  written, so S3 reports `binary/octet-stream` and MinIO `application/octet-stream`) rather than the format's own.
  docker, npm, and cargo ignore it. Per-request `response-content-type` and `response-content-disposition`
  overrides (object_store's `signed_url_opts`, S3 only) are not used.

## Retention and garbage collection

Deleting a version, unlinking an OCI blob, or unpublishing an npm version only changes metadata. Garbage
collection (GC) deletes what nothing reaches any more, and retention policies decide which versions to delete
in the first place. Both live in `carrack_core::gc`; the server runs them every `CARRACK_GC_INTERVAL` and on
request. A version retention deletes from a hosted npm, cargo, or PyPI registry leaves a tombstone, so its number
(or filename) is never published again (see [Version tombstones](#version-tombstones)).

### Reachability

Every blob row and every package link (`package_blobs`) carries a `referenced_at` time, set by `link_blob`,
by `publish` (for the version's digest and refs), and by `touch_blob_links`. A blob is **live** when

- any version, in any registry, has it as its digest or among its refs (`version_refs`), or
- a pull-through cache's upstream entry names it (a cached packument or index file), or
- any package link to it was referenced within the grace period (`CARRACK_GC_GRACE`, default 24h), or
- its own `referenced_at` is within the grace period.

A link that no version of its package uses is *stale* once the grace period passes. Stale links have to
expire: OCI links every layer and manifest to its repository, and deleting a manifest leaves those links, so
"any link keeps a blob" would never free an image. This matches the distribution registry, which collects
layers no manifest references. A blob pushed and never used by a manifest is collected after the grace
period.

A run does, under the lease:

1. **Retention** for every registry with an enabled policy (below).
2. **Uploads**: sessions idle longer than `CARRACK_UPLOAD_TTL` (default 24h) are deleted with all their parts;
   parts under `uploads/` whose session no longer exists are deleted once as old.
3. **Blobs**: each unreferenced blob is claimed, its object deleted, then its row (below).
4. **Orphans**: objects under `blobs/` with no blob row (a crash between writing an object and linking it)
   whose last modification is older than the grace period go through the same claim, which inserts their row
   already claimed.

Then it records one instance-level `gc.sweep` audit event with the counts, and the run itself (start, end,
status, counts, bytes freed, errors) in `gc_runs`. A dry run does the same reads and reports what it would
delete; it writes only its run record. Because it deletes nothing, a dry run's blob counts leave out the
blobs that the versions its retention step reports would free. A step that fails is recorded and the run goes on; the run is then
marked failed.

### The claim protocol and its races

Uploads write the object before any metadata references it, a mount links a blob another repository has, and a
publish can reference a blob at any moment, so deciding "unreferenced" in one read and deleting later would race.
The decision is a claim, made in one write transaction by `MetaStore::claim_blob`:

```mermaid
sequenceDiagram
  participant GC as Collector
  participant M as MetaStore
  participant B as Bucket
  GC->>M: unreferenced_blobs(cutoff) (a read)
  GC->>M: claim_blob(d, cutoff)
  Note over M: one transaction: re-check versions, refs, fresh links, referenced_at,<br/>then delete stale links and set claimed_at
  M-->>GC: claimed
  GC->>B: delete blobs/.../d
  GC->>M: delete_claimed_blob(d)
```

While a blob is claimed, `link_blob` and any `publish` naming it fail with a conflict and change nothing. A
claim is never undone, only completed; a run that dies after claiming leaves the blob claimed, and the next run
(any replica) finishes it. Every way a reference can meet a sweep ends with the reference winning or failing
cleanly:

| Interleaving | Outcome |
| --- | --- |
| The link or publish commits before the claim | The claim's re-check sees the reference and refuses. The blob lives. |
| The claim commits first, the link or publish comes before the row is deleted | The link or publish fails with 409. The client retries and uploads again. |
| An uploader writes (or finds) the object, the whole claim completes, then it links | The link succeeds on a fresh row, but `Carrack::link_blob` checks the object after linking, finds it gone, undoes the link, and fails the upload with 409. Once a link has committed, no later claim can take the blob, so a present object stays. |
| A manifest push checks its layers, a sweep collects one, then the push publishes | Formats check a version's content with `touch_blob_links`, which refreshes the links it finds, so they cannot be claimed for a grace period. A layer collected before the check is reported missing (`MANIFEST_BLOB_UNKNOWN`). |
| An index is pushed while retention deletes one of its manifests | `publish` checks in its transaction that every `manifest` ref names a version of the package, and retention deletes only versions nothing references (`delete_version_if_unreferenced`). Whichever commits first wins; the other fails or skips. |
| A tag moves onto a version retention is deleting | The conditional delete re-checks tags in its transaction and skips the version. |

The grace period is what makes the touch protect a push, and it keeps blobs of uploads in flight (layers
pushed before their manifest) from being collected. `CARRACK_GC_GRACE` and `CARRACK_UPLOAD_TTL` below an hour
need `CARRACK_GC_TEST_MODE`: with no grace, pushes running during a sweep fail and are retried
(`scripts/gc-e2e.sh` and the GC tests use it).

The claim, not the lease, is what keeps GC safe: two overlapping runs would claim and delete the same blobs
harmlessly. The lease is a row in `leases` that a run takes for 5 minutes and renews every minute; it keeps
replicas sharing a database from duplicating work and audit events. Leases compare times from each replica's
clock, so replica clocks need to agree to within a few minutes.

### Retention policies

One policy per registry, set with `PUT /orgs/{org}/registries/{registry}/retention` by org administrators:

| Field | Effect |
| --- | --- |
| `keep_latest` | Keeps the newest N versions of each package |
| `max_age` | Keeps versions younger than this |
| `untagged_max_age` | OCI only: deletes untagged manifests older than this, whatever the other rules say |
| `snapshot_keep_latest`, `snapshot_max_age` | Maven only: keep the newest N builds of each snapshot, and builds younger than this. In Maven registries `keep_latest` and `max_age` judge releases only, and snapshots without these rules are kept |
| `packages` | Glob of package names the policy applies to; default all |
| `enabled` | Whether scheduled runs apply it (default true); a manual run applies it either way |

A version is deleted when no configured rule keeps it, so `keep_latest` and `max_age` together delete
versions that are both outside the newest N and older than the age. On top of the rules:

- Anything a tag or dist-tag points at is kept.
- Versions another version of the package needs are *dependents*: the manifests of an index, and referrers
  (signatures, SBOMs) through their subject. The rules judge only the others (roots), so `keep_latest` counts a
  multi-platform image once. Keeping spreads until nothing changes: a kept index keeps its manifests, a kept
  referrer keeps its subject, and a kept subject keeps its referrers. Dependents of deleted versions are deleted.

Each deletion goes through `MetaStore::delete_version_if_unreferenced` with an audit record in the org's chain
(`version.delete`, actor `system`, details naming the registry, the rule, the whole policy, the run, and who
requested it). Referrers and indexes are deleted before what they point at. Retention deletes versions only;
the sweep frees their blobs, in the same run for scheduled and `POST /gc` runs and in the next one after a
registry's `retention/run`.

## Metadata durability

Blobs are written to the bucket before the metadata that references them, so losing metadata never corrupts
blob storage, but it does lose the package index. Three backends trade operational weight for durability:

| Backend | Select with | Durable when | Replicas |
| --- | --- | --- | --- |
| Embedded Turso | default; `CARRACK_DATA_DIR/meta.db` | the data volume survives | one |
| Embedded Turso logged to the bucket | `CARRACK_META_LOG=bucket` (or a storage URL) | each write is acknowledged | one writer, enforced |
| Embedded Turso synced to Turso Cloud | `CARRACK_TURSO_DATABASE_URL` (or `TURSO_DATABASE_URL`) and `CARRACK_TURSO_AUTH_TOKEN` (or `TURSO_AUTH_TOKEN`) | each write is acknowledged | one writer |
| Postgres | `CARRACK_DATABASE_URL=postgres://...` | Postgres commits (its own replication and backups) | many |

Every backend implements the whole `MetaStore` trait and runs one behavioral suite (`crates/meta-tests`):
publish, tag, and cascade semantics, audit chain order and verification (including concurrent appends),
tokens, identity, single-use SSO states and codes, trust policies, folded crate names, byte-order listings,
and the garbage-collection contract with its races (claims against links, publishes, and touches; conditional
deletes against re-tags; lease contention). A new backend adds one `suite!` line.

### Turso Cloud sync

The embedded database becomes a replica of a Turso Cloud database through the `turso` crate's sync engine,
which tracks row changes with CDC and pushes them as logical statements in one remote transaction.

- **Writes.** Every write transaction commits locally, then pushes before it returns, still holding the write
  lock, so the order on the remote is the commit order. A request is acknowledged only after Turso Cloud has
  its change. If the push fails the request fails, but the change stays committed locally (and visible to
  reads on this replica) and goes out with the next successful push. A failed request can therefore have
  taken effect, the same as a timeout against any database; publishes and other writes are idempotent or
  report a conflict when retried.
- **Startup.** With an empty or missing `meta.db` the replica first downloads the remote database
  (`bootstrap_if_empty`), so losing the volume loses nothing that was acknowledged. With an existing file it
  pushes anything a crash left unpushed, then pulls, and refuses to start if Turso Cloud is unreachable.
- **One writer.** Nothing is pulled after startup and nothing fences a second writer. Two Carrack replicas
  pushing to one database would interleave row changes (last write wins per row) and fork audit chains. Run
  exactly one replica per Turso Cloud database (a `Recreate` deployment strategy, not `RollingUpdate`); use
  Postgres for more than one.
- **Cost.** One HTTPS round trip per write transaction. Reads stay local.

The sync engine and its protocol are tested against `tursodb --sync-server` (the CLI's local sync server; CI
downloads the 0.8.4 release), including restoring a replica onto an empty disk and checking that cascaded
deletes reached the remote. Turso Cloud itself has not been exercised from CI (no credentials).

### Postgres

`carrack-meta-postgres` uses sqlx (pool, rustls, runtime queries, no compile-time database) and its own
migrations, applied under an advisory lock so replicas starting together migrate once. Writes run in
transactions at read committed, with locks where Turso relies on its single writer:

- **Audit chains.** `audit_chains` holds each chain's head hash. Appending upserts the chain's row, which
  locks it until commit, reads the head, inserts the event, and moves the head. Appends to one chain from any
  number of replicas take turns; different orgs' chains do not contend. Sequence numbers are drawn while the
  row is locked, so within a chain they follow commit order.
- **Garbage collection.** `claim_blob`, `link_blob`, `touch_blob_links`, and `publish` take a transaction-scoped
  advisory lock per digest (in sorted order, before any row lock), so a claim and a new reference to the same
  blob never interleave. `delete_version_if_unreferenced` locks the version row before checking it; `publish`
  share-locks the versions it reuses or refers to, so a re-tag either waits for the delete (and recreates the
  version) or the delete sees the tag. `acquire_lease` is a single conditional upsert.
- **Ordering.** Names, tags, slugs, and emails use the `"C"` collation so listings and `after` cursors are in
  byte order as on Turso, whatever the database's default collation.

Data does not move between backends: switching starts from an empty index.

### Bucket change log

For self-hosters with nothing but a bucket. Each write transaction's row changes, captured by Turso's change data
capture (CDC) on the writer connection, become one object in the bucket before the write is acknowledged, and
logical snapshots bound the log. It is Carrack's own format, not a file or WAL copy. `CARRACK_META_LOG=bucket` keeps
it under `meta/` in the storage bucket; a storage URL puts it anywhere else. It cannot be combined with Postgres
or Turso Cloud sync, and startup refuses the combination.

```mermaid
flowchart LR
  tx[Write transaction, CDC on] --> commit[COMMIT locally]
  commit --> seg[Encode the captured row changes as segment n]
  seg --> put[PUT log/g/n.seg, create only]
  put -->|created| ack[Acknowledge; drop the shipped CDC rows]
  put -->|exists, not ours| fence[Fenced: refuse writes from now on]
  put -->|error| fail[Fail the request; the rows ship with the next segment]
  ack -.->|every CARRACK_META_LOG_SNAPSHOT_EVERY segments| snap[snap/g/n.snap, then prune]
```

| Key under `meta/` | Contents |
| --- | --- |
| `database` | The id of the database the log holds; a data directory with another id refuses to use the log |
| `log/<generation>/<seq>.seg` | Segment `seq` (from 1): every row change of one write transaction (or several, after a failed PUT), as the row's values after the change or its deletion, plus the schema version. Or a seal, which closes the generation |
| `snap/<generation>/<seq>.snap` | Every logged table's rows, by rowid, and `sqlite_sequence`, as of segment `seq`. Each generation starts with snapshot 0 |

Segments and snapshots are versioned binary (an 8-byte magic, a format version, a trailing SHA-256); a reader
refuses a version it does not know. Records are decoded from CDC's after-images in Rust (Turso's
`bin_record_json_object` cannot format BLOB columns). Cascaded deletes and `REPLACE` conflict deletes appear in
CDC as deletes of their own, so replay runs with foreign keys off. DDL is not replayed from the log: a restore runs
Carrack's migrations up to each segment's schema version.

- **Writes.** `WriteTx::commit` commits, then ships everything in `turso_cdc` as the next segment while still
  holding the write lock, so segment order is commit order. Only after the create-only PUT succeeds does the
  request succeed; the shipped CDC rows and the local `seq` are then updated in one uncaptured transaction. A
  failed PUT fails the request, but the change is committed locally (and visible on this replica) and ships with
  the next segment, the same contract as Turso Cloud sync. A PUT that landed but reported failure is recognized
  by content on the next attempt (the existing segment is a prefix of what is being shipped), not mistaken for
  another writer.
- **Fencing.** Segment numbers are dense and created with `If-None-Match: *` (`PutMode::Create`), so two writers
  cannot both write segment `n`: the loser's request fails, it refuses every write after that, logs the fencing at
  error level, and shuts down gracefully (as on SIGTERM, with 30 s for requests in flight) and exits nonzero, so
  `docker run --restart` or Kubernetes restarts it. A restore seals the old generation by creating the segment
  after its last one, so the writer it replaces is fenced at its next write. A data directory that the log has
  moved past (a newer generation, a later snapshot or segment, a sealed generation) refuses to start and exits
  nonzero, telling the operator to remove its `meta.db` so the next start restores. It does not restore on its
  own: a fenced replica that restored automatically would seal its replacement's generation in turn, and two
  replicas would keep fencing each other instead of one staying down.
- **Snapshots** run in the background every `CARRACK_META_LOG_SNAPSHOT_EVERY` segments (or 64 MiB of segments), and
  once more after a graceful shutdown, so the next restore replays nothing. A
  snapshot takes the write lock only to pin a read transaction at the last shipped segment, then reads, encodes,
  and uploads without blocking writers. It then deletes this generation's covered segments and older snapshots,
  and older generations except each one's last segment, which keeps fencing their writers.
- **Startup.** With an existing `meta.db` Carrack checks that the log holds this database, ships anything a crash
  left between commit and PUT, and refuses to start if the bucket is unreachable. An existing database with an empty
  log becomes the log's first generation. With a missing or empty `meta.db` Carrack restores: the newest
  generation's newest snapshot, then its segments in order until the first missing one (a gap is logged as an
  error, and the segments after it are not applied), into `meta.db.restore`. It then seals that generation,
  writes snapshot 0 of the next one (create only, so two restorers cannot both win), and moves the file into place.
- **Exactness.** The shared suite runs on a bucket-logged store in memory and on S3 (MinIO), and after every case
  restores onto an empty disk and compares every table row for row (rowids, `sqlite_sequence` included) and
  verifies the audit chains. `scripts/meta-log-e2e.sh` deletes the data directory of a carrack that served real
  docker, npm, and cargo clients, restarts it, and checks that the API reports the same state and everything
  pulls, installs, and builds.
- **Cost.** One PUT per write transaction: tens of milliseconds on S3, a few on MinIO or R2 in-region. Reads stay
  local. Snapshots are built in memory, which suits a registry index; very large indexes would want a streamed
  multipart upload.

## Authentication and authorization

Every credential is a row in the `tokens` table, so revocation, expiry, last use, and auditing work the same for
all of them. Every check goes through `Principal::can` and `Principal::is_org_admin`, which formats already call,
so OCI, npm, and cargo accept every kind of credential without knowing which one they got.

| Credential | Looks like | Acts with |
| --- | --- | --- |
| API token | `cky_<id>_<secret>` | Its grants in its org (or the whole instance for instance tokens) |
| User-bound API token | `cky_<id>_<secret>` | Its grants **and** its owner's current permissions in the org |
| User session | `cku_<id>_<secret>` | Its user's current permissions in the org whose SSO issued it, or in every org they belong to when signed in through Carrack Cloud; 12 hours |
| Trusted publishing token | `cky_<id>_<secret>` | A trust policy's grants; 15 minutes by default, at most an hour |
| Protocol session | `cks_…` | Whatever minted it (OCI's bearer handshake); HMAC-signed with a rotating key, 15 minutes |

- **Grants** are a registry glob, a package glob, and actions (`read`, `write`, `delete`, `admin`). `admin` on
  all registries makes an org administrator. Only a SHA-256 of a token's secret is stored. Tokens can expire and
  be limited to CIDR ranges.
- **Users** come from SSO. A user is keyed by their IdP's `(issuer, subject)`, never by email, so a user at one
  IdP cannot claim another's account by sharing an address.
- **Org roles**: `admin` administers the whole org; `member` gets only what their **teams** grant. Teams carry
  grants in the token shape. A team with an `idp_group` follows the IdP's groups claim: each sign-in adds the
  user to the teams of groups they are in and removes them from teams of groups they left. Members an
  administrator adds by hand are never removed by a sign-in.
- **User-bound tokens**: members create tokens bound to themselves; administrators may also create org-owned
  tokens (`"user_bound": false`). A bound token's effective permission is the intersection of its grants and
  its owner's role and team grants, loaded on every request, so it never exceeds its owner and loses access the
  moment they leave a team or the org.
- **Sessions are org-scoped** with per-org SSO: a session acts only in the org whose SSO connection issued it, so
  each org's IdP and domain rules govern access to that org. `GET /api/v1/me` lists all of the user's orgs and
  names the session's org. A session from Carrack Cloud has no org (`session.org` is null) and acts in each org
  the user belongs to with their role and teams there: `Credential::orgs` holds that access per org, loaded from
  the current memberships and team grants on every request, so removing a member or a grant cuts a live session
  off at its next request.
- **Invitations and auto-join domains** are how people join an org besides an administrator adding them. An
  invitation (`email`, `role`, team slugs, seven days) is accepted by a session whose verified email matches and
  whose IdP is trusted for that org: Carrack Cloud, or the org's own SSO connection, never another org's IdP (its
  administrators control what email it asserts). Signing in through an org's connection accepts that org's open
  invitation, even outside its allowed domains. An auto-join domain adds people at a verified email domain with
  the domain's role: every sign-in through Carrack Cloud, or, with per-org SSO, new members signing in through that
  org's connection (the domain's role replaces the default). Accepting is one transaction
  (`MetaStore::accept_invitation`): the membership (a current member keeps their role), the teams that still
  exist, and the invitation's removal.
- Formats accept `Bearer`, `Basic` (the credential as password), or a bare token header (cargo's style), so
  `docker login`, `.npmrc`, and cargo credentials take sessions and user-bound tokens as they take any token.

### SSO

Each org has at most one OIDC connection (issuer, client id and secret, scopes, an optional groups claim,
allowed email domains, and the role new users get). The client secret is sealed with the encryption keyring
(see [Keys and secrets](#keys-and-secrets)), bound to the org id, and never returned. The dashboard and Carrack each run PKCE: the
dashboard proves it started the sign-in it redeems, and Carrack proves the same to the IdP.

```mermaid
sequenceDiagram
  participant B as Browser
  participant D as Dashboard
  participant G as Carrack
  participant I as IdP
  D->>B: redirect to /auth/{org}/login?redirect_uri&state&code_challenge
  B->>G: GET /auth/{org}/login
  G->>G: check redirect_uri against CARRACK_DASHBOARD_ORIGINS, store state, nonce, PKCE verifier
  G->>B: redirect to the IdP (state, nonce, S256 challenge)
  B->>I: sign in
  I->>B: redirect to /auth/callback?code&state
  B->>G: GET /auth/callback
  G->>I: redeem code with client secret and PKCE verifier
  G->>G: verify ID token, provision user, sync teams, issue a 60 s one-time code
  G->>B: redirect to redirect_uri?code&state
  D->>G: POST /auth/token {code, code_verifier}
  G->>D: {token: cku_…, expires_at, user}
```

- ID tokens are verified against the issuer's published keys (signature with asymmetric algorithms only, `iss`,
  `aud`, `exp`, `nbf`, `iat`, and the sign-in's `nonce`, with 60 s of clock skew). The user's email must be
  verified by the IdP and, when the connection lists allowed domains, in one of them.
- Discovery documents and key sets are cached for 15 minutes per issuer. A token signed with an unknown key id
  refetches the key set at once (the IdP rotated keys), then at most every 30 s.
- Sign-in states expire after 10 minutes and codes after 60 seconds; both are stored hashed and are single-use.
  Failures after the redirect URI is known go back to the dashboard as `?error=…&error_description=…&state=…`.
- `carrack-oidc` holds discovery, key caching, verification, and the code flow; the server's `auth` module holds
  the routes and provisioning.

### SAML

An org's SSO connection is OIDC or SAML 2.0, never both: saving one replaces the other in one transaction
(`MetaStore::put_saml_connection`, `put_sso_connection`). A SAML connection holds the IdP's entity id, its
HTTP-Redirect sign-in URL, every signing certificate it lists (so a key rollover keeps working), where its metadata
came from (a URL, fetched through `carrack_outbound` on every save, or an upload), the attribute mapping (email, name,
groups), allowed domains, the default role, and whether IdP-initiated sign-in is accepted. Carrack is the service
provider: its entity id is `{public_url}/auth/{org}/saml/metadata`, which also serves its SP metadata, and its ACS
is `POST {public_url}/auth/{org}/saml/acs`.

```mermaid
sequenceDiagram
  participant B as Browser
  participant D as Dashboard
  participant G as Carrack
  participant I as SAML IdP
  D->>B: redirect to /auth/{org}/login?redirect_uri&state&code_challenge
  B->>G: GET /auth/{org}/login
  G->>G: store the sign-in (AuthnRequest ID, dashboard state, PKCE) under a random RelayState
  G->>B: redirect to the IdP with a deflated AuthnRequest and RelayState
  B->>I: sign in
  I->>B: auto-submitting form
  B->>G: POST /auth/{org}/saml/acs (SAMLResponse, RelayState)
  G->>G: take the sign-in, verify the response, record the assertion ID, provision, 60 s code
  G->>B: redirect to redirect_uri?code&state
  D->>G: POST /auth/token {code, code_verifier}
```

Verification (`carrack_saml::verify_response`) treats the XML as hostile and fails closed:

- **Parsing.** A linear scan runs before roxmltree and refuses nesting deeper than 64, more than 1,024 namespace
  declarations or 8,192 attributes (256 on one element), and any start tag naming an attribute twice: roxmltree
  resolves namespaces in time that grows with the cube of the declarations (a 245 KB response once cost minutes of
  CPU) and accepts a repeated `xmlns`, which is not well-formed and would let canonicalization and the reader
  disagree on an element's namespace. Then roxmltree with DTDs refused, so no entities of any kind, at most 20,000
  nodes and 512 KiB of base64. Verification and metadata parsing run on the blocking pool behind a small semaphore
  (`carrack_core::limits::cpu_bound`), so they never stall the runtime. Comments and processing instructions anywhere in the response are refused: they are not covered
  by exclusive canonicalization, so text split by one (`<NameID>ada@acme.com<!---->.evil.com</NameID>`) could read
  differently than it was signed.
- **Signatures.** Checked only against the connection's certificates (keys in `KeyInfo` are ignored), RSA of 2048
  bits or more or ECDSA P-256, SHA-256/384/512 (SHA-1 is refused), exclusive canonicalization, exactly the
  enveloped-signature and exclusive canonicalization transforms, and exactly one reference, to `#ID` of the element
  holding the signature. Either the Response or the Assertion (or both) must be signed; a present signature that
  fails is never excused by the other one.
- **Signature wrapping.** Every `ID` in the document must be unique, the root must be one `Response` holding exactly
  one `Assertion` as a direct child, and no other `Assertion` or `Response` may appear anywhere (in `Extensions`, in
  `ds:Object`, nested in the forged assertion). The verified element is then used by reference: every value is read
  from that node, never found again by searching the document.
- **Conditions.** `Destination` (required on a signed Response) and the bearer `Recipient` must be the ACS URL, every
  `AudienceRestriction` must include the SP entity id, issuers must be the IdP's entity id, `InResponseTo` must be
  the stored AuthnRequest's ID (and absent for IdP-initiated sign-in), `NotBefore`/`NotOnOrAfter` and
  `SessionNotOnOrAfter` hold with 60 s of skew, and the assertion is at most 10 minutes old. Transient NameIDs are
  refused: they name nobody across sign-ins. Encrypted assertions are not supported.
- **Replay.** The assertion ID is recorded with `MetaStore::record_saml_assertion` until the assertion could no
  longer be accepted; the check and insert are one atomic step, so replicas sharing a database accept it once.
- **Identity.** A user is keyed by `(saml:{org id}:{IdP entity id}, NameID)`, and the replay cache by the same
  issuer: an entity ID is whatever an org's metadata claims, so another org copying it (with its own certificate)
  reaches only users of its own. OIDC identities stay keyed by `(issuer, sub)` across orgs: the issuer's keys come
  from its own discovery document, so no org can mint a token for someone else's `sub`, and two orgs on one issuer
  only ever see the same person. The email comes from the mapped attribute (or common attribute names, then the
  NameID), normalized (`identity::normalize_email`: NFKC, no invisible or control characters, no trailing dot, no
  domain label mixing scripts, IDNA ASCII), and the org's IdP is trusted for it as an OIDC IdP is for
  `email_verified`. Groups sync teams exactly as an OIDC groups claim does.

Every sign-in Carrack starts (OIDC and SAML, and through Carrack Cloud) is bound to the browser that started it
against login CSRF: the pending sign-in is stored under a hash of its `state` or RelayState and a secret in the
`carrack_sign_in` cookie (`SameSite=None; Secure` over https, since the IdP posts the SAML response cross-site;
`Lax` in development), so a response finished in another browser finds nothing. Carrack Cloud binds its GitHub,
Google, company OIDC and SAML sign-ins the same way (`carrack_login`).

IdP-initiated sign-in is off unless the connection opts in. Such a response answers no sign-in started here, so it
cannot be tied to the browser, and has no dashboard PKCE: Carrack sends it to the connection's
`idp_initiated_redirect_uri` (an allowed dashboard origin) with `idp_initiated=true&org=…` and a code that redeems
without a verifier. Since a link could carry someone else's code, the dashboard first asks `POST
/auth/token/inspect` whom it signs in and asks "Continue as X to Y?" before redeeming it; Carrack Cloud likewise
shows "Continue as X?" (bound to the browser) before opening a session from an IdP-initiated response. `POST /api/v1/orgs/{org}/sso/test` starts a test sign-in: the response is verified (and its
assertion consumed) exactly like a real one, then the browser returns to the dashboard with what the IdP asserted
(`sso_test=ok&email&name&name_id&groups`, or `sso_test=error&error_description`), and nobody is signed in.

AuthnRequests are not signed, so IdPs must not require signed requests. **Why not a library:** the Rust SAML crates
either verify signatures through libxmlsec1 and libxml2 (samael), which would put C libraries into the musl static
binary and the distroless image, or are months old with little review behind them, and both match the verified
element back by ID rather than by reference. `carrack-saml` builds on reviewed parts (roxmltree, RustCrypto's `rsa`,
`p256`, `sha2`, `x509-cert`) and implements only the subset SAML IdPs use, with test vectors for each attack and a
response Keycloak signed as an interoperability check.

### SSO enforcement

An org may require that people at its **verified domains** reach it only through its SSO. A domain is verified with
a TXT record at `_carrack-verification.<domain>` holding `carrack-verification=<token>` (`CARRACK_DNS_SERVER` points
lookups at a specific resolver). Several orgs may verify one domain: verification only ever restricts sign-in to the
org that holds it. Enforcement is opt-in (`PUT /api/v1/orgs/{org}/sso/enforcement`), audited
(`sso.enforcement.update`, `sso.domain.*`), needs a verified domain and an SSO connection, and is refused to an
administrator whose own session it would shut out.

Every session records how it signed in (`MetaStore::put_session_sign_in`): the org connection that issued it, or,
for Carrack Cloud sessions, the `sso_domains` the cloud attested. On every request, `Carrack::sso_blocks` checks a
session in each org it would act in: if the org enforces SSO and the user's email is at a verified domain, the
session must come from the org's current connection (self-hosted) or name that domain in `sso_domains` (cloud mode),
or it acts there with no role, as if it were not a member. Sessions with no record (created before this, or whose
record failed to write) count as signed in another way. So turning enforcement on, or replacing the connection, cuts
off other sessions at their next request; turning it off restores them. `/me` marks such memberships
`sso_required`.

User-bound API tokens are held to the same rule, the way GitHub requires personal tokens to be SSO-authorized: a
token created from a session carries a copy of that session's record (a token created by another token, its
record), and an enforcing org refuses a token whose record would not satisfy it with a 403 that names the org and
says how to authorize the token. That covers tokens created before enforcement was on and tokens without a record.
The way back in is `POST /api/v1/orgs/{org}/tokens/{id}/sso` (audited as `token.sso_authorize`): only the token's
owner, from a sign-in session that came through the org's SSO, whose record the token then takes. Token listings
mark tokens that need it (`needs_sso_authorization`), and the dashboard's Tokens page offers Authorize. Tokens owned
by the org and trusted-publishing tokens are not affected.

### Sign-in rules and cloud sessions

On a cloud-mode server, an org's sign-in rules (`OrgSecurity`: `require_two_factor`, `allowed_methods`) hold Carrack
Cloud sessions to how they signed in to the cloud. The cloud's ID token says so in `amr` (`github`, `google`,
`email`, or `sso` for company SSO, then `mfa` with `otp` or `hwk` once a second factor passed), and the server keeps
it in the session's `SignIn` record next to `sso_domains`. On every request, `Carrack::security_blocks` checks the
record against each org's rules, like SSO enforcement: a session that fails them acts in that org with no role, and
`/me` marks the membership `blocked` (`two_factor_required` is checked after `sign_in_method`). A session with no
record passes neither rule. Per-org SSO sessions answer to the org's IdP and API tokens are not sign-ins, so neither
is held to them, and self-hosted servers refuse to save rules.

The ID token also carries `sid`, the cloud session, which the record keeps. A server asks the cloud whether it is still
signed in (`POST /v1/servers/sessions`, authenticated with the server's `private_key_jwt` assertion or the hosted
server's secret) through `CloudSessions`, caching each answer for a minute; once the cloud says no, the server revokes
its session (`token.revoke`, reason `cloud.session.ended`). The cloud answers `active` only for sessions that
redeemed a code for that server's client, so a server learns nothing about other sessions. When the cloud cannot be
reached, sessions are kept: an outage at the cloud does not sign everyone out of every server.

### Avatars

People, orgs, and teams get generated avatars ([blobatar](https://github.com/Alain00/blobatar)), drawn in the
browser from a seed: nothing is stored, uploaded, or fetched from a third party. Orgs and teams are seeded by their
id. Every user the API returns (users, members, team members, instance administrators, `GET /api/v1/me`) carries
`avatar_seed`, and audit events carry `actor_avatar_seed` for user actors. For someone with a Carrack Cloud identity
the seed is `carrack_core::identity::avatar_seed` of their cloud subject, a SHA-256 digest that never reveals the
subject; the cloud's own pages draw the same seed, so one person has one face on the cloud and every server linked
to it. Everyone else is seeded by their user id.

### User lifecycle

Org administrators suspend, reactivate, and remove members; instance administrators suspend, reactivate, and delete
accounts on the whole server (`/api/v1/users`). Every change takes effect at the caller's next request, because
credentials are loaded from the metadata store on every request and never cached:

| Action | Access | Credentials bound to the user | Audit (and webhooks) |
| --- | --- | --- | --- |
| Suspend a member | None in that org; role, teams, and SCIM record are kept | Their API tokens and sessions **in that org** are revoked | `member.suspend`, one `token.revoke` per token |
| Reactivate a member | Role and teams back | Revoked tokens stay revoked | `member.reactivate` |
| Remove a member | Membership, teams, and SCIM record deleted | Revoked in that org | `member.remove`, `token.revoke` |
| Suspend an account | Refused everywhere, sign-in included | Every API token and session they hold is revoked | `user.suspend` (instance chain), `token.revoke` in each token's org |
| Delete an account | Memberships, teams, identities deleted | Revoked | `user.delete`, `member.remove` in each org, `token.revoke` |

- **What is revoked.** Only credentials bound to the user (`tokens.user_id`): their personal (user-bound) API tokens
  and their sign-in sessions. A server-wide session from Carrack Cloud is kept when one membership is suspended (it
  simply has no access to that org any more) and revoked when the account is. Protocol sessions (`cks_`) point at
  the credential that minted them, so they die with it. Org-owned tokens (`"user_bound": false`) the person
  created, trust policies they created, and the short-lived tokens trusted publishing mints for those policies keep
  working: they belong to the org, not the person. Revocation happens in the same transaction as the suspension
  (`MetaStore::set_member_suspended`, `set_user_suspended`, `delete_user`, `remove_membership`), with each
  `token.revoke` event carrying the cause as `details.reason` and the administrator (or SCIM token) as the actor.
- **Reactivation** restores the membership, not the tokens: the person signs in again and creates new ones.
- **Sign-in** refuses a suspended account (`access_denied`, "this account is suspended"), and per-org SSO refuses a
  member suspended in that org. `Carrack::user_access` treats a suspended membership as no role, and a suspended
  user as unauthenticated.
- An administrator cannot suspend themselves.

### SCIM

Each org can be provisioned by its identity provider over SCIM 2.0 (RFC 7643, RFC 7644) at `/scim/v2/{org}`:
`Users` are members, `Groups` are teams, plus `ServiceProviderConfig`, `ResourceTypes`, and `Schemas`. Bulk,
sorting, ETags, and `/Me` are not supported (`/Bulk` is a 404).

- **Token.** An org administrator creates the bearer token (`POST /api/v1/orgs/{org}/scim/token`, shown once); it is
  a `TokenKind::Scim` row in `tokens`, hashed like every credential, refused everywhere but its org's SCIM endpoint,
  and not listed with the org's tokens. Creating another revokes the previous one (`token.revoke`, reason
  `scim.rotate`); `DELETE .../scim/token` turns provisioning off. `GET /api/v1/orgs/{org}/scim` gives the endpoint
  URL, the token's creation and last use, and the newest change a SCIM token made (from the audit log). Events SCIM
  causes name the token as the actor (`kind: token`, name `SCIM`) and carry `details.source: "scim"`.
- **Users.** A member's SCIM record (`scim_users`) keeps what the client sent: `userName` (unique in the org,
  ignoring case), `externalId`, and the rest of the resource (name, emails, title, phone numbers, the enterprise
  extension's department, manager, employee number, and so on), minus `password`, which is never stored. `active`
  is the membership's suspension, so deactivating a user in the IdP suspends them here at once (above). `groups` is
  read-only. Members added another way appear too, with their email as `userName`. DELETE removes the member.
- **Creating a user** adds an existing person when their email is already known through an issuer the org trusts
  (`scim::trusted_issuers`: the org's own SSO issuer or SAML IdP entity ID, or Carrack Cloud in cloud mode). Otherwise it provisions a
  *pending* user with no identity, shown as Pending in the dashboard. A pending user belongs to the org that
  provisioned it and to no other: another org's SCIM provisioning the same email gets its own pending user, an
  administrator cannot add another org's pending user to their org (409 until the person signs in), and only the
  owning org's SCIM changes its email and name (which follow SCIM until the person signs in). So no org can change
  an email another org's pending membership waits on.
- **Claiming.** A sign-in with a verified email claims the pending users it may (`provision::pending`, the one
  place SSO enforcement gates: an enforcing org's pending users at its verified domains are claimed only through
  its SSO, `Carrack::sso_shuts_out`): through an org's own connection only that org's, since its IdP asserts email
  for that org alone; through Carrack Cloud (trusted to assert email for every org, as for invitations) every
  org's. A first sign-in becomes the oldest of them (`user.link`, in that org's chain), so that member keeps their
  user id; every other is merged into the person (`MetaStore::merge_pending_user`, one transaction, `user.claim`
  in the provisioning org's chain): each membership moves with its role, suspension, team memberships, and SCIM
  record, and where the person is already a member they keep their role and take the suspension. Later sign-ins
  claim pending users provisioned since. Each SCIM record has its own `id`, the resource id the org's client was
  given (the pending user's id), which survives the merge, so every client keeps addressing the member, and group
  members, by the id it knows. An identity from another org's IdP never claims a pending user or is linked by
  email, since that org's administrators control what email it asserts.
- **Groups.** POST creates a team with no grants (an administrator grants it access), its slug made from
  `displayName` (unique in the org, ignoring case: a clash is a 409). Members are added with the `scim` team
  source, which sign-ins never remove; replacing a group's members (PUT with members, PATCH `replace`) makes the
  team hold exactly those. `externalId` is kept in `scim_groups`.
- **Filters** parse the whole grammar (`eq ne co sw ew gt ge lt le pr`, `and or not`, parentheses, value paths
  like `emails[type eq "work"]`, URN-qualified attributes). Top-level `userName`, `externalId`, and `id` equality
  is looked up in the store (`MetaStore::scim_members`); everything else is evaluated against each resource.
  Strings compare ignoring case except `id`, `externalId`, and member ids. Lists page with `startIndex` and
  `count` (default 100, at most 200) and honor `attributes` and `excludedAttributes`.
- **PATCH** is applied to the resource's JSON, then validated like a PUT, so both write paths check the same rules.
  It takes what Okta and Entra ID send: op names in any case, `replace` without a path (including dotted and
  URN-qualified keys), `"active": "False"` as a string, `add`/`replace` of `emails[type eq "work"].value` on a
  user without one (which creates it), `remove` of `members[value eq "…"]` or of `members` with a value list.
  Replacing a complex attribute merges its sub-attributes (RFC 7644 3.5.2.3). The payloads are fixtures in
  `crates/server/tests/fixtures/scim`.
- **Errors** are SCIM's (`urn:ietf:params:scim:api:messages:2.0:Error`, `status` as a string): 401 with
  `WWW-Authenticate: Bearer` for a missing or wrong token (including another org's), 404 for unknown resources, 409
  `uniqueness`, and 400 with `invalidFilter`, `invalidSyntax` (no JSON, a missing schema), `invalidValue`,
  `invalidPath`, `noTarget`, or `mutability`. Requests and responses are `application/scim+json` (plain JSON is
  accepted).
- **Cloud mode.** IdPs use Carrack Cloud's endpoint, `{cloud}/scim/v2/{server client id}/{org}`, which is what
  `GET .../scim` reports. The cloud relays each request unchanged to that server's `/scim/v2/{org}` (tenant
  servers through the outbound policy) and the answer back, so the server checks the token and applies the change
  before the IdP hears back; resource locations name the cloud URL. The cloud keeps no SCIM state and creates no
  accounts: a provisioned person gets a cloud account at their own first sign-in, under the cloud's normal sign-up
  rules, which then claims every org's pending server user for their email.

### Trusted publishing

A **trust policy** says which CI workloads may publish: an issuer, an audience (the public URL unless set), and
claim globs that must all match (for GitHub Actions, `repository`, `ref`, `workflow_ref`, `environment`; for
GitLab, `project_path`, `ref`). A policy must pin whose workloads it trusts, since a shared CI provider signs tokens for
everyone:

- GitHub Actions (`https://token.actions.githubusercontent.com`, and enterprise issuers under it): one of
  `repository_owner_id`, `repository_id`, `repository_owner`, `repository`, `job_workflow_ref`, or `sub`, with
  the owner literal (nothing like `*/*` or `repo:*`). Prefer the numeric ids: names can be re-registered after a
  rename.
- GitLab (`https://gitlab.com`): one of `namespace_id`, `project_id`, `namespace_path`, `project_path`, or `sub`
  (`project_path:…`), with the top-level namespace literal. Prefer the ids.
- Any other issuer: `sub`, with a pattern that has literal text.

`POST /auth/oidc/exchange {org, token}` reads the token's `iss` only to pick that org's policies for the issuer,
verifies the token against the issuer's keys and each policy's audience, and mints a short-lived token with the
first matching policy's grants. The audit event names the workload (subject and issuer) and the claims matched.

### Audit actors

Events done with a session or a user-bound token name the user (`kind: user`, the user id and email) and the
credential they used; trusted publishing exchanges name the workload (`kind: workload`). Logins, logouts,
provisioning, membership and team changes (including IdP syncs), SSO configuration, trust policies, and token
exchanges are all audited.

## Carrack Cloud

`carrack-cloud` is the control plane for the hosted service and for self-hosted servers linked to it. Identity lives
there; authorization stays on each registry server, so the same server code runs in every deployment shape:

| Shape | Registry server | Sign-in |
| --- | --- | --- |
| Hosted | Carrack-run, many orgs, `CARRACK_CLOUD_PRIMARY` with static client credentials | Carrack Cloud |
| Linked self-hosted | The customer's, registered with a tenant's registration token | Carrack Cloud |
| Full self-hosted | The customer's, no cloud | Per-org SSO (above) |

```mermaid
sequenceDiagram
  participant B as Browser
  participant D as Dashboard
  participant G as Registry server
  participant C as Carrack Cloud
  participant U as GitHub / Google / company IdP
  D->>B: redirect to G /auth/login (state, PKCE)
  B->>G: GET /auth/login
  G->>B: redirect to C /oauth/authorize (state, nonce, PKCE)
  B->>C: GET /oauth/authorize
  C->>B: no cloud session: /login
  B->>U: sign in (or follow an email link)
  U->>C: callback; C verifies, links the account, sets its session cookie
  C->>B: redirect to G /auth/callback?code
  B->>G: GET /auth/callback
  G->>C: redeem code (client secret, PKCE), verify ID token against C's keys
  G->>G: user by (cloud issuer, sub); auto-join domains; one-time code
  G->>B: redirect to the dashboard; D redeems the code for a cku_ session
```

### Accounts and sign-in

People sign in with GitHub (the account's verified primary email), Google (an ID token with `email_verified`), an
email link (single use, 15 minutes, behind a button so mail scanners do not spend it; at most 5 per address per
15 minutes and 20 per client address per hour, counted in Postgres under advisory locks, with the same "check your
email" page whether or not a link went out), or their company's OIDC
provider. Each upstream account is an identity keyed by provider and subject; an identity seen for the first time
joins the account with the same verified email, or creates one. Upstream IdPs are reached through
`carrack_outbound` and verified with `carrack-oidc` (discovery, key rotation, PKCE, nonce), as on the servers. The
cloud's own pages (`/login`) are server-rendered in the dashboard's theme; a browser session is an HttpOnly,
`SameSite=Lax` cookie (`ccs_…`, seven days), and cookie-authenticated writes must come from the cloud's origin.

**Company SSO.** A company connects its IdP (`PUT /v1/companies/{id}/sso`), over OIDC or SAML 2.0 (the cloud is
then the service provider, one per company: entity id `{cloud}/login/saml/{company}/metadata`, ACS
`{cloud}/login/saml/{company}/acs`, verified with `carrack-saml` as on the servers and with assertion IDs recorded in
Postgres), and proves each email domain with a TXT record at `_carrack-verification.<domain>`. A verified domain
belongs to one company. People at it choose "Continue with company SSO", and the cloud accepts from that IdP only
emails at the company's verified domains, so a company cannot sign in someone else's address. ID tokens name the
companies a session signed in through (`companies`) and, when one of them verified the user's email domain, that
domain (`sso_domains`), which servers enforcing SSO for the domain accept.

**Company setup** happens on a cloud-mode org's SSO page in the hosted dashboard, which calls the cloud with the
owner's `ckc_` token: SP values to copy, IdP metadata by URL or upload, domains (`PUT|DELETE
/v1/companies/{id}/domains/{domain}`), and a SAML test sign-in (`POST /v1/companies/{id}/sso/test
{redirect_uri}`, a dashboard page): the response is verified like a real one and the browser returns with
`sso_test=ok` and the mapped `email`, `name`, and `name_id`, or `sso_test=error`, and nobody is signed in.

**Company enforcement.** With `PUT /v1/companies/{id}/enforcement {enforced: true}` (audited, and refused to an owner
it would lock out), the company's SSO is the only way into Carrack Cloud for addresses at its verified domains: email
links are refused before one is sent (the page offers company SSO instead), GitHub and Google sign-ins are refused for
such an address or for an account it already belongs to, and browser sessions and `ckc_` tokens from any other
sign-in stop working. Servers then only ever see company-SSO sessions for those people.

### OpenID Connect provider

Discovery, `/oauth/jwks`, `/oauth/authorize` (authorization code; PKCE S256 required for the public dashboard
client), `/oauth/token`, `/oauth/userinfo`, and `/oauth/revoke`. Clients are first-party, so signing in is the
consent. ID tokens are RS256 for ten minutes with `sub` (the cloud user id), `email`, `email_verified`, `name`,
`picture`, and `companies`. Signing keys are sealed with the encryption key; a new one takes over every
`CARRACK_CLOUD_KEY_ROTATION` (or on `Cloud::rotate_signing_key`) and replaced keys stay published for a day.
Access tokens are `ckc_` rows: the dashboard's (scope `cloud`, 12 hours) reach the `/v1` API; others only
`userinfo`. Codes live 60 seconds and are single-use.

### Tenants and registration

A tenant maps a slug to a linked server. Its owner gets a registration token (`ckr_`, 24 hours, single use,
rotatable). The server posts it with its public URL and a public key set to `/v1/servers/register`; before answering, the cloud calls
`GET {public_url}/cloud/challenge?nonce=…` and requires `HMAC-SHA256(token, nonce)`, which only the token's holder
can compute, so a tenant cannot claim a URL it does not serve. The callback goes through `carrack_outbound`, so it
cannot reach the cloud's private network or metadata addresses. The server then gets an OIDC client (redirect URI
`{public_url}/auth/callback`) that authenticates with `private_key_jwt` (RFC 7523): the cloud keeps the public key
set, the server keeps its ES256 private key sealed with its keyring, and each token request carries an assertion
signed with it (`iss` and `sub` the client id, `aud` the token endpoint or issuer, `exp` at most five minutes away,
and a `jti` the cloud records so the assertion is accepted once). The server adds the tenant's dashboard origin to
its CORS and redirect allowlist. `POST /v1/servers/keys` replaces a server's key set, authenticated by an assertion
from its current key; a server registered with a client secret before keys rolls to a key on its next start, which
retires the secret. Registering again with a rotated token moves the tenant and makes a new key. `GET /v1/tenants/{slug}` is the public lookup of active tenants (cached 60 seconds).

### The server in cloud mode

`CARRACK_CLOUD_URL` with a registration token (linked) or `CARRACK_CLOUD_PRIMARY` and client credentials (hosted).
Registration runs after the listener is bound, retrying with backoff up to five minutes; a stored registration
for the same cloud, token, and public URL is reused on restart. Every org signs in through the cloud with the
phase 3 endpoints (`/auth/{org}/login` or the org-independent `/auth/login`), sessions have no org, and per-org
SSO connections are refused. The cloud is configured by the operator, so the server reaches it whatever its
address. On the hosted server, any person signed in through the cloud may create an org and administers it
(`MetaStore::create_org_with_admin` writes the org and its admin in one transaction).

### Audit

Cloud mutations (accounts and identities, sign-ins and sign-outs, tokens, tenants and registrations, companies,
domain verification, key rotation) are recorded in the same transaction in one hash chain, hashed exactly like a
server's chains (`carrack_core::audit`); `Cloud::verify_audit` recomputes it.

## Audit log

Every mutation records an event in the same transaction as the change. Events form a hash chain per org: each
hash covers the event (keys canonically sorted) and the previous hash, so editing or removing an event breaks
the chain. `GET /api/v1/orgs/{org}/audit/verify` recomputes it. Instance events (creating orgs) form their own
chain, readable by instance administrators at `/api/v1/audit`.

### Audit export

For SIEMs, the server streams every chain (each org's, and the instance's) to one or two sinks:

- **The bucket** (`CARRACK_AUDIT_EXPORT_BUCKET=true`): JSON lines, one event per line, in objects
  `audit/<org id or instance>/<date>/<first seq>-<last seq>.jsonl` (sequence numbers padded to 20 digits so names
  sort). An object is written once, create-only, when it holds `CARRACK_AUDIT_EXPORT_ROLL_EVENTS` events, reaches an
  event of a later date, or its oldest event has waited `CARRACK_AUDIT_EXPORT_ROLL_AFTER`. Its date is its first
  event's.
- **An HTTP endpoint** (`CARRACK_AUDIT_EXPORT_URL`): batches of up to 500 events, in order, as `jsonl`
  (`application/x-ndjson`, `Authorization: Bearer`), `splunk` (HEC events with `time`, `source`, `sourcetype`
  `carrack:audit`, and the record as `event`; `Authorization: Splunk`), or `datadog` (a JSON array of logs with
  `ddsource` and `service` `carrack` and the record's fields; `DD-API-KEY`). `CARRACK_AUDIT_EXPORT_TOKEN` is the
  credential, and it reloads. The endpoint is the operator's, so it is reached whatever its address.

Every record is the stored event: `seq`, `id`, `at`, `org_id`, `actor`, `action`, `target`, `details`, `ip`,
`user_agent`, `prev_hash`, and `hash`, so a SIEM can recompute the chain.

```mermaid
sequenceDiagram
  participant E as Exporter (lease holder)
  participant M as MetaStore
  participant S as Bucket or endpoint
  E->>M: audit_export_cursors(sink)
  E->>M: list_audit(chain, after cursor.seq, ascending)
  E->>E: first event's prev_hash = cursor.hash, or stop
  E->>S: PUT object (create only) or POST batch
  E->>M: advance_audit_export_cursor(from cursor.seq, to last event)
```

- **Never skipped or reordered.** Each sink keeps a cursor per chain in the metadata store (`audit_export_cursors`:
  the last delivered event's sequence number and hash). Within a chain, sequence numbers follow commit order (see
  [Postgres](#postgres); Turso has one writer), so reading after the cursor misses nothing. The first event read
  must link to the cursor's hash; if it does not, that chain's export stops with an error instead of jumping ahead.
  The cursor moves only after the delivery succeeded, with a compare-and-swap.
- **Restarts.** A restart resumes from the cursors. A crash between writing an object and moving the cursor leaves
  an object the cursor does not know: the next pass finds the object that starts at the next event and takes it as
  written. A crash after an HTTP batch and before the cursor sends that batch again (at least once). HTTP cursors are
  keyed by the endpoint's URL (without query or credentials), so a new endpoint receives every chain from genesis.
- **One exporter.** Replicas export under the `audit-export` lease (30 s, renewed every pass), released on a graceful
  shutdown. A failing chain or sink is logged and retried on the next pass (every 1 to 5 seconds); the others go on.
- **Verifying.** `carrack audit verify-export <dir>` takes a copy of the bucket (or its `audit/` directory, or one
  chain's) and, chain by chain, checks that each object holds the events its name says, dated as its directory, in
  order, with no overlap, and recomputes every hash from genesis, linking objects in sequence. It prints each chain's
  head: compare it with the newest event the API returns to know nothing is missing at the end.

## Webhooks

Org administrators subscribe endpoints to events with `/api/v1/orgs/{org}/webhooks`: a URL, event types, an
optional glob over `<registry>/<package>` that package events must match, and an enabled flag.

| Events | From |
| --- | --- |
| `version.publish`, `version.delete`, `version.yank`, `version.unyank` | Publishes (OCI pushes with their tag in `data.tag`), deletes (API, npm unpublish, retention), cargo yanks |
| `tag.set`, `tag.delete`, `package.delete` | npm dist-tags, OCI tag deletes, package deletes |
| `token.create`, `token.revoke`, `token.exchange` | API tokens and trusted publishing exchanges |
| `member.add`, `member.update`, `member.remove`, `member.suspend`, `member.reactivate` | Membership changes, including sign-ins and SCIM |
| `sso.update`, `sso.delete` | The org's SSO connection |

A subscription names event types or a prefix ending in `*` (`token.*`; `*` for all). The filter narrows only
package events; token, member, and SSO events have no package.

**Enqueued with the change.** Events are the audit log's: when a store appends an audit event whose action is an
event type, it enqueues, in the same transaction, a delivery for each enabled webhook of the org that wants it
(`Webhook::wants`). Every mutation already records its audit event through `MetaStore`, so no caller can change
something and forget its webhooks, and a rolled-back change sends nothing. The delivery's body is fixed then:

```json
{"id": "<audit event id>", "type": "version.publish", "created_at": "...", "org": "acme",
 "actor": {"kind": "token", "id": "...", "name": "ci"}, "target": "acme/js/left-pad@1.0.0",
 "registry": "js", "package": "left-pad", "version": "1.0.0", "data": {"tags": ["latest"], "size": 1234}}
```

`registry`, `package`, `version`, and `tag` are read from the target for package events; `data` is the audit
event's details.

**Delivery.** Every replica runs a worker that claims up to 32 due deliveries at a time
(`MetaStore::claim_webhook_deliveries`) and posts them through `carrack_outbound` (no redirects; the same address
rules as other user-configured URLs, checked again on save). A claim is a committed lease on the row (the request
timeout twice, plus 30 s); on Postgres the claim's select takes rows `FOR UPDATE SKIP LOCKED`, so replicas claiming
at once take different rows, and the lease keeps them apart after it commits. Recording the attempt
(`record_webhook_attempt`) checks the claim still holds. So each delivery is sent by one replica at a time, and at
least once: a replica that dies after sending lets the claim expire and another sends it again. Receivers drop
duplicates by `Carrack-Event-Id`.

| Header | Value |
| --- | --- |
| `Carrack-Event` | The event type (`ping` for a test) |
| `Carrack-Event-Id` | The audit event's id: the same for every retry and redelivery |
| `Carrack-Delivery` | The delivery's id |
| `Carrack-Signature` | `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`, keyed with the secret (the whole `ckw_…` string) |

- **Retries.** A response other than 2xx, a timeout (`CARRACK_WEBHOOK_TIMEOUT`, 10 s), or a refused address is a
  failure. The next attempt waits `CARRACK_WEBHOOK_FIRST_RETRY` (10 s), doubling up to an hour, give or take 10%,
  until `CARRACK_WEBHOOK_RETRY_FOR` (24 h) after the delivery was enqueued; then it is failed. Pings are not retried.
- **Auto-disable.** Each webhook counts consecutive failed attempts across its deliveries. When the streak reaches
  `CARRACK_WEBHOOK_DISABLE_AFTER_FAILURES` (30) and has lasted `CARRACK_WEBHOOK_DISABLE_AFTER` (24 h), the worker
  disables it (`disabled_reason: failing`) in the transaction that records the attempt, with a `webhook.disable`
  audit event (actor `system`). Disabled webhooks get no new deliveries and their pending ones wait; enabling clears
  the streak and resumes those still inside their retry window. A success ends a streak.
- **Secrets.** A secret is `ckw_` and 40 random characters, shown once in the create or rotate answer and stored
  sealed with the encryption keyring (bound to the webhook id), so webhooks need a keyring. Rotating keeps the old
  secret signing for `previous_valid_for` (default 24 h, `0s` for none): requests carry a `v1` for each.
  `carrack keys rotate` re-seals both.
- **The log** (`GET .../deliveries`) keeps each webhook's newest 100 attempts with status, latency, the start of the
  response (1 KiB), or the error. A finished delivery leaves with its last logged attempt. `POST
  .../deliveries/{id}/redeliver` makes a delivery pending again with a fresh retry window (audited); `POST .../ping`
  sends a `ping` now, even to a disabled webhook, and answers with the attempt.

On a bucket-logged store every claim and attempt is a write, so one PUT each; an idle worker only reads.

## OCI mapping

A repository `<org>/<registry>/<name>` is package `<name>` in an `oci` registry. Manifests are versions
keyed by digest and stored as blobs; tags are tags; layers are blobs linked to the package. Cross-repository
mounts link an existing blob without copying it. `/v2/token` implements the Docker bearer handshake.

## Signed images

An OCI registry may have a **signature policy** (`PUT /orgs/{org}/registries/{registry}/signature-policy`, org
administrators; none by default): manifests in the repositories it covers are served only when a trusted cosign
signature covers them.

| Field | Meaning |
| --- | --- |
| `mode` | `enforce` refuses manifests without a trusted signature; `audit` serves them and records the violation |
| `repositories` | Glob of repository (package) names the policy covers; default all |
| `keys` | `{name, pem}` public keys (`cosign.pub`: ECDSA P-256/P-384, RSA, Ed25519); several for rollover |
| `identities` | Keyless signers: `{issuer, subject}` or `{issuer, subject_regex}` (the whole subject must match) |
| `trusted_root` | A Sigstore `trusted_root.json` for this policy's keyless signatures, replacing the server's |
| `revision`, `updated_at` | Set by the server on every save |

**What counts as a signature.** Carrack finds a manifest's signatures where cosign stores them in the same
repository: referrers (OCI 1.1 `subject`) holding a Sigstore bundle (cosign v3's default: a DSSE in-toto statement
with predicate `https://sigstore.dev/cosign/sign/v1` naming the digest, or a message signature over it) or cosign's
simple-signing layers, and the legacy `sha256-<hex>.sig` tag. Attestations and SBOMs are not signatures. A signature
is trusted when:

- **a key** of the policy verifies it (no transparency log is required: the key is the trust), or
- **its Fulcio certificate** names a trusted identity (the issuer extension and a subject alternative name), chains to
  a certificate authority of the trusted root valid at the signing time, has the code-signing usage and the
  digital-signature key usage, is not itself a CA, and has no critical extension Carrack does not know; the
  signature is in a transparency log the root names, proven by a signed entry timestamp (SET) or by an RFC 6962
  inclusion proof with the log's signed checkpoint, and the entry's body (`hashedrekord` or `dsse`, Rekor v1 or
  v2) records this signature by this certificate over this content; and the signing time comes from a verified SET
  or an RFC 3161 timestamp from a timestamp authority of the root (Rekor v2 entries carry no SET).

A simple-signing payload that names a `docker-reference` must name this repository (its path in Carrack, or for a
pull-through cache its path upstream; the registry host is ignored), so a signature made for one repository does not
admit the same digest in another. An image index's signature covers the manifests it lists, so `cosign sign` of a
multi-platform image (which signs the index) lets docker pull the platform manifest. Key signatures need no
transparency log or timestamp, so removing the key from the policy is how they are revoked.

Not checked yet: certificate transparency SCTs embedded in Fulcio certificates; the `signingCertificate` and
`content-type` signed attributes of RFC 3161 timestamps (the TSA's chain, timeStamping usage, message digest, and
imprint are checked); and Notation signatures.

**Trust roots, and no network.** Verification runs on what the signature carries: Carrack never calls Rekor, Fulcio,
or a timestamp authority. Keyless identities are checked against Sigstore's public-good `trusted_root.json`, built
into the binary; `CARRACK_SIGNATURE_TRUSTED_ROOT` replaces it with a file (a private Sigstore deployment's, from
`cosign trusted-root create`, or a newer public-good root fetched from Sigstore's TUF repository), and a policy's
`trusted_root` replaces it for that registry. So air-gapped servers verify like any other.

**Verdicts are cached.** Checking a manifest reads its signatures from the bucket and verifies them; the result is a
verdict (`signed`, `unsigned`, `invalid`, or `exempt`) in `signature_verdicts`, keyed by package and digest and
stamped with the policy revision. A pull reads the policy and the verdict (two indexed reads) and verifies only when
the verdict is missing or from another revision.

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Carrack
  participant M as MetaStore
  participant B as Bucket
  C->>G: GET manifest
  G->>M: signature_policy(registry)
  G->>M: signature_verdict(package, digest)
  alt cached for this revision
    M-->>G: verdict
  else missing or stale
    G->>M: referrers, .sig tag, indexes listing it
    G->>B: signature manifests and layers
    G->>G: verify offline
    G->>M: put_signature_verdict
  end
  G-->>C: manifest, or 403 DENIED
```

- **Invalidation.** Saving or deleting a policy drops the registry's verdicts (and the new revision would miss them
  anyway). Pushing a referrer or a `sha256-<hex>.sig|.att|.sbom` tag drops the package's verdicts and verifies the
  subject at once, so the first pull after `cosign sign` is as cheap as later ones; deleting a manifest or tag, or a
  version through the API, drops them too, and deleting a version deletes its own verdict.
- **What is refused.** Manifest `GET`s, by tag or digest, and a `GET` of a manifest's digest on the blob route. `HEAD`
  stays open so clients can resolve tags to digests; layers, tag listings, and referrers are served as before. A
  daemon that already holds a manifest (docker keeps what it pulled) does not fetch it again, so a policy decides new
  pulls, not copies clients already have.
- **Signatures stay pullable** so clients can verify them: a manifest is `exempt` only when every layer is exactly a
  simple-signing payload, a DSSE envelope, or a Sigstore bundle (no larger than 1 MiB) that parses as one, and either
  it is an OCI 1.1 referrer with the empty config, a signature or attestation `artifactType`, and a `subject` that is
  a manifest of the repository, or it is cosign's legacy `.sig`/`.att` layout, with cosign's placeholder image config
  (no OS, architecture, or settings) and documents naming a manifest of the repository. A `subject` alone, a layer
  type that merely starts like one of those, an image config that could run, an index, and plain SBOM artifacts are
  never exempt, so a pusher cannot pass off a runnable or extractable payload as a signature.
- **Pushers.** Under `enforce`, a caller that may push to the repository can `GET` an unsigned manifest *by digest*,
  because `cosign sign` fetches what it signs that way (sign with `cosign sign <image>@<digest>`); each such pull is an
  audit event, `signature.bypass`. Pulls by tag are held to the policy whoever makes them, so a read-write deploy token
  pulling `:latest` is refused like a read-only one.
- **Refusals** are `403` with the OCI error `DENIED` and a message naming the manifest, the policy's registry, and
  the mode (`acme/apps/api@sha256:… is not signed: the signature policy of acme/apps (enforce mode) requires …`, or
  `has no signature … trusts: <why the nearest signature failed>`). Each refused (`signature.deny`), bypassed
  (`signature.bypass`), or, in audit mode, violating (`signature.violation`) pull is an audit event naming the
  verdict, at most once a minute per caller, manifest, and revision so retrying clients do not flood the chain. The
  memory behind that limit holds at most 10 000 entries per replica; past that the older half is forgotten.
- **Bounded reads.** Signature layers are read only up to 1 MiB, refused by the size the store reports before any
  read and cut off at the limit whatever the store sends; the descriptor's declared size is never trusted. A
  pull-through cache reads upstream manifests, referrers indexes, and signature layers the same way: by
  `Content-Length` first, then streaming, giving up as soon as the limit (4 MiB, or 1 MiB for layers) is passed.
- **Rolling out.** Start in `audit`; `GET .../signature-policy/violations` lists the manifests checked under the
  current revision that would be refused, and version listings carry each version's `signature` (`status`,
  `violating`, `mode`, and the verdict's details: which signature and key or identity matched, or why none did).
  Listings verify up to 50 versions that have no verdict yet. Then switch to `enforce`.
- **Rotating keys.** Add the new key next to the old, sign with the new one, then remove the old: images only the
  old key signed are refused from that save until they are signed again.
- **Pull-through caches** apply their own registry's policy to what they cache. Checking a cached manifest first
  fetches its signatures from the upstream (its referrers, through the referrers API or the `sha256-<hex>` referrers
  tag, and the `.sig` tag) and caches them like any manifest, so clients pulling through the cache can verify them
  too. A verdict short of `signed` is checked again once it is older than the registry's TTL, so an image signed
  upstream later becomes pullable. A cached index refers only to platform manifests cached before it, so for caches
  the 20 newest cached indexes are also read for one listing the manifest.

## npm mapping

A registry is mounted at `/npm/<org>/<registry>/`, so `.npmrc` holds `registry=https://host/npm/acme/js/` (or
`@acme:registry=…`) and `//host/npm/acme/js/:_authToken=<carrack token>`. Package `<name>` (scoped names keep
their `@scope/`) is a package; each published version is a version whose `metadata` is the version manifest npm
sent, minus `dist.tarball`; dist-tags are tags. Tarballs are sha512 blobs linked to the package, verified against
the manifest's `integrity` and `shasum` before anything is recorded.

- Packuments are built from the versions and tags on each read, with tarball URLs under `CARRACK_PUBLIC_URL`;
  `Accept: application/vnd.npm.install-v1+json` gets the abbreviated form. `GET /{name}/{version}` returns one
  version's manifest, by number or dist-tag. Publishing records who published as `_npmUser`, as npmjs does.
- Republishing a version is refused (403) like npmjs, rather than treated as a tag move. Version numbers are never
  reused either (see [Version tombstones](#version-tombstones)): publishing an unpublished or otherwise deleted
  number gets npmjs's 403, `Cannot publish over previously published version`. Unpublished versions stay in the
  packument's `time`, and the 404 for a fully unpublished package says when it was unpublished.
- `npm deprecate` and `npm unpublish name@version` send back an edited packument; Carrack diffs it against the
  stored versions and tags. A changed `deprecated` message is written to the version's metadata
  (`MetaStore::set_version_metadata`), a missing version is unpublished and its tarball unlinked, and changed
  dist-tags move. Other edits to published versions are ignored.
- **`_rev`**: full packuments carry `_rev`, `<versions>-<hash>` over every version (id and manifest) and dist-tag,
  so any change to the package changes it and reading never does. An edit that names a revision (the document's
  `_rev`, or `/-rev/{rev}` in the path, as npm sends for unpublish and tarball deletes) is refused with 409 unless
  it is the current one. Each edit of a package (packument `PUT`, package `DELETE`, tarball `DELETE`) holds the
  lease `npm-edit/<registry id>/<name>` (`MetaStore::acquire_lease`, 60 s if its process dies) from the check
  through its writes, so of two clients editing at once one applies and the other gets 409; a second edit that
  finds the lease held also gets 409. Edits that send no revision apply to the current state.
- Permissions: `read` for packuments, tarballs, search, and audits, `write` for publish, dist-tags, and
  deprecation, `delete` for unpublishing a version or a whole package.
- **Search** (`GET /-/v1/search?text=&size=&from=`, `npm search`) answers in npmjs's shape from the package name
  index (see "Listings, search, and sizes"): names containing every word of `text`, ignoring case and treating
  `-` and `_` alike, narrowed by `scope:`, ordered by name, and only packages the caller can read. Other npmjs
  qualifiers are ignored, every result scores 1, and `total` counts every readable match. `size` is at most 250
  and `from` at most 10 000.
- **Audits**: `POST /-/npm/v1/security/advisories/bulk` (what `npm audit` and `npm install` ask) and the quick
  audit npm falls back to (`/-/npm/v1/security/audits/quick`). A hosted registry has no advisory database and
  answers that nothing is vulnerable, so audits stay quiet; a pull-through cache sends the request (still gzipped,
  as npm sends it) to its upstream with the upstream's credentials and returns its answer. Caches also pass
  search to the upstream, dropping results the caller's grants exclude.
- `/-/whoami` returns the token's name. `npm login` and `npm adduser` get a 501 explaining how to configure a
  token from the management API.
- There are no npm owners, collaborators, teams, or stars: publish rights come from grants. `npm owner`, `npm
  access` (except `get status`, which the registry's visibility answers), `npm star`, and `npm stars` get a 400
  that says so (npm retries a 5xx for over a minute). A packument `PUT` carrying `users` (a star) or
  `maintainers` is refused the same way.

## Version tombstones

npm, cargo, Go, and LuaRocks never let a version number be published twice, nor PyPI a filename, nor Maven Central a
release: a lockfile or go.sum pinning `1.2.3` (or a file's hash) must always get the same content. So in a hosted
`npm`, `cargo`, `pypi`, `go`, or `luarocks` registry, and for Maven releases (snapshots are mutable;
`RegistryFormat::tombstones`), every version delete records a **tombstone** for the number (for PyPI, the filename),
in the same transaction, whatever triggered it: `npm unpublish`, the management API, deleting the package, or
retention (`MetaStore::delete_version`, `delete_package`, and `delete_version_if_unreferenced` all do it, so no
caller can skip it). `MetaStore::publish` refuses to create a version whose number has a tombstone
(`Error::Conflict`); the formats check `version_tombstones` first to answer in their client's terms.

Tombstones (`version_tombstones`: registry, package name, version, `deleted_at`) are keyed by name rather than
package id, so they outlive the package; deleting the registry deletes them. OCI registries keep none (versions
are digests), and neither do pull-through caches, which follow their upstream and must be able to cache a
version again after retention removed it.

## Cargo mapping

A `cargo` registry `<org>/<registry>` is served at `/cargo/<org>/<registry>/`: the sparse index under
`index/` and cargo's web API under `api/v1/crates`. A crate is a package and each published version a version:
`digest` is the `.crate` blob (also its index `cksum`) and `metadata` is the version's index line, translated
from cargo's publish metadata at publish time (renamed dependencies, `features2` and `v: 2` for `dep:` and
`?/` features). Index files are built from the versions on request, adding each version's yank state.

- Crate names match ignoring case and treating `-` and `_` alike, as on crates.io; the package keeps the
  name it was first published under, and publishing a differently spelled name is refused.
- Versions are immutable: republishing one, even with different build metadata, is refused, and so is
  publishing the number of a deleted version (see [Version tombstones](#version-tombstones)). Yanking and
  unyanking need `write`; yanked versions stay downloadable for existing lockfiles.
- `config.json` sets `auth-required` for private registries, so cargo sends its token (the bare
  `Authorization` header) on index and download requests; anonymous requests get 401.
- There are no crate owners: who may publish is decided by token grants, and the owner endpoints say so.
- Search matches substrings of crate names through the name index (see "Listings, search, and sizes").

## PyPI mapping

A `pypi` registry `<org>/<registry>` is served at `/pypi/<org>/<registry>/`: the Simple Repository API under
`simple/`, files under `files/`, and the legacy upload API at `legacy/` (client setup: [formats/pypi.md](formats/pypi.md)).
A project is a package named by its PEP 503 normalized name (`my-pkg` for `My_Pkg`). PyPI's unit of immutability
is the file, not the release: files of a release are uploaded one request at a time, and a deleted file's name can
never be used again while other files of its version can. So **each file is a version**, keyed by its filename:
`digest` is the file and `metadata` names the release (`version`, as uploaded), the package type,
`requires_python`, the SHA-256, the hash of the wheel's METADATA, and a yank reason.

- **Releases.** A release is the files whose `version` is equal under PEP 440 (`1.0` and `1.0.0`). A file
  uploaded to a release that already has files refers to the oldest of them as its `subject`, so retention
  (which keeps a version's referrers with it) keeps or deletes a release whole and `keep_latest` counts releases.
  The cost: deleting a release's first file alone keeps its blob for as long as the release's later files exist.
- **Uploads** are refused before the form is read without a token; the grant is checked when `name` arrives, the
  other fields are capped (256, 2 MiB in all), and before the file's bytes are read Carrack checks the name, the
  PEP 440 version, the filename against project and version (PEP 625 for sdists), and filename reuse. The file is
  streamed to storage with `sha256_digest` checked before the blob becomes visible (or after, when the form sends it
  later), and for wheels the METADATA is read with ranged reads of the stored zip (its end, central directory, then the one
  entry), checked against the project and version, and stored as a blob the version references for PEP 658.
- **Pages** are built from the versions on each read, in HTML or JSON by `Accept`, with yanks (PEP 592), metadata
  hashes (PEP 658 and 714), sizes, upload times, and versions (PEP 700).
- **Yanks** set every file of a release yanked (`MetaStore::set_yanked`) and store the reason in its metadata
  (`set_version_metadata`, audited as `version.metadata`). Releases are yanked and deleted through
  `/projects/{project}/{version}`, since no client does it.
- Webhook events name the filename as `version`; `data.version` is the release.
- Permissions: `read` for pages and files, `write` for uploads and yanks, `delete` for deleting releases.
- PEP 740 attestations are accepted and dropped for now; `crates/pypi/src/provenance.rs` is where they will be verified.

## Maven mapping

A `maven` registry `<org>/<registry>` is a Maven 2 repository at `/maven/<org>/<registry>/`. A package is
`groupId:artifactId`, and a version is a release (`1.0`), one timestamped build of a snapshot
(`1.0-20261205.123456-1`), or a non-unique snapshot (`1.0-SNAPSHOT`, as sbt deploys them). Clients `PUT` one
file at a time, so a version has no single artifact: its `digest` is empty, its refs are its files' blobs (SHA-256,
like every blob), its `metadata` is `{"files": {name: {size, sha256, sha1, md5, sha512, updated_at}}}`, and its
size is their sum (`total_sizes` counts an undigested version as its refs).

- **Deploys.** Each file is streamed into a blob while SHA-1, MD5, and SHA-512 are computed beside SHA-256, and
  checked against any `X-Checksum-*` header before it becomes visible. The first file publishes the version
  (`version.publish`); later files join it through `MetaStore::update_version`, which adds and drops refs with
  the metadata in one transaction and refuses a blob garbage collection has claimed, as `publish` does
  (`file.publish`, audited, not a webhook event). `update_version` is a compare-and-swap on the metadata it read,
  so a writer whose lease lapsed reads again instead of dropping another upload's file. Uploads to one artifact
  version hold the lease `maven/<registry id>/<package>@<version directory>` (a snapshot's builds share
  `1.0-SNAPSHOT`'s), so concurrent uploads keep each other's files and the newest build is decided under it. A
  release's file is never replaced (409), and after its deploy (10 minutes, the same token) a release gains only
  classifier artifacts and `.asc` files. A snapshot's file is replaced: the old blob's link is touched before its
  ref goes, so a download in flight has the grace period. Checksum files clients upload are checked against the
  stored file and not kept; one that disagrees with a file its token stored in the last 5 minutes removes it.
- **Snapshots.** Files under `1.0-SNAPSHOT/` named with a timestamp and build number belong to that build's
  version. The tag `1.0-SNAPSHOT` moves to a build when it is created with the highest build number, so retention
  always keeps the newest build.
- **Metadata** is generated on each read from `list_versions` of the one package: the artifact's
  `maven-metadata.xml` lists the version directories in Maven's order (a port of `ComparableVersion`) with
  `latest` and `release`, and a snapshot's names its newest build and, per classifier and extension, the newest
  file. Uploaded `maven-metadata.xml` files are accepted and ignored, so concurrent deploys cannot overwrite each
  other's metadata. Checksums of metadata are computed over the same generated bytes.
- **Listings** read a directory as a group, an artifact, and a version at once. A group's subgroups come from
  probing package names in byte order, one indexed lookup per probe (`list_packages` after a cursor, limit 1),
  skipping past each segment found, so a listing costs about two lookups per entry whatever the registry holds.
  Artifacts, versions, and files come from their package.
- **Limits.** Authorization comes before any body is read. Each file is capped at `CARRACK_MAVEN_FILE_LIMIT` as
  it streams, on deploy and when a cache fetches it (`upstream::read_capped` bounds documents and checksum files the
  same way). Path segments must match the layout's grammar (`[A-Za-z0-9._+~-]`, no `.`/`..`, no percent-encoding,
  no dots in group directories) before any lookup, storage key, or upstream URL uses them.
- **Auth.** Basic auth with a token as the password (any username); anonymous requests to private registries get
  401 with `WWW-Authenticate: Basic realm="Carrack"`, since Maven and Gradle send credentials only when challenged.
- **Retention.** Maven policies judge releases with `keep_latest` and `max_age`, and the builds of each snapshot
  (grouped by base version) with `snapshot_keep_latest` and `snapshot_max_age`.

## Go module mapping

A `go` registry `<org>/<registry>` is served at `/go/<org>/<registry>/`, the `GOPROXY` URL, with the proxy
protocol's `<module>/@v/list`, `@v/<version>.info`, `.mod`, `.zip`, and `<module>/@latest` (module paths and
versions case-encoded with `!`). A module path is a package and each version a version: `digest` is the module
zip, which with the go.mod file is a `blob` ref, and `metadata` holds the `.info` document, the go.mod digest, the
go.sum hashes (`h1:` over the zip and over the go.mod), and the go.mod's `retract` directives and `// Deprecated:`
notice for the dashboard. [docs/formats/go.md](formats/go.md) has client setup.

- **Publishing** is `PUT <module>/@v/<version>.zip` (what `carrack go publish` sends), with `write`. The version
  must be canonical and match the path's major version suffix; the zip is checked by `golang.org/x/mod/zip`'s rules
  (prefixes, file names, case collisions, go.mod at the root, size limits) and every entry's size and CRC-32, and
  its go.mod must declare the module. `.info` and `.mod` are derived from it. The rules are reimplemented in Rust
  (`carrack_go::modzip`, `path`, `version`) and the `h1:` hashes are checked against the go command in tests.
- Versions are immutable: the same zip again is a no-op, a different one 409, and a deleted number is a tombstone
  (403 on reads, 409 on publish). Go's way to withdraw a version is a retraction in a newer go.mod, which the go
  command reads from the latest version; the server only serves it.
- `@v/list` holds tagged versions only; `@latest` answers with the highest release, else pre-release, else the
  newest pseudo-version, as the go command expects when the list is empty.
- The go command sends `.netrc` or `GOAUTH` credentials as Basic auth over HTTPS only; the token is the password.
  Anonymous callers of private registries (and of registries that do not exist) get 401 with a plain text hint.
  Errors are `text/plain`, which the go command prints; 404 and 410 send it to the next `GOPROXY` entry, so a
  missing version of a module the registry has or had is 403, which stops it there (otherwise a public module at the
  same path could answer). Caches never ask their upstream for paths in `CARRACK_GO_PRIVATE`.
- **Caches** of a module proxy verify against a checksum database (`CARRACK_GO_SUMDB`, sum.golang.org by default):
  the lookup's signed tree head must carry a valid Ed25519 signature from the configured key, and the record must
  hash, with hashes read from the database's tiles, to the signed root (RFC 6962), before its go.sum lines are
  trusted and kept as an upstream entry. Each cache keeps the newest tree head it verified (`sumdb-tree/<name>`) and
  accepts a different one only with a consistency proof from tiles (a larger tree extends it, a smaller one is its
  prefix), under a lease so replicas advance it one at a time; a database that signs a fork for the cache is refused.
  The first tree is trusted on its signature. go.mod files and zips that disagree are refused before anyone gets them
  whole. Caches also pass the database through at `sumdb/<name>/`, so go clients can verify through Carrack.

## LuaRocks mapping

A `luarocks` registry `<org>/<registry>` is a rocks server at `/luarocks/<org>/<registry>/`: manifests, rockspecs,
rocks, and `.asc` signatures at luarocks.org's file names, luarocks.org's upload API under `api/`, and an
authenticated `PUT` of any file. Client setup is in [formats/luarocks.md](formats/luarocks.md).

- **Model.** A rock is a package (its name lowercased, as on luarocks.org) and each rockspec revision (`1.0-1`) a
  version. The version's digest is the rockspec; each rock (`src`, `all`, `linux-x86_64`, ...) and signature uploaded
  for it later is a `blob` ref and an entry in the metadata's `files` (architecture to digest and size), next to what
  the rockspec says (dependencies, summary, license). A file is added with `MetaStore::update_version`, a
  compare-and-swap on the metadata the upload read: when another upload to the same version changed it first, the
  upload reads the version again and retries, so concurrent uploads never lose each other's files. Every file is one
  `version.publish` event (`data.file`, `data.arch`).
- **Immutable.** Uploading the same file again changes nothing; different content under a published revision
  (`luarocks upload --force`) is refused with 409, and deleted revisions are tombstoned like npm and cargo versions.
- **Rockspecs are not run.** `carrack_luarocks::lua` evaluates the declarative part of Lua rockspecs use
  (assignments, `local`s, tables, strings, numbers, `..`, names and fields) and refuses calls and control flow, so
  the server never executes uploaded code. Every recursive path counts against one depth limit (200), what an
  evaluation creates or copies against a budget (100 000 values, 8 MiB of strings, measured before a copy is made),
  and an evaluation stops after a second; it runs on the blocking pool behind the shared CPU-bound slots
  (`limits::cpu_bound`). A rock must hold its version's rockspec at its root, byte for byte (its digest is the
  version's) once the version exists; a rock uploaded first publishes that rockspec.
- **Lookalike versions.** Versions LuaRocks sorts as equal (`1.0-1`, `1.0.0-1`, `1.0-01`; `vers::same`) are one
  version in a hosted registry: a rockspec whose version is a lookalike of a published or tombstoned one is refused,
  so a lookalike cannot revive a deleted version.
- **Manifests from the audit log.** A manifest lists every package's versions and their architectures; versioned
  manifests (`manifest-5.4`) leave out versions whose `lua` dependency rules that Lua out, using LuaRocks' own
  version and constraint rules (`carrack_luarocks::vers`). Rather than list the registry on each request, a
  manifest is a state at an org audit sequence number. Every change to a package (uploads, API and retention
  deletes, package deletes, cached versions) records an event targeting `<org>/<registry>/<package>...` in its
  transaction, and appends to one chain are serialized (Turso's single writer; the chain row lock on Postgres), so
  events become visible in sequence order. Bringing a manifest up to date reads the chain's events after its
  sequence (`audit_events_by_chain`, so the cost follows the org's activity since, not the registry's size) and
  re-reads only the packages they name. The state is stored as a blob named by the registry's `luarocks/manifest`
  upstream entry (so GC keeps it and deleting the registry deletes it) whenever it changes, or once 1000 events
  have passed; a replica starts from it, and a registry with no stored state builds one once from its packages,
  taking the chain's sequence first so nothing changed meanwhile is missed. Each replica keeps the state and the
  manifests rendered from it in memory. Uploads update the manifest before they answer; reads catch up first.
  A manifest lists only the packages the caller may read (`Principal::can` per package); the shared rendering is
  served to callers who may read every package (`Principal::can_every_package`). A cache passes its upstream's
  manifest on only to those callers, and lists its cached rocks to the rest.
- **Formats.** `manifest*.zip` holds the one manifest file, `.json` the same tables as JSON (LuaJIT builds of
  LuaRocks ask for it first). Manifests carry `Last-Modified` (strictly increasing, since LuaSocket compares it for
  equality) and `ETag`, and answer `If-Modified-Since` and `If-None-Match` with 304.
- **Upload API.** `api/1/<key>/<method>` takes any Carrack token as the key (or `bearer` and an `Authorization`
  header, as luarocks.org also accepts): `status`, `check_rockspec` (needs `write` on the package), `upload`, and
  `upload_rock/<id>`. luarocks.org's integer version id is derived from the version id (31 bits of its SHA-256), so it
  needs no storage; the rock's file name names the version and the id has to match it. `api/tool_version` echoes the
  caller's version. The request log replaces the key with `<key>` (`carrack_luarocks::redact_path`).
- **Before reading a body.** The key (or the `Authorization` header of a `PUT`) is checked first, and must belong
  to the registry's org (`Access::resolve`), then the
  package's grant wherever the request names the package: a `PUT`'s path, and an `upload_rock` rock's file name
  (with the version id), checked from the field's headers before its content. Only `upload` reads its rockspec
  first, since the package is named inside it. Multipart fields are an allow-list, each once, read in chunks and
  refused past their cap (rockspec 1 MiB, signature 64 KiB, rock 64 MiB), and an upload slot is taken after the key
  is checked and before any body is read. Names, versions, and architectures from paths, file names, and queries must match luarocks.org's
  grammar (letters, digits, `.`, `_`, `-`, no `..`) and org and registry segments must be slugs before anything is
  looked up, stored, or put in an upstream URL. Rocks are read in memory only, with at most 20 000 entries (the
  end of central directory record's count, checked before the directory is read) and no name twice (the zip directory's own count must match what the reader indexed); the rockspec entry is read up to
  1 MiB. Cached files stop streaming at the same caps whatever the upstream's `Content-Length` says, and upstream
  manifests at 64 MiB (`upstream::document_within`).
- **Authentication.** LuaRocks cannot send a header when it downloads, so private registries take the token as the
  password of the server URL (Basic, sent by LuaSocket, curl, and wget), and 401s carry `WWW-Authenticate: Basic`.
  Downloads need `read`, uploads `write`.

## Pull-through caches

A registry created with `"upstream": {"url", "username"?, "password"?, "ttl"?}` serves what its upstream has and
keeps it: an OCI registry (Docker Hub, GHCR, any distribution registry), an npm registry (npmjs), a cargo
sparse index (crates.io), a PEP 691 Python index (`https://pypi.org/simple`), a Go module proxy
(proxy.golang.org), a Maven repository (Maven Central), or a rocks server (luarocks.org). Access control is the same as any registry's; protocol writes (push, publish, yank,
dist-tags, deletes) are refused with 403 and a message naming the upstream. The password is sealed with
the encryption keyring (bound to the registry id) and the API only reports `has_password`.

What a cache keeps falls in two kinds:

- **Immutable content** becomes ordinary blobs and versions the first time a client asks for it, so the
  dashboard, retention, and GC treat it like anything published: OCI manifests by digest (versions keyed by
  digest, as for a push) and layers (blobs linked to the repository), npm tarballs (a version whose metadata is
  the upstream's version manifest), and `.crate` files (a version whose metadata is the upstream's index line).
  Each newly cached version is one `version.cache` audit event in the org's chain, actor `system`, naming the
  upstream.
- **Mutable upstream state** is an *upstream entry* (`MetaStore::upstream_entry`, `put_upstream_entry`): per
  registry and key, the digest the upstream last answered with, its `ETag`, and when. npm packuments (one entry
  per package and form, abbreviated or full) and cargo index files and `config.json` are stored as blobs the
  entry names; an OCI tag's entry names the manifest it resolved to. Entries are not audited (they record what
  the upstream said, not a change anyone made); moving a cached OCI tag is (`tag.cache`).

| Request | Cached and younger than the TTL | Otherwise |
| --- | --- | --- |
| OCI manifest by tag | served (`hit`) | `HEAD` upstream (Docker Hub does not count it against pull limits); a new digest is fetched by digest, verified, published, and the tag moved |
| OCI manifest by digest, blob | served forever | fetched, verified against the digest, cached |
| npm packument | served | `GET` with `If-None-Match`; a 304 only refreshes the entry |
| npm tarball | served forever | fetched, verified against the packument's `integrity` and `shasum`, cached |
| cargo index file | served | `GET` with `If-None-Match` |
| LuaRocks manifest | served | `GET` with `If-None-Match` |
| LuaRocks rockspec, rock, signature | served forever | the version's rockspec is fetched first and published; the file is fetched, checked to hold that rockspec byte for byte, and added. luarocks.org publishes no checksums, so this is trust on first use: use an `https://` upstream |
| `.crate` | served forever | fetched from the upstream `config.json`'s `dl`, verified against the index line's `cksum`, cached |
| PyPI project page | served | `GET` (JSON) with `If-None-Match` |
| PyPI file | served forever | fetched from the URL the page names, verified against its `sha256` and `size`, cached |
| PyPI `.metadata` | served forever | fetched once (when the page lists its SHA-256), verified against it, cached |
| Go `@v/list`, `@latest` | served | `GET` with `If-None-Match` |
| Go `.info`, `.mod` | served forever | fetched (`.mod` verified against the checksum database), kept as an upstream entry |
| Go `.zip` | served forever | fetched, checked by the module zip rules and against the checksum database, cached |
| Maven `maven-metadata.xml` | served | `GET` with `If-None-Match`, read up to 16 MiB |
| Maven file | served forever | fetched (at most `CARRACK_MAVEN_FILE_LIMIT`), verified against every `.sha1`, `.sha256`, and `.sha512` the upstream publishes (one at least), cached |

The TTL is per registry (`ttl`, default `5m`; `0` revalidates every request). Every proxied response carries
`x-carrack-cache: hit | miss | revalidated | stale`.

- **Verification before visibility.** Fetched content streams into an upload part while it is hashed
  (`BlobStore::write_checked`); only once the digest (and npm's `integrity`/`shasum`, hashed alongside) verifies
  is it moved into `blobs/` and linked or published. The client that started the fetch receives the bytes as they
  arrive, but the last chunk is held back until verification and recording succeed; otherwise the response is cut
  off, so a client never receives a complete, unverified blob. Manifests are small and verified before anything
  is stored.
- **One fetch per object.** Concurrent requests for the same uncached object (per registry) share one upstream
  fetch (`Upstreams::single_flight`). The fetch runs as its own task, so it completes even if the client that
  started it disconnects; the others wait for it and are served from the store. This is per replica: replicas
  sharing a database may each fetch an object once, and publishing the same version twice is idempotent.
- **Upstream down.** A network error, 5xx, 429, or refused credentials is an upstream failure. Cached tags,
  packuments, and index files are then served past their TTL with `x-carrack-cache: stale` (and a warning in the
  log); with no document cached, npm, cargo, and LuaRocks fall back to a document built from the versions cached so far.
  Anything else fails with 502. An upstream 404 is a 404.
- **Docker Hub.** `docker.io`, `index.docker.io`, and `registry-1.docker.io` all mean the registry host, and
  single-component names get the `library/` prefix, so `acme/hub/alpine` and `acme/hub/library/alpine` are the
  same image (two packages). Requests answer the upstream's `WWW-Authenticate` challenge: a bearer token from its
  realm, anonymously or with the registry's credentials as Basic auth, cached for its `expires_in`; or Basic
  credentials directly. npm upstreams get `Basic` when a username is set and `Bearer` otherwise; cargo
  upstreams get the bare token, as cargo sends it. Credentials go only to the upstream's own origin, not to a
  tarball or `dl` host on another one.
- **Indexes.** A client pulls an image index before the platform manifest it picks, and fetching every platform
  would spend Docker Hub's pull limit, so a cached index refers (`manifest` refs) only to the platform
  manifests already cached. Retention therefore judges later-cached platform manifests as roots; a pruned one is
  fetched again on its next pull.
- **Listings and search** include cached packages like any others; a cache's `latest_version` is the version it
  cached most recently.
- **Signature policies** apply to caches too, with signatures fetched from the upstream (see
  [Signed images](#signed-images)).
- **Retention** applies to caches as to any registry. Cached npm and cargo versions carry no dist-tags, so
  `keep_latest` and `max_age` decide; a deleted version is fetched again the next time it is asked for.

## Outbound requests

Org administrators choose URLs Carrack fetches: pull-through cache upstreams, SSO issuers, and trust policy
issuers, plus what those name (key sets, token endpoints, Docker token realms, redirect targets). Without a guard
an administrator could make Carrack fetch cloud metadata (`169.254.169.254`), its own loopback services, or the
private network and read the answer back through the cache or an error message. Every such request goes through
`carrack_outbound::Client`, built from one `Policy`:

- **Addresses.** Only globally routable addresses are reachable: no loopback, private (`10/8`, `172.16/12`,
  `192.168/16`, `fc00::/7`), link-local (`169.254/16`, `fe80::/10`), CGNAT (`100.64/10`), multicast,
  unspecified, documentation, benchmarking, or reserved ranges, and IPv6 only in global unicast (`2000::/3`) less
  its special ranges. IPv4 addresses written as IPv6 (mapped, compatible, NAT64, 6to4) are judged as the IPv4
  address they carry. `CARRACK_OUTBOUND_ALLOW_CIDRS` adds ranges for self-hosters with internal upstreams or IdPs.
- **At connect time.** The client's DNS resolver refuses a hostname if any address it resolves to is refused,
  so a name that changes after it was saved (DNS rebinding) and names reached by redirects are covered. Literal
  IP hosts skip resolvers, so requests and redirects to them are checked before they are sent.
- **Redirects.** At most five, never from `https` to `http`. OIDC requests follow none.
- **On save.** Creating a registry with an upstream, configuring SSO (the issuer, its `jwks_uri`, and its
  `token_endpoint`), and creating a trust policy resolve the URL and refuse it with 400 if it is not allowed, so
  the mistake shows up then rather than at the first pull or sign-in.

A refused request is an upstream failure (502, or stale content for caches) and names the address and the setting
that would allow it.

## Keys and secrets

Settings come from flags, environment variables, and an optional TOML file, in that order; clap defines each once
(`carrack-config` turns the file into defaults and generates [docs/configuration.md](configuration.md)). Secret
settings take `file:` and `env:` references and `*_FILE` variables; files are polled every 5 seconds, and the
consumers that matter for rotation take a new value in place: the Postgres pool's connect options, Turso's
per-request token callback, the keyring, Vault tokens, and cloud client secrets. [docs/secrets.md](secrets.md) has
the rotation runbooks.

- **Encryption keyring.** Sealed values are AES-256-GCM with the owning row's id as associated data. Version 2 of
  the stored format names its key (`2`, the id's length, the id, the nonce, the ciphertext); version 1, from before
  keyrings, names none and is tried with every key. Keys are local (`CARRACK_ENCRYPTION_KEYS`,
  `CARRACK_ENCRYPTION_KEY` as id `default`) or data keys wrapped by AWS KMS or Vault transit (`CARRACK_KMS_KEY`),
  stored wrapped with `MetaStore::secret` (on the cloud, `kms_data_keys`) so replicas share one. `carrack keys
  rotate` (or `POST /api/v1/keys/rotate`) lists every sealed value (`MetaStore::sealed_secrets`) and re-seals those
  not under the active key with a compare-and-swap (`MetaStore::reseal_secret`), each audited.
- **Session signing keys.** `cks_` sessions name their key (`kid`). Keys live in `session_keys`; the newest
  unreplaced one signs. Each replica checks every minute and, when the signing key is older than
  `CARRACK_SESSION_KEY_ROTATION`, takes the `session-keys` lease and adds one (`MetaStore::add_session_key`), which
  gives the replaced key a `verify_until` of now plus the longest session (an hour) plus the reload interval, and
  deletes keys past theirs. A session naming an unknown key makes the replica reload at once (at most once a
  second), so a key another replica just made verifies everywhere.
- **First-run setup.** A server with no instance administrator token ever and no org members logs a one-time
  setup token (`TokenKind::Setup`, an hour). It is never a credential; `/setup` revokes it (the revoke is the
  single use) and creates an instance administrator token, then revokes every other setup token.

## Operations

Everything an operator watches is in [operations.md](operations.md); the shape of it:

- **Probes.** `/healthz` is liveness; `/readyz` checks the metadata store, the bucket, cloud registration, and
  whether the server is shutting down. Both are also on the optional metrics listener (`CARRACK_METRICS_LISTEN`),
  which serves `/metrics` and stays up through a drain.
- **Shutdown.** SIGTERM fails `/readyz`, keeps serving for `CARRACK_SHUTDOWN_DELAY`, closes the listener, and gives
  requests in flight `CARRACK_SHUTDOWN_TIMEOUT` before exiting.
- **Metrics** go through the `metrics` facade, so `carrack-core` and the formats record without plumbing: upload
  slots, upstream requests (`carrack_core::upstream::send`), and garbage collection runs. The server wraps the
  `MetaStore` (`InstrumentedMeta`, one line per trait method, so a new method needs a line there) and the bucket's
  `ObjectStore` (`InstrumentedStore`), and a middleware labels every request by format, route template, method, and
  status. Formats that route below a catch-all path (OCI, npm) name the route they matched with the
  `MatchedRoute` response extension, so labels never carry a name or digest.
- **Traces** reuse the same spans: a request span from `TraceLayer` (continuing a W3C `traceparent`), `meta.*` and
  `storage.*` spans from the wrappers, and `upstream` spans, exported over OTLP when `CARRACK_OTEL_ENDPOINT` is set.
- **Limits.** Body limits for documents read whole and upload slots (`carrack_core::limits`) are enforced by the
  formats, in their own error shapes; rate limits, request timeouts, and the body idle timeout by a server
  middleware that renders each format's shape. Rate limit buckets live in memory, per replica.

## Management API

All under `/api/v1`, authenticated with an API token or a session. Browsers on `CARRACK_DASHBOARD_ORIGINS` may call
it (and `/auth`) cross-origin.

- `GET /me`, `GET|POST /orgs` (`POST` for instance administrators, and for anyone signed in through Carrack Cloud
  on the hosted server), `GET /orgs/{org}`
- `GET|POST /orgs/{org}/registries` (`upstream` makes a pull-through cache), `GET|DELETE /orgs/{org}/registries/{registry}`
- `GET /orgs/{org}/registries/{registry}/packages` (`?q=` to search), then `/{package}` (URL-encode slashes),
  `/versions`, `/versions/{version}`, `/tags`
- `GET /orgs/{org}/packages?q=`: search across every registry of the org the caller can read
- `GET|POST /orgs/{org}/tokens`, `DELETE /orgs/{org}/tokens/{id}` (administrators see every token, members their own),
  `POST /orgs/{org}/tokens/{id}/sso` (the owner authorizes their token for the org's SSO)
- `GET /orgs/{org}/members`, `PUT|DELETE /orgs/{org}/members/{user_id}`

- `GET|POST /orgs/{org}/tokens`, `DELETE /orgs/{org}/tokens/{id}` (administrators see every token, members their own)
- `GET /orgs/{org}/members`, `PUT|DELETE /orgs/{org}/members/{user_id}`, `POST .../{user_id}/suspend`, `POST .../{user_id}/reactivate`
- `GET /orgs/{org}/scim`, `POST|DELETE /orgs/{org}/scim/token` (org administrators)
- `GET /users`, `GET|DELETE /users/{id}`, `POST /users/{id}/suspend`, `POST /users/{id}/reactivate` (instance administrators)
- `GET|POST /orgs/{org}/teams`, `GET|PATCH|DELETE /orgs/{org}/teams/{team}`,
  `PUT|DELETE /orgs/{org}/teams/{team}/members/{user_id}`
- `GET|PUT|DELETE /orgs/{org}/sso` (OIDC, or SAML with `"protocol": "saml"`; `PUT` is refused in cloud mode),
  `POST /orgs/{org}/sso/test` (a SAML test sign-in), `GET|POST /orgs/{org}/sso/domains`,
  `DELETE /orgs/{org}/sso/domains/{domain}`, `POST .../{domain}/verify`, `GET|PUT /orgs/{org}/sso/enforcement`
- `GET|POST /orgs/{org}/invitations`, `DELETE /orgs/{org}/invitations/{id}`, `GET|PUT /orgs/{org}/domains`
  (org administrators); `GET /invitations` and `POST /invitations/{id}/accept` for the signed-in person
- `GET|POST /orgs/{org}/trust-policies`, `DELETE /orgs/{org}/trust-policies/{id}`
- `GET /orgs/{org}/audit`, `GET /orgs/{org}/audit/verify`, `GET /audit`; filters below
- `GET|PUT|DELETE /orgs/{org}/registries/{registry}/signature-policy` and `GET .../signature-policy/violations`
  (org administrators, OCI registries; see [Signed images](#signed-images))
- `GET|PUT /orgs/{org}/registries/{registry}/retention`, `POST /orgs/{org}/registries/{registry}/retention/run`
  (org administrators; `?dry_run=true` reports without deleting), and `POST .../retention/preview` with a policy
  in the body, saved or not, which plans it without deleting, recording, or taking the lease
- `POST /gc` (`?dry_run=true`) and `GET /gc/runs` (instance administrators); 409 while another run holds the lease
- `POST /keys/rotate` (instance administrators): re-seals stored secrets under the active key
- `GET|POST /orgs/{org}/webhooks`, `GET|PATCH|DELETE /orgs/{org}/webhooks/{id}`, `POST .../secret` (rotate),
  `GET .../deliveries`, `POST .../deliveries/{delivery}/redeliver`, `POST .../ping` (org administrators);
  `GET /webhook-events` lists the event types

### Listings, search, and sizes

Every response shape only gains fields:

- Package listings and search results add `registry` (slug), `format`, `latest_version`, and
  `latest_published_at`: the most recently published version (`MetaStore::latest_versions`, one indexed lookup per
  package).
- Versions add `total_size`: the bytes the version takes in storage, counting its own artifact, the blobs its refs
  name, and for an OCI index every manifest it lists with their blobs, each digest once (`model::total_sizes` over
  `MetaStore::version_blobs`, which joins refs to blob sizes and link media types). A layer two platforms share
  counts once in the index's total and once in each platform's.
- An OCI version (`/versions/{digest}`) adds `blobs`, the config and layers in manifest order (`digest`, `role`,
  `media_type`, `size`, `stored`, `annotations`), and `manifests`, an index's entries (`digest`, `media_type`,
  `platform`, `size`, `total_size`). `carrack_oci::contents` reads the manifest from the bucket for media types and
  platforms and takes sizes from the metadata store; a layer Carrack does not hold (`urls`, non-distributable) has
  `stored: false` and its declared size.
- Under a signature policy covering the package, OCI versions (listed and shown) add `signature`: the verdict's
  `status`, whether it is `violating`, the policy's `mode`, `details`, and `checked_at` (see
  [Signed images](#signed-images)).

Search matches substrings of the **folded name**: ASCII lowercase with `-` and `_` treated alike, which is also
how cargo matches crate names (`package_by_folded_name`). Each package row stores `folded_name` (indexed with its
registry), and `package_grams` holds one row per position of the folded name: the three characters starting
there, padded with `$` (no package name contains it). Both are written when a package is created and backfilled by
the migration.

- A query of three or more characters drives the lookup from one of its trigrams: the store counts, up to 1000,
  the packages holding each trigram in the searched registries and uses the rarest. A query of one or two
  characters takes the grams it prefixes (`[q, q+1)`, an index range).
- Each candidate is then checked for the query in its folded name, and results come back by name, then id. Pages
  continue after a `(name, id)` cursor, which the API passes as `after=<id>:<name>`.
- The cost follows the packages that share a gram with the query, not the registry size. `cargo search` uses the
  same index, and still counts every match for its `total`.

Authorization filters results the way listings do: the org-wide search covers only registries the caller can
read, and drops packages a grant's package glob excludes.

### Audit filters

`GET /orgs/{org}/audit` (and `/audit`) take, besides `before`, `limit`, and the exact `action`:

| Parameter | Matches |
| --- | --- |
| `action_prefix` | Actions starting with it, such as `token.` |
| `actor` | The actor's id (a user, token, or workload subject) or name (an email, token name, or issuer) |
| `target_prefix` | Targets starting with it, such as `acme/containers/` |
| `since`, `until` | RFC 3339 times; events at or after `since` and before `until` |

Events store `actor_id` and `actor_name` beside the hashed actor JSON (backfilled by the migration; the hash is
unchanged). Prefixes are byte-order ranges (`[p, p+1)`), so they use indexes on `(chain, action, seq)` and
`(chain, target)`; Postgres compares `action` and `target` in the `"C"` collation for that. Actor and time filters
use `(chain, actor_id, seq)`, `(chain, actor_name, seq)`, and `(chain, at)`. Turso's planner prefers an index that yields `seq`
order over one that narrows a range, so on Turso an actor filter runs as two ordered scans (by id and by name)
merged with `UNION`, and a prefix filter names its index (`INDEXED BY`); Postgres plans these from statistics.

Org slugs the dashboard uses as top-level paths are reserved (`model::RESERVED_ORG_SLUGS`: `orgs`, `self-host`,
`sign-in`, `sso`, `cloud`, `api`, `auth`, `admin`, `settings`, `new`, `www`, `carrack`).

Sign-in endpoints under `/auth` take no API credentials: `GET /auth/sso`, `GET /auth/login` (cloud mode),
`GET /auth/{org}/sso`, `GET /auth/{org}/login`,
`GET /auth/callback`, `POST /auth/token`, `POST /auth/token/inspect` (IdP-initiated codes only),
`POST /auth/oidc/exchange`, and `POST /auth/logout` (with the session).

## Dashboard

The dashboard (`dashboard/`, TanStack Start) is one build that serves all three deployment shapes from
`handoffs/cloud-contract.md`. It holds no data: the browser calls the resolved Carrack server's API directly with the
signed-in credential, kept in the tab's `sessionStorage`. Its server side only decides, per request, which Carrack
server the page talks to (`src/server/target.ts`):

| Shape | Configuration | Host | Server | Sign-in |
| --- | --- | --- | --- | --- |
| Full self-hosted | `CARRACK_API_URL` | any | that URL | the org's own SSO, or an API token |
| Hosted | `CARRACK_CLOUD_URL`, `CARRACK_CLOUD_PRIMARY_HOST` | the primary host | Carrack Cloud's `GET /v1/primary` | Carrack Cloud |
| Linked self-hosted | plus `CARRACK_CLOUD_TENANT_DOMAIN` | `<slug>.<tenant domain>` | Carrack Cloud's `GET /v1/tenants/{slug}` | Carrack Cloud |

```mermaid
flowchart TD
  req[Request] --> api{CARRACK_API_URL?}
  api -- yes --> self[Full self-hosted]
  api -- no --> primary{host = primary host?}
  primary -- yes --> hosted[GET /v1/primary]
  primary -- no --> tenant{host = slug.tenant domain?}
  tenant -- yes --> lookup[GET /v1/tenants/slug]
  tenant -- no --> unknown[404: no workspace here]
  lookup -- 404 --> unknown
  hosted --> page[Page with CSP connect-src = self, server, and on the primary host the cloud]
  lookup --> page
  self --> page
```

- Lookups are cached in the dashboard's server for 60 seconds, unknown slugs for 10 (so a newly registered server
  appears soon), and failures not at all; one in-flight request is shared per key. An unreachable cloud is a 503
  page, an unknown host a 404 page that links to the primary host.
- Every page carries a nonce-based CSP. Its `connect-src` is `'self'` and the resolved server's origin, plus
  Carrack Cloud's origin on the primary host, where the Self-host area calls the cloud. Origins are parsed with
  `URL` before they reach the header, so a lookup answer cannot inject directives.
- On a cloud-mode server, sign-in is org-independent: PKCE through the server's `GET /auth/login` (no org), the
  server signs the person in at the cloud, and `POST /auth/token` returns one session that acts in every org they
  belong to. On the hosted dashboard, the sign-in page first lists the methods the cloud's public `GET /v1/sign-in`
  reports ("Continue with GitHub", "Continue with email", "Sign in with SSO" once a company has SSO on a verified
  domain) and signs in at the cloud with the dashboard's own client and a `login_method` hint that skips the cloud's
  method page; back at `/cloud/callback` it holds a cloud session, so the server's flow passes the cloud without a
  stop, and while the server cannot be reached the page says so and retries. Signing in never depends on the
  registry. A linked dashboard keeps one "Sign in with Carrack Cloud" button through its server. Neither offers
  API-token sign-in; self-hosted orgs keep it, since instance administration needs an instance administrator token. The org picker (`/orgs`) lists those memberships and the
  person's pending invitations (`GET /api/v1/invitations`, accepted with `POST .../accept`), and on the hosted
  server offers "Create an org". Switching orgs only changes the URL. Per-org SSO screens are hidden.
- Org admins manage webhooks under Webhooks: an event picker (whole groups become `token.*`-style patterns, so
  later event types are included), the filter, the secret shown once with a verification snippet, rotation with
  or without overlap, test pings, enable and disable, and the delivery log (refreshed every 5 seconds) with
  redelivery.
- Org admins suspend, reactivate, and remove members from the member list (each behind a confirmation that says
  what happens to their tokens), which shows Active, Suspended, Pending (provisioned, not signed in), Account
  suspended, and SCIM badges; instance administrators also suspend, reactivate, or delete the account there.
  Provisioning (`/$org/scim`) shows the SCIM base URL, creates and rotates the token (shown once), turns SCIM off,
  and shows the last change the IdP made.
- Org admins edit an OCI registry's signature policy under its Signatures tab: the mode (off, audit, enforce), the
  repository glob, public keys (several, for rotation), keyless identities (issuer and an exact or regex subject),
  and an optional private trusted root, next to the violations under the current revision (refreshed every 10
  seconds). Turning enforcement on asks for confirmation. Image versions carry a Signed, Unsigned, or Invalid
  signature badge whose tooltip names the signer or the reason; signatures and other referrers get none.
- Org admins manage invitations (email, role, teams) and auto-join domains under Members. Both tabs appear on any
  server that answers their endpoints, so they work in full self-host too.
- The Self-host area (`/self-host`, primary host only) uses a cloud API token (`ckc_…`) from the cloud's own code
  flow (public client `carrack-dashboard`, scope `cloud`, redirect `/cloud/callback`); someone already signed in to
  the cloud passes through without a prompt. It creates tenants, shows the one-time registration token with a
  `docker run` command (`CARRACK_PUBLIC_URL`, `CARRACK_CLOUD_URL`, `CARRACK_CLOUD_REGISTRATION_TOKEN`, a generated
  `CARRACK_ENCRYPTION_KEY`, and the image from `CARRACK_SERVER_IMAGE`), and polls `GET /v1/tenants/{slug}/status`
  until the server registers and the tenant moves from pending to active.
- A linked server's `/auth/sso` says `enabled: false` until it has registered; the sign-in page waits and says so
  instead of offering a sign-in that would fail. Signing out revokes the dashboard's cloud token (`/oauth/revoke`).
- The `cloud` Playwright project runs against the real cloud and servers from `dashboard/scripts/dev-cloud.sh`,
  signing in with dev-mode email links; the Self-host test starts a real server with the token and key from the
  `docker run` command and waits for it to register. The `self-hosted` project runs against
  `dashboard/scripts/dev-carrack.sh`.

## Roadmap

1. Core, Turso metadata, OCI, management API
2. npm and cargo formats
3. OIDC SSO, teams and roles, trusted publishing
4. TanStack Start dashboard, self-hosted or hosted against any Carrack server
5. Retention and garbage collection; metadata durability (Postgres, Turso Cloud sync, bucket change log)
6. Pull-through caches for OCI registries, npm, and cargo
7. Carrack Cloud: accounts, the OIDC provider, tenants, and the servers' cloud mode; the dashboard's per-request
   target resolution, cloud sign-in, invitations, and Self-host area; webhooks and audit export; SAML and SSO
   enforcement; then SCIM

   target resolution, cloud sign-in, invitations, and Self-host area; webhooks and audit export; SCIM and user
   lifecycle; then SAML
