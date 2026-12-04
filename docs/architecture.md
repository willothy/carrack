# Architecture

Gantry is one Rust binary that serves several registry protocols over a shared package model. Blob content
lives in object storage; transactional metadata lives in an embedded Turso database.

```mermaid
flowchart LR
  clients[docker / npm / cargo] --> formats
  dashboard[Dashboard] --> api[Management API]
  dashboard --> signin
  ci[CI jobs] --> signin
  subgraph gantry[gantry container]
    formats[Format routers: OCI, npm, cargo] --> core
    api --> core[gantry-core: model, auth, audit]
    signin[Sign-in: SSO, trusted publishing] --> core
    core --> meta[(Turso metadata)]
    core --> blobs[Blob store]
  end
  signin --> idp[(OIDC providers)]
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
| `gantry-oidc` | OIDC discovery, key caching through rotation, token verification, and the code flow with PKCE |
| `gantry-server` | The `gantry` binary, configuration, the `/api/v1` management API, and `/auth` sign-in |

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

Every credential is a row in the `tokens` table, so revocation, expiry, last use, and auditing work the same for
all of them. Every check goes through `Principal::can` and `Principal::is_org_admin`, which formats already call,
so OCI, npm, and cargo accept every kind of credential without knowing which one they got.

| Credential | Looks like | Acts with |
| --- | --- | --- |
| API token | `gty_<id>_<secret>` | Its grants in its org (or the whole instance for instance tokens) |
| User-bound API token | `gty_<id>_<secret>` | Its grants **and** its owner's current permissions in the org |
| User session | `gtu_<id>_<secret>` | Its user's current permissions in the org whose SSO issued it; 12 hours |
| Trusted publishing token | `gty_<id>_<secret>` | A trust policy's grants; 15 minutes by default, at most an hour |
| Protocol session | `gts_…` | Whatever minted it (OCI's bearer handshake) |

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
- **Sessions are org-scoped**: a session acts only in the org whose SSO connection issued it, so each org's IdP
  and domain rules govern access to that org. `GET /api/v1/me` lists all of the user's orgs and names the
  session's org.
- Formats accept `Bearer`, `Basic` (the credential as password), or a bare token header (cargo's style), so
  `docker login`, `.npmrc`, and cargo credentials take sessions and user-bound tokens as they take any token.

### SSO

Each org has at most one OIDC connection (issuer, client id and secret, scopes, an optional groups claim,
allowed email domains, and the role new users get). The client secret is encrypted with AES-256-GCM under
`GANTRY_ENCRYPTION_KEY`, bound to the org id, and never returned. The dashboard and Gantry each run PKCE: the
dashboard proves it started the sign-in it redeems, and Gantry proves the same to the IdP.

```mermaid
sequenceDiagram
  participant B as Browser
  participant D as Dashboard
  participant G as Gantry
  participant I as IdP
  D->>B: redirect to /auth/{org}/login?redirect_uri&state&code_challenge
  B->>G: GET /auth/{org}/login
  G->>G: check redirect_uri against GANTRY_DASHBOARD_ORIGINS, store state, nonce, PKCE verifier
  G->>B: redirect to the IdP (state, nonce, S256 challenge)
  B->>I: sign in
  I->>B: redirect to /auth/callback?code&state
  B->>G: GET /auth/callback
  G->>I: redeem code with client secret and PKCE verifier
  G->>G: verify ID token, provision user, sync teams, issue a 60 s one-time code
  G->>B: redirect to redirect_uri?code&state
  D->>G: POST /auth/token {code, code_verifier}
  G->>D: {token: gtu_…, expires_at, user}
```

- ID tokens are verified against the issuer's published keys (signature with asymmetric algorithms only, `iss`,
  `aud`, `exp`, `nbf`, `iat`, and the sign-in's `nonce`, with 60 s of clock skew). The user's email must be
  verified by the IdP and, when the connection lists allowed domains, in one of them.
- Discovery documents and key sets are cached for 15 minutes per issuer. A token signed with an unknown key id
  refetches the key set at once (the IdP rotated keys), then at most every 30 s.
- Sign-in states expire after 10 minutes and codes after 60 seconds; both are stored hashed and are single-use.
  Failures after the redirect URI is known go back to the dashboard as `?error=…&error_description=…&state=…`.
- `gantry-oidc` holds discovery, key caching, verification, and the code flow; the server's `auth` module holds
  the routes and provisioning.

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

All under `/api/v1`, authenticated with an API token or a session. Browsers on `GANTRY_DASHBOARD_ORIGINS` may call
it (and `/auth`) cross-origin.

- `GET /me`, `GET|POST /orgs`, `GET /orgs/{org}`
- `GET|POST /orgs/{org}/registries`, `GET|DELETE /orgs/{org}/registries/{registry}`
- `GET /orgs/{org}/registries/{registry}/packages`, then `/{package}` (URL-encode slashes), `/versions`,
  `/versions/{version}`, `/tags`
- `GET|POST /orgs/{org}/tokens`, `DELETE /orgs/{org}/tokens/{id}` (administrators see every token, members their own)
- `GET /orgs/{org}/members`, `PUT|DELETE /orgs/{org}/members/{user_id}`
- `GET|POST /orgs/{org}/teams`, `GET|PATCH|DELETE /orgs/{org}/teams/{team}`,
  `PUT|DELETE /orgs/{org}/teams/{team}/members/{user_id}`
- `GET|PUT|DELETE /orgs/{org}/sso`
- `GET|POST /orgs/{org}/trust-policies`, `DELETE /orgs/{org}/trust-policies/{id}`
- `GET /orgs/{org}/audit`, `GET /orgs/{org}/audit/verify`, `GET /audit`

Sign-in endpoints under `/auth` take no API credentials: `GET /auth/{org}/sso`, `GET /auth/{org}/login`,
`GET /auth/callback`, `POST /auth/token`, `POST /auth/oidc/exchange`, and `POST /auth/logout` (with the session).

## Roadmap

1. Core, Turso metadata, OCI, management API
2. npm and cargo formats
3. OIDC SSO, teams and roles, trusted publishing (this phase)
4. TanStack Start dashboard, self-hosted or hosted against any Gantry server
5. Upstream caching proxies, retention and garbage collection, SCIM, SAML, webhooks
