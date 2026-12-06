# Security and threat model

This is Carrack's threat model of record: what it protects, where trust changes hands, what can go wrong at each
boundary, what already stops it, and the gaps we know about. [SECURITY.md](../SECURITY.md) says how to report a
vulnerability. Change this document with any change that moves a boundary or a mitigation, and keep each gap here
until it is closed.

## Assets

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| Package content (images, tarballs, crates) | The bucket, `blobs/<alg>/<xx>/<hex>` | Integrity: what clients install and run. Confidentiality for private registries |
| The package index (versions, tags, digests, refs, tombstones) | The metadata store | Which bytes a name and version mean; a forged row redirects installs |
| Credentials: API tokens, sessions (`cku_`, `cks_`), trusted publishing tokens | Metadata store (SHA-256 of the secret only); clients | Act as their holder |
| Sealed secrets: SSO client secrets, upstream passwords, webhook secrets, the cloud client key | Metadata store, AES-256-GCM under the keyring, bound to the row id | Impersonate Carrack to IdPs and upstreams; forge webhooks |
| The encryption keyring and KMS data keys | `CARRACK_ENCRYPTION_KEY(S)`, or wrapped by AWS KMS / Vault | Unseal every secret above |
| Session signing keys | `session_keys` | Forge `cks_` protocol sessions |
| Audit chains | Metadata store, exported to the bucket or a SIEM | Evidence of who changed what; tamper-evident by hash chain |
| Operator credentials: database URL and password, Turso token, bucket credentials, bootstrap token | Environment, files, workload identity | Full control of the instance |
| Carrack Cloud: accounts, identities, OIDC signing keys, tenant registrations | The cloud's Postgres, keys sealed | Sign-in to every linked and hosted server |
| Release artifacts: images, binaries, the Helm chart | ghcr.io, GitHub releases | What operators deploy |

## Actors

- **Anonymous internet clients**: can reach the public listener; read public registries.
- **Authenticated users and CI** (tokens, sessions, trusted publishing): act within their grants.
- **Org administrators**: administer one org, including URLs Carrack will fetch (upstreams, SSO issuers, trust
  policy issuers, webhooks). Not trusted with the host or other orgs.
- **Instance administrators and operators**: run the server and hold its configuration; fully trusted.
- **IdPs and upstream registries**: trusted only for what they sign or for content that verifies.
- **The bucket and the metadata store**: trusted by the server that the operator configured; not exposed to clients.
- **Carrack Cloud** (linked and hosted shapes): trusted for identity; not for authorization.

## Trust boundaries

```mermaid
flowchart LR
  subgraph internet[Untrusted]
    clients[docker, npm, cargo, browsers, CI]
    upstreams[(Upstream registries)]
    receivers[Webhook receivers, SIEM]
  end
  idps[(OIDC IdPs)]
  cloud[Carrack Cloud]
  subgraph server[Registry server: carrack]
    http[HTTP: formats, /api, /auth]
    core[Authorization, audit]
    outbound[carrack_outbound]
  end
  bucket[(Bucket)]
  meta[(Metadata store)]
  clients -- B1 --> http
  http --> core
  core -- B5 --> meta
  core -- B4 --> bucket
  clients -. presigned URL, B4 .-> bucket
  outbound -- B6 --> upstreams
  outbound -- B6 --> receivers
  outbound -- B2 --> idps
  server -- B3 --> cloud
  cloud -- B2 --> idps
```

| Boundary | Between | Crosses it |
| --- | --- | --- |
| B1 | Clients and the server's listener | Every protocol request, the management API, sign-in, the dashboard's API calls |
| B2 | Carrack (server or cloud) and IdPs | Discovery, key sets, the code exchange, ID tokens, trusted publishing tokens |
| B3 | The registry server and Carrack Cloud | Registration, the OIDC code flow, `private_key_jwt` assertions, tenant lookups |
| B4 | Carrack and the bucket (and clients following presigned URLs) | Blob and upload objects, the change log, audit exports, presigned downloads |
| B5 | Carrack and the metadata store | Every row, including hashed credentials and sealed secrets |
| B6 | Carrack and upstreams and receivers chosen by org administrators | Pull-through cache fetches, webhook deliveries, audit export to an HTTP endpoint |
| B7 | The source repository and what operators deploy | Dependencies, CI, release artifacts (the supply chain) |

## Threats and mitigations

Each row is a threat, what stands against it today, and a gap where one is known (numbered in [Known gaps](#known-gaps)).

### B1: clients and the listener

| Threat | Mitigation | Gap |
| --- | --- | --- |
| Credential theft from storage | Only SHA-256 of a token's secret is stored; tokens can expire and be limited to CIDRs; revocation is immediate | |
| Credential guessing and stuffing | Secrets are 40 random alphanumeric characters (about 238 bits); `CARRACK_AUTH_FAILURE_RATE_LIMIT` per IP and per credential | Limits are per replica (G1) |
| Privilege escalation across orgs, registries, or packages | Every check through `Principal::can`; user-bound tokens intersect with the owner's live permissions; sessions are org-scoped | |
| Malformed or hostile protocol input (manifests, packuments, publish framing, paths, ranges) | Parsers validate names, digests, versions, and framing; body limits per document type; content is hashed and checked against declared digests, `integrity`, and `shasum` before it is recorded; the parsers are fuzzed (`fuzz/`, nightly CI) | Package contents are not checked against their metadata (G2) |
| Replacing a published version | Versions are immutable; republish is a conflict; npm and cargo tombstones keep deleted numbers taken | OCI tags move by design |
| Resource exhaustion | Body limits, upload slots, request and body idle timeouts, API rate limit | Rate limits per replica (G1); no per-org storage quota (G3) |
| Published content acting as a page of the registry's origin (stored XSS through a POM, a tarball's README, an uploaded HTML file) | Every registry route (OCI, npm, cargo, PyPI, Go, Maven) answers with `X-Content-Type-Options: nosniff`; files (any response that is not JSON, HTML, XML, or plain text Carrack generated) also get `Content-Security-Policy: sandbox` and `Content-Disposition: attachment`, and stored files are served under their format's binary type (`application/octet-stream` for Maven and PyPI). The management API's JSON is not a registry route and is left alone | Presigned redirects (`CARRACK_STORAGE_REDIRECTS=on`) are served by the bucket, on its origin, with the headers the bucket sends |
| Browser attacks on the dashboard and API | CORS and SSO redirect URIs only for `CARRACK_DASHBOARD_ORIGINS`; the dashboard sends a nonce CSP whose `connect-src` is parsed origins; credentials sit in `sessionStorage`, not cookies, so there is no ambient authority to forge | A script injected into the dashboard could read the tab's session (G4) |
| Sniffing credentials in transit | TLS is terminated in front of Carrack (ingress, load balancer, Fly) | Carrack serves plain HTTP and does not refuse an `http://` public URL (G5) |
| Spoofed client IP in audit and CIDR checks | `X-Forwarded-For` is used only with `CARRACK_TRUST_PROXY_HEADERS` | Turning it on without a proxy that overwrites the header lets clients choose their IP (documented) |
| First-run takeover | The setup token is logged once, lives an hour, is single use, and exists only while the instance has no administrator | Anyone with log access in that hour can claim the instance |

### B2: IdPs and trusted publishing

| Threat | Mitigation | Gap |
| --- | --- | --- |
| Forged or replayed ID tokens | Signature with asymmetric algorithms only; `iss`, `aud`, `exp`, `nbf`, `iat`, `nonce`; 60 s skew; PKCE on both legs; single-use hashed states and codes | |
| Account takeover by email | Users are keyed by `(issuer, subject)`; emails must be verified; per-org SSO sessions only act in that org; invitations only accept trusted IdPs | |
| Trusted publishing from someone else's CI | Policies must pin an owner (numeric ids preferred) with literal text; audience defaults to the public URL; short-lived tokens; the workload is audited | Name-based pins survive a rename and re-registration (documented; ids recommended) |
| IdP key rotation abuse (refetch storms) | Key sets cached 15 minutes, refetched on an unknown `kid` at most every 30 s | |
| SSRF through issuer URLs | Issuers, `jwks_uri`, and token endpoints go through `carrack_outbound` (B6) | |

### B3: the registry server and Carrack Cloud

| Threat | Mitigation | Gap |
| --- | --- | --- |
| A tenant claiming someone else's URL | Registration answers a challenge at `{public_url}/cloud/challenge` with `HMAC(token, nonce)`; the callback goes through `carrack_outbound` | |
| Stolen client credentials | `private_key_jwt` with the key sealed on the server; assertions live at most five minutes and their `jti` is accepted once; key sets rotate | |
| The cloud granting access on a server | Identity only: authorization stays on each server, from its own memberships and grants | |
| Company SSO signing in other people's addresses | Domains are verified by TXT record and belong to one company; only verified emails at them are accepted | Verified company domains do not yet force company SSO for their users |
| Email-link abuse | Single use, 15 minutes, behind a button; rate limited per address and per client address; the same answer whether or not a link was sent | SMTP delivery is not tested against a real server |
| Taking over an account with two-factor authentication | A sign-in with GitHub, Google, or an email link counts as signed out until the second factor passes, and then gets a new session id and secret (`__Host-` cookie over HTTPS); an identity the first factor names is linked only then. Adding a factor or a way to sign in, removing one, or regenerating recovery codes needs a current code or a passkey confirmed in the last five minutes from the same browser session. Wrong codes count per session and per account (an account-wide cap stops authenticator codes, never recovery codes or passkeys, so the owner keeps a way in). Recovery codes are stored as digests keyed with the encryption key | Revoking a cloud session ends its server sessions within 60 seconds (servers cache the cloud's answer a minute), and not at all while a server cannot reach the cloud: servers keep sessions then rather than sign everyone out |
| A company's SSO skipping a person's own second factor | By design: once a company verifies a domain, its IdP signs in every account with an email at that domain, including accounts created before the company with GitHub or an email link and their own two-factor authentication, and those sign-ins are not asked for a second factor (`amr` says `sso`). The company controls the domain's mailboxes, so it could take over those accounts through email links anyway | Org administrators who want a second factor from every member should require it in their IdP |

### B4: the bucket

| Threat | Mitigation | Gap |
| --- | --- | --- |
| Tampered blobs in the bucket | Content is addressed by digest; clients verify digests, `integrity`, and `cksum` themselves | Carrack does not re-verify blobs it reads back (G6) |
| Presigned URL leakage | Signed for one object and `GET`, short TTL (`CARRACK_STORAGE_REDIRECT_TTL`, 5 minutes); issued only after authorization | A CDN that caches by path serves blobs to anyone who knows the digest (documented) |
| Bucket credentials leaking | Workload identity recommended (no static keys, [secrets.md](secrets.md)); file references reload | |
| A second writer forking the change log | Conditional writes fence the bucket change log to one writer | |
| Tampering with exported audit objects | Objects are create-only; `carrack audit verify-export` recomputes every hash and checks names, dates, order, and overlap | A bucket without object lock lets someone with write access delete the newest objects; compare the head with the API |
| Hostile responses from the storage endpoint | object_store parses S3/Azure XML (quick-xml 0.41, advisories fixed) | The endpoint is the operator's; it is trusted for availability |

### B5: the metadata store

| Threat | Mitigation | Gap |
| --- | --- | --- |
| Database read access exposing credentials | Token secrets are hashed; SSO, upstream, and webhook secrets are sealed with the keyring (bound to the row id); KMS-wrapped data keys keep the root key out of Carrack | A database reader sees package names, emails, and audit details |
| Silent tampering with history | Per-org hash chains; `/audit/verify`; continuous export to the bucket or a SIEM | Someone with write access can rewrite a chain from any point and recompute hashes; exports kept elsewhere are the check (G7) |
| SQL injection | Queries are parameterized (sqlx, Turso statements); search terms are bound, not interpolated | |
| Two writers on one embedded database | The bucket log fences writers; Turso Cloud sync and embedded Turso document one replica | Turso Cloud sync does not fence a second writer (documented in the architecture) |

### B6: upstreams and receivers chosen by org administrators

| Threat | Mitigation | Gap |
| --- | --- | --- |
| SSRF to metadata services, loopback, or the private network | `carrack_outbound` admits only globally routable addresses, judges IPv4-in-IPv6 forms, checks at connect time (rebinding), limits redirects and never downgrades to http, and refuses on save; `CARRACK_OUTBOUND_ALLOW_CIDRS` widens it deliberately | |
| A hostile upstream serving altered content | Every fetched blob, manifest, tarball, and crate is verified against its digest, `integrity`/`shasum`, or `cksum` before it is stored or the last byte reaches the client; credentials go only to the upstream's own origin | The upstream itself chooses which digest a tag or version names (G8) |
| A hostile upstream exhausting resources | Manifests are read up to 4 MiB; upstream failures time out; concurrent fetches of one object share one request | Packuments and index files have no size cap of their own beyond the request timeout (G9) |
| Webhook forgery and replay at receivers | HMAC-SHA256 over `<t>.<body>` with a per-webhook secret, `Carrack-Event-Id` for deduplication, a documented tolerance check | |
| Webhook secrets leaking | Shown once, sealed, rotated with overlap | |

### B7: the supply chain

| Threat | Mitigation | Gap |
| --- | --- | --- |
| A vulnerable or malicious dependency | `Cargo.lock` and the dashboard's and homepage's `pnpm-lock.yaml` committed and installed frozen; `cargo deny` (advisories, licenses, bans, sources: crates.io only) and `pnpm audit` (dashboard and site) on every pull request and daily; Dependabot for cargo, npm (dashboard and site), Actions, and Docker; CodeQL for the TypeScript and Rust | Accepted advisories are listed in `deny.toml` with reasons |
| A compromised GitHub Action | Every third-party action is pinned by commit SHA; workflows default to `contents: read` and jobs ask for what they need; zizmor audits the workflows | |
| Vulnerable base images and crates in shipped binaries | Distroless runtime images pinned by digest; rustup pinned and checksummed; binaries built with cargo-auditable so scanners see their crates; Trivy scans each built image (OS packages and Rust crates) and fails on fixable critical and high findings | Accepted findings live in `.trivyignore` with a reason and an expiry date |
| Tampered release artifacts | Images signed with cosign (keyless) with BuildKit SBOM and SLSA provenance and a GitHub attestation; binaries covered by a signed `SHA256SUMS` and attestations; the chart signed and attested in ghcr.io; [releasing.md](releasing.md#verifying-a-release) has the commands | Builds are not bit-for-bit reproducible (G10) |
| A malicious pull request reaching secrets | No workflow runs on `pull_request_target`; pull requests get read-only tokens and no secrets | |

## Known gaps

Findings from the review that wrote this document. Each is open unless marked.

| # | Gap | Severity | Suggested fix |
| --- | --- | --- | --- |
| G1 | Rate limits (API and failed authentication) are counted per replica, so N replicas allow N times the budget | Low | A shared counter in Postgres or a proxy-level limit for multi-replica deployments |
| G2 | Carrack stores `.crate` files and npm tarballs without opening them: a crate whose `Cargo.toml` names another crate or version, or an npm tarball whose `package.json` differs from the published manifest ("manifest confusion"), is accepted. crates.io checks the former; npmjs does not check the latter | Medium | Read the `.crate`'s `Cargo.toml` and the tarball's `package.json` at publish and refuse mismatches (a size-limited, fuzzed tar/gzip reader) |
| G3 | No storage quota per org or registry: an authenticated publisher can fill the bucket | Low | Quotas on blob bytes per org, checked when linking |
| G4 | The dashboard keeps the session token in `sessionStorage`, readable by any script that runs on the page; the CSP (nonces, parsed `connect-src`) is what keeps scripts out | Low | Short-lived tokens with refresh, or an HttpOnly cookie session with CSRF tokens |
| G5 | Carrack does not terminate TLS and accepts an `http://` `CARRACK_PUBLIC_URL` outside loopback, so a misconfigured deployment sends tokens in clear | Low | Warn at startup (or refuse without an override) when the public URL is `http` on a non-loopback host |
| G6 | Blobs read back from the bucket are not re-hashed before serving, so a bucket writer can change content under a digest; clients that verify (docker, npm, cargo do) reject it | Low | Optional verify-on-read for local and untrusted buckets |
| G7 | The audit hash chain is tamper-evident only against someone who cannot also rewrite every later event; an attacker with database write access can recompute it | Medium | Anchor chain heads outside the database (signed heads, the bucket export with object lock, or a transparency log) |
| G8 | A pull-through cache trusts its upstream for which digest a tag or version means; there is no signature check | Medium | Signature-required pulls (in progress in another crew) |
| G9 | Upstream packuments and index files are read whole with no size limit of their own | Low | Cap them like manifests (`MANIFEST_LIMIT`) |
| G10 | Release builds are not verified to be reproducible (timestamps in archives and images, cargo's paths) | Low | `SOURCE_DATE_EPOCH`, `--remap-path-prefix`, and a CI job that builds twice and compares |
| G11 | npm publishes did not validate the version (any string became a version and a tarball file name) | Low | **Fixed**: versions must be semver, as npmjs requires |
| G12 | `webhook::verify_signature` overflowed on extreme timestamps (found by fuzzing): a panic with debug assertions, and with wrapping arithmetic `t=-9223372036854775808` passed the freshness check | Low | **Fixed**: the difference is computed without overflow |

## Processes

- **Reporting**: [SECURITY.md](../SECURITY.md), through private GitHub security advisories.
- **Dependencies**: Dependabot opens weekly update pull requests (grouped minor and patch updates) and security
  updates; `cargo deny check` and `pnpm audit` gate every pull request that touches the crates' manifests or the
  package they audit, and run on `main` and daily, so a new advisory against `main` shows up without a code change.
  An accepted advisory goes into `deny.toml` (or the dashboard's `pnpm.auditConfig`) with its reason.
- **Code scanning**: CodeQL (JavaScript/TypeScript, Rust, and the workflows) on pull requests that change that
  language, `main`, and weekly; OpenSSF Scorecard on `main` and weekly; zizmor over the workflows on every pull
  request that touches `.github/`.
- **Images**: every pull request that changes an image's inputs builds it (all three on `main` and daily) and
  scans it with Trivy; the build fails on critical or high findings that have a fix. An accepted finding goes into
  `.trivyignore` with its reason and an `exp:` date, after which it fails again.
- **Scorecard exceptions**: the e2e scripts in `scripts/` install test clients (npm packages, cargo crates)
  without pinned hashes; they run only in CI and on developer machines, never in a release. Accepted advisories
  are repeated in `osv-scanner.toml` so Scorecard and OSV-Scanner agree with `deny.toml`.
- **Fuzzing**: `fuzz/` holds cargo-fuzz targets for every parser that sees untrusted input (below); CI runs each
  for a short while nightly and on pull requests that touch them; `scripts/fuzz.sh` runs them locally.

| Target | Input |
| --- | --- |
| `oci_manifest` | Manifests, indexes, and artifacts pushed by tag or digest, then read back (referrers, contents) |
| `oci_route` | `/v2/` paths (names, tags, digests, sessions, pagination) and `Range` headers; `Digest` parsing |
| `npm_document` | `npm publish` documents (attachments, integrity) and packument edits (deprecate, unpublish, dist-tags) |
| `npm_route` | Paths under an npm mount, scoped names, revisions, search and audit bodies |
| `cargo_publish` | cargo's publish framing and metadata (the `.crate`'s index line), then the index and download |
| `go_module` | Go module zips (the module zip rules and `h1:` hashes), go.mod files, case-encoded paths and versions, and checksum database records and notes |
| `upstream` | What caches parse from upstreams: OCI manifests and bearer challenges, npm packuments and search, cargo `config.json` and index files, and the downloads they lead to |
| `config_file` | The `carrack` TOML config file, parsed into the real settings and rendered as `config check` does |
| `audit_export` | `carrack audit verify-export` over exported objects, raw or valid chains with corruption |
| `webhook_signature` | `Carrack-Signature` headers as a receiver verifies them |

Carrack never opens npm tarballs or `.crate` archives (G2), so there is no tarball reader to fuzz; the targets cover
what is parsed from them: the base64 attachment and its hashes, and the publish metadata.

## Repository settings

Some controls are GitHub settings rather than files, and an administrator turns them on:

| Setting | Where | Why |
| --- | --- | --- |
| Private vulnerability reporting | Settings → Code security | The reporting channel SECURITY.md points to |
| Dependabot alerts and security updates | Settings → Code security | Security pull requests as soon as an advisory is published |
| Require actions pinned to a full-length commit SHA | Settings → Actions → General | Keeps new workflows pinned, as zizmor checks |
| Branch protection (or a ruleset) on `main` requiring the `ci-ok` check | Settings → Rules | Scorecard's Branch-Protection and Code-Review checks; changes reach `main` only through reviewed, green pull requests |

Pull requests run only the jobs whose paths they touch (each workflow's `changes` job holds the filters, and a
change to a workflow runs all of it); pushes to `main` and the scheduled runs run everything. Require `ci-ok`
rather than individual jobs: it always runs and fails only when a CI job failed or was cancelled, while a filtered
matrix entry never reports at all and would leave a pull request waiting.
