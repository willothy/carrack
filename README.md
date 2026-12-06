# carrack

A package and container registry in a box: one container, backed by object storage, serving private OCI
(container), npm, cargo, PyPI, Go module, Maven, and LuaRocks registries with fine-grained tokens and a tamper-evident audit log.

Status: OCI is implemented and passes the OCI distribution-spec conformance suite; npm, cargo, PyPI, Go, and LuaRocks registries work
with the real npm, cargo, pip, uv, twine, poetry, go, and luarocks CLIs, and Maven registries with mvn, Gradle, and coursier. People sign in with OIDC or SAML 2.0 SSO (which an org can require for its
verified email domains), get permissions from org roles and teams (synced
from IdP groups or provisioned over SCIM), can be suspended with immediate effect, and CI publishes with trusted publishing. Metadata lives in an embedded Turso database, made
durable by a change log in the storage bucket or by Turso Cloud sync, or in Postgres for several replicas. Any
registry can instead be a pull-through cache of Docker Hub (or another OCI registry), npmjs, crates.io, pypi.org,
proxy.golang.org (checked against sum.golang.org), Maven Central, or luarocks.org, and OCI
registries can require cosign signatures (key pairs or keyless Sigstore) on pull. Carrack
Cloud (`carrack-cloud`, in `crates/cloud`) can be every server's identity provider: one account (GitHub, Google, an
email link, or company SSO) across the hosted service and self-hosted servers linked to it. A web dashboard lives in `dashboard/`; see
[docs/architecture.md](docs/architecture.md) for the design.

## Run it

Releases publish multi-arch (amd64 and arm64) distroless images, `ghcr.io/willothy/carrack`,
`ghcr.io/willothy/carrack-cloud`, and `ghcr.io/willothy/carrack-dashboard`, signed with cosign, and `carrack` and
`carrack-cloud` binaries for Linux (glibc and static musl) and macOS (arm64) on the
[GitHub releases](https://github.com/willothy/carrack/releases). [deploy/](deploy/README.md) has Docker Compose files,
a Helm chart, and Fly.io and Vercel configs, with which metadata backends allow more than one replica.

```sh
docker run -p 8080:8080 -v carrack-data:/data \
  -e CARRACK_DEFAULT_ORG=acme \
  -e CARRACK_PUBLIC_URL=https://registry.example.com \
  -e CARRACK_STORAGE_URL=s3://my-bucket/carrack \
  -e AWS_REGION -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  ghcr.io/willothy/carrack
```

On its first start an empty server logs a setup URL and a one-time setup token, valid for an hour. Open
`https://registry.example.com/setup`, enter the token, and keep the instance administrator token it shows
(`export CARRACK_TOKEN=cky_…`, as the examples below use it). The dashboard's `/setup` does the same and goes on to
create the first org and connect its single sign-on; the first person to sign in through it within the hour becomes
an instance administrator. Instance administrator is a role people hold: they grant and revoke it to each other under
Instance → Administrators (`GET /api/v1/instance/admins`, `PUT`/`DELETE /api/v1/instance/admins/{user}`, audited), and
it applies to their dashboard sessions. API tokens, the setup one included, are for the CLI and automation; the
dashboard never signs in with one. For automation, set
`CARRACK_BOOTSTRAP_TOKEN` to a token from `carrack token generate` instead (and `CARRACK_BOOTSTRAP_TOKEN_EXPIRES=24h`),
then revoke it once setup is done. On AWS, GCP, Azure, or Fly, leave out the access keys and use the platform's
workload identity ([docs/secrets.md](docs/secrets.md#keyless-bucket-access)).

To build the image yourself, `docker build -t carrack .` (see [docs/releasing.md](docs/releasing.md#how-it-builds)
for multi-arch builds and the binaries).

Create a registry and a scoped token, then push:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "containers", "format": "oci"}'

curl -X POST https://registry.example.com/api/v1/orgs/acme/tokens \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"name": "ci", "grants": [{"registries": "containers", "packages": "team-*", "actions": ["read", "write"]}]}'

docker login registry.example.com -u ci   # password: the token's secret
docker push registry.example.com/acme/containers/team-api:v1
```

### npm

For npm, create a registry with `"format": "npm"` and point `.npmrc` at it with a token (`npm login` is not used):

```ini
registry=https://registry.example.com/npm/acme/js/
//registry.example.com/npm/acme/js/:_authToken=cky_...
```

To send only one scope to Carrack, use `@acme:registry=https://registry.example.com/npm/acme/js/` instead of
`registry=`. Then `npm publish`, `npm install`, `npm view`, `npm search`, `npm audit`, `npm dist-tag`,
`npm deprecate`, and `npm unpublish` work as usual. As on npmjs, an unpublished version number cannot be published
again (nor can a cargo version deleted through the API or by retention), and an edit made against a stale `_rev` (two people deprecating at once) is refused with 409. A hosted
registry has no advisory database, so `npm audit` reports nothing; a pull-through cache of npmjs passes audits to
npmjs. Who may publish comes from Carrack grants, so `npm owner`, `npm access`, and `npm star` explain that instead.

### Cargo

Create a registry with `"format": "cargo"` (for example `crates`), then point cargo at its sparse index in
`~/.cargo/config.toml`. Cargo needs a credential provider for registries that require authentication:

```toml
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+https://registry.example.com/cargo/acme/crates/index/"
```

```sh
cargo login --registry acme   # paste a Carrack token with read and write on the registry
cargo publish --registry acme
cargo yank --registry acme my-crate --version 0.1.0
```

Depend on published crates with `my-crate = { version = "0.1", registry = "acme" }`. Public registries
skip `auth-required`, so reads work without a token.

### PyPI

Create a registry with `"format": "pypi"` (for example `py`). Clients authenticate as `__token__` with a Carrack
token as the password:

```sh
pip install --index-url "https://__token__:$CARRACK_TOKEN@registry.example.com/pypi/acme/py/simple/" my-package
uv pip install --index-url "https://__token__:$CARRACK_TOKEN@registry.example.com/pypi/acme/py/simple/" my-package
TWINE_USERNAME=__token__ TWINE_PASSWORD=$CARRACK_TOKEN \
  twine upload --repository-url https://registry.example.com/pypi/acme/py/legacy/ dist/*
uv publish --publish-url https://registry.example.com/pypi/acme/py/legacy/ --token "$CARRACK_TOKEN"
```

The index speaks PEP 503 HTML and PEP 691 JSON, with `requires-python`, yanks, and wheel METADATA files (PEP 658).
As on PyPI, a filename is uploaded once, and a deleted filename never again. Releases are yanked and deleted with
`POST .../pypi/acme/py/projects/<project>/<version>/yank` and `DELETE .../projects/<project>/<version>`.
[docs/formats/pypi.md](docs/formats/pypi.md) has the setup for poetry, uv projects, `.netrc`, and CI.

### Go modules

Create a registry with `"format": "go"` (for example `mods`) and put it in `GOPROXY`; the token goes in `~/.netrc`
(or `GOAUTH`) as the password, over HTTPS. Go has no publish command, so `carrack go publish` zips a module the way
the go command does, checks it, and uploads it:

```sh
go env -w GOPROXY=https://registry.example.com/go/acme/mods,https://proxy.golang.org GOPRIVATE=example.com/acme GONOPROXY=none
printf 'machine registry.example.com\nlogin go\npassword %s\n' "$CARRACK_TOKEN" >>~/.netrc
CARRACK_TOKEN=... carrack go publish --registry https://registry.example.com/go/acme/mods --version v1.2.0 .
go get example.com/acme/greet@v1.2.0
```

Versions are immutable (retract them in a newer go.mod), and deleted version numbers are never reused.
[docs/formats/go.md](docs/formats/go.md) covers client setup, the zip rules, CI with trusted publishing, and caches.

### Maven and Gradle

Create a registry with `"format": "maven"` (for example `jvm`); its URL is
`https://registry.example.com/maven/acme/jvm`. Maven and Gradle authenticate with Basic auth: any username, and a
Carrack token as the password (trusted publishing's short-lived tokens work the same way).

```xml
<!-- ~/.m2/settings.xml -->
<servers><server><id>acme-jvm</id><username>ci</username><password>${env.CARRACK_TOKEN}</password></server></servers>
<!-- pom.xml: <distributionManagement> and <repositories> name the same id and URL -->
<repository><id>acme-jvm</id><url>https://registry.example.com/maven/acme/jvm</url></repository>
```

`mvn deploy`, `gradle publish` (`maven-publish`, Kotlin or Groovy DSL), sbt, and coursier work as with any Maven
repository. Carrack generates `maven-metadata.xml` and every checksum (MD5, SHA-1, SHA-256, SHA-512), checks the
checksums clients upload, keeps snapshots as timestamped builds, and refuses to overwrite a release or deploy a
deleted release again. See [docs/formats/maven.md](docs/formats/maven.md) for client setup.
### LuaRocks

Create a registry with `"format": "luarocks"` (for example `rocks`). It is a rocks server at
`https://registry.example.com/luarocks/acme/rocks`, and `luarocks upload` takes a Carrack token as its API key:

```sh
luarocks upload --server=https://registry.example.com/luarocks/acme/rocks --api-key=$CARRACK_TOKEN my-rock-1.0-1.rockspec
luarocks install --server=https://token:$CARRACK_TOKEN@registry.example.com/luarocks/acme/rocks my-rock
```

LuaRocks sends no token header when it downloads, so a private registry takes the token in the server URL. Binary
rocks are added with a plain `PUT`, revisions are immutable, and `manifest-5.1` through `manifest-5.4` list only the
rocks that Lua version can use. See [docs/formats/luarocks.md](docs/formats/luarocks.md).

### Pull-through caches

A registry with an `upstream` is a read-only cache of another registry: clients read from Carrack, Carrack fetches
what it does not have yet, and everything it fetched keeps working when the upstream is down. Route all dependency
traffic through Carrack with one cache per upstream:

```sh
api() { curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' -d "$1"; }
api '{"slug": "hub", "format": "oci", "upstream": {"url": "https://registry-1.docker.io",
      "username": "dockerhub-user", "password": "dckr_pat_...", "ttl": "10m"}}'
api '{"slug": "npmjs", "format": "npm", "upstream": {"url": "https://registry.npmjs.org"}}'
api '{"slug": "crates-io", "format": "cargo", "upstream": {"url": "https://index.crates.io"}}'
api '{"slug": "pypi-org", "format": "pypi", "upstream": {"url": "https://pypi.org/simple"}}'
api '{"slug": "central", "format": "maven", "upstream": {"url": "https://repo1.maven.org/maven2"}}'
api '{"slug": "golang", "format": "go", "upstream": {"url": "https://proxy.golang.org"}}'
api '{"slug": "luarocks-org", "format": "luarocks", "upstream": {"url": "https://luarocks.org"}}'
```

- `docker pull registry.example.com/acme/hub/alpine:3.20` (official images get Docker Hub's `library/` prefix;
  `acme/hub/bitnami/redis` is `bitnami/redis`). Any OCI registry works as an upstream (GHCR, ECR, Quay).
- npm: `registry=https://registry.example.com/npm/acme/npmjs/` in `.npmrc`, as for any Carrack npm registry.
- LuaRocks: list `https://registry.example.com/luarocks/acme/luarocks-org` in `rocks_servers` after your own
  registries ([docs/formats/luarocks.md](docs/formats/luarocks.md#pull-through-cache-of-luarocksorg)).
- cargo: replace crates.io in `~/.cargo/config.toml` (with the `cargo:token` credential provider above, and the
  token in `CARGO_REGISTRIES_CRATES_IO_PROXY_TOKEN` or `cargo login --registry crates-io-proxy`):

  ```toml
  [registries.crates-io-proxy]
  index = "sparse+https://registry.example.com/cargo/acme/crates-io/index/"

  [source.crates-io]
  replace-with = "crates-io-proxy"
  ```
- pip and uv: `--index-url https://__token__:<token>@registry.example.com/pypi/acme/pypi-org/simple/`.
- Maven: a `<mirror>` with `<mirrorOf>central</mirrorOf>` and the URL `https://registry.example.com/maven/acme/central`
  in `settings.xml`; Gradle: `maven { url = uri("https://registry.example.com/maven/acme/central") }`.
- go: `GOPROXY=https://registry.example.com/go/acme/golang`; go.mod files and zips are checked against
  sum.golang.org (`CARRACK_GO_SUMDB`) before they are cached (see [docs/formats/go.md](docs/formats/go.md)).

Tags, packuments, index files, and PyPI project pages are revalidated with the upstream once they are older than
`ttl` (default `5m`); manifests by digest, layers, tarballs, `.crate` files, and Python distributions are fetched
once, verified against their digest, `integrity`, `cksum`, or `sha256`, and kept. Responses say how they were served in `x-carrack-cache`: `hit`, `miss`,
`revalidated`, or `stale` (the upstream could not be reached). Cached content is ordinary versions, so the
dashboard lists it, each newly cached version is audited (`version.cache`, actor `system`), and retention
policies prune it. Upstream passwords need an encryption key (`CARRACK_ENCRYPTION_KEYS` or `CARRACK_KMS_KEY`) and are never returned. Publishing to a cache is
refused.

Upstreams (and SSO and trust policy issuers) must be public addresses: Carrack refuses loopback, private, link-local
(cloud metadata), and other special ranges when the URL is saved and again on every connection and redirect. To
proxy an internal registry, allow its range with `CARRACK_OUTBOUND_ALLOW_CIDRS=10.20.0.0/16`.

### Signed images

An OCI registry can require cosign signatures on pull. Start in audit mode, see what would be refused, then enforce:

```sh
curl -X PUT https://registry.example.com/api/v1/orgs/acme/registries/containers/signature-policy \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' -d "$(jq -n --rawfile pem cosign.pub '{
    mode: "audit",                       # or "enforce"
    repositories: "prod/*",              # optional; default every repository
    keys: [{name: "ci-2026", pem: $pem}],
    identities: [{issuer: "https://token.actions.githubusercontent.com",
                  subject_regex: "https://github\\.com/acme/.*/\\.github/workflows/release\\.yml@refs/tags/.*"}]
  }')"
curl https://registry.example.com/api/v1/orgs/acme/registries/containers/signature-policy/violations \
  -H "Authorization: Bearer $CARRACK_TOKEN"

cosign sign --key cosign.key registry.example.com/acme/containers/prod/api@sha256:…   # by digest; or keyless in CI
```

Both cosign layouts count: v3 bundles stored as OCI 1.1 referrers and legacy `sha256-<digest>.sig` tags, signed with
a key the policy lists or keyless by a Fulcio identity it trusts (logged in Rekor, checked through the signed entry
timestamp or inclusion proof, and timestamped). Verification is offline, against Sigstore's public-good trust root
built into Carrack or `CARRACK_SIGNATURE_TRUSTED_ROOT` (a private or air-gapped Sigstore), and its verdict is cached
per manifest and policy revision, so a pull costs two metadata reads. An unsigned pull gets `DENIED` naming the
policy and an audit event (`signature.deny`, or `signature.violation` in audit mode); signatures and attestations
of images in the repository stay pullable so clients can verify. Accounts that can push may fetch an unsigned image
by digest in order to sign it (so sign with `cosign sign <image>@<digest>`), audited as `signature.bypass`; by tag
they are refused like anyone. Pull-through caches fetch the upstream's signatures and apply their own policy. The dashboard
edits the policy under the registry's settings and badges each image version. Details in
[docs/architecture.md](docs/architecture.md#signed-images).

### SSO, teams, and trusted publishing

Set an encryption key (`CARRACK_ENCRYPTION_KEYS=k1=$(openssl rand -base64 32)`, or `CARRACK_KMS_KEY`) and
`CARRACK_DASHBOARD_ORIGINS`, register
`https://registry.example.com/auth/callback` as a redirect URI at your IdP, then connect the org:

```sh
curl -X PUT https://registry.example.com/api/v1/orgs/acme/sso \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"issuer": "https://login.example.com", "client_id": "carrack", "client_secret": "…",
       "scopes": ["openid", "email", "profile", "groups"], "groups_claim": "groups",
       "allowed_domains": ["example.com"], "default_role": "member"}'

# Members of the IdP group "platform" get these grants at every sign-in.
curl -X POST https://registry.example.com/api/v1/orgs/acme/teams \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "platform", "idp_group": "platform",
       "grants": [{"registries": "containers", "actions": ["read", "write"]}]}'
```

For SAML 2.0 instead, give the IdP Carrack's SP metadata (`https://registry.example.com/auth/acme/saml/metadata`,
also its entity id; the ACS is `…/auth/acme/saml/acs`), then connect it by its metadata URL (or upload the XML as
`metadata_xml`). Responses must be signed; every signing certificate in the metadata is trusted, so key rollovers
keep working, and saving again refetches the URL. The dashboard's single sign-on page does the same, and its
**Test connection** runs a sign-in that shows what the IdP asserted:

```sh
curl -X PUT https://registry.example.com/api/v1/orgs/acme/sso \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"protocol": "saml", "metadata_url": "https://idp.example.com/saml/metadata",
       "email_attribute": "email", "groups_attribute": "groups", "allowed_domains": ["example.com"]}'
```

To require SSO for an email domain, verify it with a DNS TXT record, then turn on enforcement. People at the domain
can then reach the org only through its SSO, and sessions they started another way stop working there:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/sso/domains -d '{"domain": "example.com"}' \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json'   # returns the TXT record
curl -X POST https://registry.example.com/api/v1/orgs/acme/sso/domains/example.com/verify -H "Authorization: Bearer $CARRACK_TOKEN"
curl -X PUT https://registry.example.com/api/v1/orgs/acme/sso/enforcement -d '{"enforced": true}' \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json'
```

People sign in through the dashboard and get a session (`cku_…`) that works with the API and with docker, npm,
and cargo. Tokens they create are bound to them and never do more than they can. For CI, add a trust policy and
exchange the job's OIDC token instead of storing a secret:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/trust-policies \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"name": "release", "issuer": "https://token.actions.githubusercontent.com",
       "audience": "https://registry.example.com",
       "claims": {"repository_id": "123456789", "ref": "refs/heads/main"},
       "grants": [{"registries": "js", "actions": ["read", "write"]}]}'

# In the GitHub Actions job (permissions: id-token: write):
jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://registry.example.com" | jq -r .value)
curl -s https://registry.example.com/auth/oidc/exchange -H 'content-type: application/json' \
  -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token   # a cky_ token for 15 minutes
```

### Carrack Cloud

Instead of per-org SSO, a server can sign everyone in through Carrack Cloud. Create a tenant in the cloud (the
dashboard's Self-host area, or `POST /v1/tenants`), then start the server with its registration token:

```sh
docker run -p 8080:8080 -v carrack:/data \
  -e CARRACK_PUBLIC_URL=https://registry.acme.com -e CARRACK_ENCRYPTION_KEYS="k1=$(openssl rand -base64 32)" \
  -e CARRACK_CLOUD_URL=https://cloud.carrack.dev -e CARRACK_CLOUD_REGISTRATION_TOKEN=ckr_… carrack
```

On startup the server registers its public URL and a public key it just made (the cloud calls it back to check it
answers there, so the URL must be reachable from the cloud), keeps the private key encrypted, and retries with
backoff until the cloud accepts. No secret is shared: the server proves itself with short-lived signed assertions
(`private_key_jwt`). Then:

- Signing in creates the user but grants nothing. People get in through invitations
  (`POST /api/v1/orgs/acme/invitations {"email", "role", "teams"}`, accepted by the invitee) or an org's auto-join
  domains (`PUT /api/v1/orgs/acme/domains {"domains": [{"domain": "acme.com", "role": "member"}]}`).
- One session works in every org the person belongs to on that server. Members, teams, roles, and tokens stay on
  the server, as do audit events.
- Per-org SSO is off; companies connect their OIDC or SAML IdP at Carrack Cloud (`PUT /v1/companies/{id}/sso`),
  and with `PUT /v1/companies/{id}/enforcement` their verified domains can sign in only that way. An org can
  still require SSO for its verified domains: then only sessions from the company's SSO act in it.
- Invitations and auto-join domains also work with per-org SSO: signing in through an org's
  connection accepts that org's invitation (even outside its allowed domains), and a matching domain sets the new
  member's role.

The hosted server is the same binary with `CARRACK_CLOUD_PRIMARY=true` and static client credentials; there, any
signed-in person may create an org. Run the cloud itself with `carrack-cloud` (Postgres, see below).

To keep sign-ups closed, set `CARRACK_CLOUD_SIGNUP_ALLOWLIST` on the cloud to the emails (`ada@example.com`) and
domains (`@example.com`) that may create accounts: every sign-in method checks the provider's verified email against
it, existing accounts keep signing in, and sign-in links go only to listed addresses and existing accounts. The cloud
answers `/healthz` (liveness) and `/readyz` (its database answers). The hosted platform Carrack runs is described in
[docs/operations/cloud-production.md](docs/operations/cloud-production.md).

#### Two-factor authentication and sessions

Carrack Cloud accounts can turn on two-factor authentication in the dashboard under Account → Sign-in & security: an
authenticator app (TOTP; each 30-second code works once), passkeys and security keys (WebAuthn), and ten single-use
recovery codes, shown once when the first factor is added. After that, signing in with GitHub, Google, or an email link
asks for a code or a passkey, and passing it replaces the browser's session with a new one. Adding a factor or
a way to sign in, removing one, or regenerating codes needs a current code, or a passkey on the cloud's
`/account/verify` page, which lets that browser change the account for five minutes. Over HTTPS the session cookie is
`__Host-carrack_cloud`. Wrong codes are limited to 5 per 15 minutes
and 20 per day per browser session or token, so someone holding only the first factor spends their own attempts, and
to 100 a day across the account, after which authenticator codes stop being checked but recovery codes and passkeys
still work. Signing in through a company's single sign-on at Carrack Cloud is not asked for a second factor: the
company's identity provider decides that, and the ID token's `amr` says how the person signed in. That includes
accounts at the company's verified domain created before it, with their own two-factor authentication: the company
controls those mailboxes anyway ([docs/security.md](docs/security.md#b3-the-registry-server-and-carrack-cloud)). Passkeys
are bound to `CARRACK_CLOUD_WEBAUTHN_RP_ID` (default: the cloud's public host; `auth.carrack.dev` in
production), so changing it orphans every passkey.

Account → Sessions lists the browsers signed in to Carrack Cloud and the sessions on the registry server
(`GET /v1/me/sessions` on the cloud, `GET /api/v1/me/sessions` on the server). Signing one out also revokes the tokens
it issued, and "Sign out others" ends every session but the current one. Signing a Carrack Cloud session out (or
signing out of the cloud) also ends the sessions it opened on every server within 60 seconds: servers ask the cloud
(`POST /v1/servers/sessions`, with their client key) at most once a minute per session whether it is still signed in,
and keep it if the cloud cannot be reached. An org's Security page gathers its single sign-on and SCIM provisioning;
on self-hosted servers everyone signs in through the org's identity provider, so second factors are configured there.

On a cloud-mode server, org administrators can also set **sign-in rules** for the people in their org, on the
Security page or with the API:

```sh
curl -X PUT https://registry.example.com/api/v1/orgs/acme/security -H "Authorization: Bearer $ADMIN" \
  -d '{"require_two_factor": true, "allowed_methods": ["sso", "github"]}'
```

`require_two_factor` lets in only sessions that passed a second factor at Carrack Cloud (company SSO counts: the
company's IdP owns it), and `allowed_methods` (`github`, `google`, `email`, `sso`; `null` for any) only sessions
that signed in one of those ways. The rules hold on every request, so saving them shuts out sessions that do not meet
them at their next request: they act in the org with no role, and `GET /api/v1/me` marks the membership
`"blocked": "two_factor_required"` or `"sign_in_method"`, which the dashboard explains with a way back in. Rules that
would shut out the session saving them are refused. API tokens are not sign-ins and are not held to them. Changes are
audited and reach webhooks as `org.security.update`.

### Provisioning (SCIM) and suspending people

Point Okta, Entra ID, or any SCIM 2.0 client at the org's endpoint with its bearer token. Users become members and
groups become teams; deactivating someone in the IdP suspends them in the org at once.

```sh
# Org administrators: create (or rotate) the token, shown once, and read the base URL to give the IdP.
curl -X POST https://registry.example.com/api/v1/orgs/acme/scim/token -H "Authorization: Bearer $ADMIN"
curl https://registry.example.com/api/v1/orgs/acme/scim -H "Authorization: Bearer $ADMIN"   # endpoint_url, last activity
```

- The base URL is `https://registry.example.com/scim/v2/acme`, or on a cloud-mode server Carrack Cloud's
  `https://cloud.carrack.dev/scim/v2/<server client id>/acme`, which relays to the server.
- Someone the IdP provisions before their first sign-in is a pending member of your org alone; signing in through
  the org's SSO (or Carrack Cloud) with that verified email claims it. If several orgs provision the same person,
  each keeps its own role, teams, and suspension on the one account.
- Teams created by SCIM have no access until you give them grants (`PATCH /api/v1/orgs/acme/teams/<slug>`).

Suspending works from the API (and the dashboard's member list) too:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/members/$USER_ID/suspend -H "Authorization: Bearer $ADMIN"
curl -X POST https://registry.example.com/api/v1/orgs/acme/members/$USER_ID/reactivate -H "Authorization: Bearer $ADMIN"
# Instance administrators, for the whole server:
curl -X POST https://registry.example.com/api/v1/users/$USER_ID/suspend -H "Authorization: Bearer $INSTANCE_ADMIN"
curl -X DELETE https://registry.example.com/api/v1/users/$USER_ID -H "Authorization: Bearer $INSTANCE_ADMIN"
```

Suspending or removing someone revokes their sessions and personal access tokens in that org in the same
transaction, so their next `docker pull`, `npm install`, or `cargo fetch` fails; suspending an account revokes them
everywhere and blocks sign-in. Reactivating restores the membership but not the revoked tokens. Org-owned tokens
they created and trusted publishing keep working. Every step is audited and reaches webhooks as `member.*` and
`token.*` events.

### Deleting a registry

An org administrator deletes a registry from its Settings tab in the dashboard (typing its name to confirm) or with
`DELETE /api/v1/orgs/acme/registries/containers`. Every package, version, tag, pull-through cache entry, and registry
policy goes with it. Grants that name exactly that registry are cleaned up so that a new registry with the same name
starts with no access: tokens holding one are revoked, teams lose the grant, trust policies naming it are deleted, and
webhooks filtered to it are disabled (`disabled_reason: "registry_deleted"`). Wildcard grants (`"registries": "*"`)
are left alone, by design. Blobs are not deleted on the spot: the next garbage collection frees the ones no other
registry references, and blobs another registry still uses stay.

### Retention and garbage collection

Deleted versions, unpublished packages, and abandoned uploads are cleaned up by garbage collection, which
runs every `CARRACK_GC_INTERVAL` and deletes blobs nothing has referenced for `CARRACK_GC_GRACE`. Retention
policies decide which versions to delete, per registry:

```sh
# Keep the 10 newest versions of each package, and delete untagged OCI manifests after a week.
# Tags and dist-tags are always kept, along with what they need (index manifests, signatures).
curl -X PUT https://registry.example.com/api/v1/orgs/acme/registries/containers/retention \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"keep_latest": 10, "untagged_max_age": "7d", "packages": "team-*"}'

# What would it delete now?
curl -X POST 'https://registry.example.com/api/v1/orgs/acme/registries/containers/retention/run?dry_run=true' \
  -H "Authorization: Bearer $CARRACK_TOKEN"

# What would a policy delete, before saving it? Reads only: no run, no lease, no audit event.
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries/containers/retention/preview \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' -d '{"keep_latest": 3}'

# Run retention and the sweep now (instance administrators), and see past runs.
curl -X POST https://registry.example.com/api/v1/gc -H "Authorization: Bearer $CARRACK_TOKEN"
curl https://registry.example.com/api/v1/gc/runs -H "Authorization: Bearer $CARRACK_TOKEN"
```

Policy fields: `keep_latest` (newest N per package), `max_age` (keep versions younger than this), and for OCI
`untagged_max_age`; a version goes when no configured rule keeps it. `packages` limits the policy to matching
names, and `"enabled": false` keeps scheduled runs from applying it. Durations are `30m`, `24h`, `7d`, or `2w`.

### Search, sizes, and the audit log

```sh
# Packages whose names contain "api" (ignoring case, and - versus _), across every registry you can read,
# or in one registry. Listings carry each package's latest version and when it was published.
curl 'https://registry.example.com/api/v1/orgs/acme/packages?q=api' -H "Authorization: Bearer $TOKEN"
curl 'https://registry.example.com/api/v1/orgs/acme/registries/containers/packages?q=api' -H "Authorization: Bearer $TOKEN"

# An image's total size, config and layers (digest, size, media type), or an index's platforms.
curl https://registry.example.com/api/v1/orgs/acme/registries/containers/packages/api/versions/sha256:... \
  -H "Authorization: Bearer $TOKEN"

# Token events by one actor in the last day, under one registry.
curl "https://registry.example.com/api/v1/orgs/acme/audit?action_prefix=token.&actor=ada@acme.dev&target_prefix=acme/containers/&since=$(date -u -v-1d +%FT%TZ)" \
  -H "Authorization: Bearer $TOKEN"
```

### Webhooks and audit export

Org administrators point webhooks at their CI, chat, or security tools. Every delivery is a signed JSON `POST`,
retried with growing waits for a day until the endpoint answers 2xx; an endpoint that keeps failing is turned off
with an audit event. The dashboard has a Webhooks page with the delivery log, redelivery, and test pings.

```sh
# Publishes, deletes, yanks, and tags in the containers registry, and every token event. The answer holds the
# signing secret, shown this once.
curl -X POST https://registry.example.com/api/v1/orgs/acme/webhooks -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"url":"https://ci.example.com/hooks/carrack","events":["version.*","tag.*","token.*"],"filter":"containers/*"}'
```

Each request carries `Carrack-Event`, `Carrack-Event-Id` (the audit event's id, the same on every retry, so drop
duplicates by it), `Carrack-Delivery`, and `Carrack-Signature: t=<unix seconds>,v1=<hex>`, where `v1` is the
HMAC-SHA256 of `<t>.<raw body>` keyed with the secret. Check it and reject a `t` older than a few minutes. After a
rotation (`POST .../webhooks/{id}/secret`), requests carry a second `v1` from the old secret for 24 hours.

For SIEMs, `CARRACK_AUDIT_EXPORT_BUCKET=true` streams every audit chain to the storage bucket as JSON lines under
`audit/<chain>/<date>/<first seq>-<last seq>.jsonl`, and `CARRACK_AUDIT_EXPORT_URL` sends it to Splunk's HTTP Event
Collector, Datadog's log intake, or any endpoint taking JSON lines (`CARRACK_AUDIT_EXPORT_FORMAT`). Records keep their
`hash` and `prev_hash`; `carrack audit verify-export <dir>` verifies a downloaded copy offline:

```sh
aws s3 sync s3://acme-carrack/registry/audit ./audit && carrack audit verify-export ./audit
```

See [Webhooks](docs/architecture.md#webhooks) and [Audit export](docs/architecture.md#audit-export).

## Configuration

Settings come from flags, environment variables (`CARRACK_*`), or a TOML file (`--config carrack.toml` or
`CARRACK_CONFIG`), in that order of precedence. Secrets take `file:` and `env:` references and `*_FILE` variables,
and the ones that rotate (database credentials, the Turso token, encryption keys, cloud client secrets) reload from
their files without a restart. `carrack config check` validates a configuration and prints the effective settings
with secrets redacted.

- [docs/configuration.md](docs/configuration.md): every setting of `carrack` and `carrack-cloud`, generated from
  their definitions, with the file format.
- [docs/secrets.md](docs/secrets.md): keyless bucket access per cloud, envelope encryption with AWS KMS or Vault
  transit, and a rotation runbook for each kind of secret.
- [docs/operations.md](docs/operations.md): metrics, tracing, health checks, graceful shutdown, and limits.
- [docs/formats/pypi.md](docs/formats/pypi.md): pip, uv, poetry, and twine against a PyPI registry.

### Metrics, tracing, and health

```sh
CARRACK_METRICS_LISTEN=0.0.0.0:9090            # /metrics, /healthz, /readyz on a listener of their own
CARRACK_OTEL_ENDPOINT=http://otel:4317          # export traces over OTLP (gRPC; CARRACK_OTEL_PROTOCOL=http/protobuf for 4318)
CARRACK_SHUTDOWN_DELAY=10s                      # on SIGTERM, fail /readyz and keep serving this long, then drain
```

`/healthz` is liveness and `/readyz` readiness (metadata store, bucket, cloud registration, shutdown). Request
bodies, concurrent uploads, request time, management API calls, and failed sign-ins are limited per replica, with
429 (or 503 for a full upload slot, which docker retries) and `Retry-After` in each client's error format. A Grafana
dashboard and alert rules are in [deploy/observability](deploy/observability).

### Serving downloads from the bucket

By default every blob, tarball, `.crate`, and rock streams through Carrack. With `CARRACK_STORAGE_REDIRECTS=on`, Carrack
checks the request as usual and then answers with a 307 to a presigned URL for that one object, valid for
`CARRACK_STORAGE_REDIRECT_TTL` (a 302 for LuaRocks, which follows no other); docker, npm, cargo, and luarocks follow it and fetch the bytes from the bucket. HEAD requests,
ranged requests, manifests, packuments, and index files are still served by Carrack, and a pull-through cache streams
an object until it has cached and verified it. Put a CDN in front with `CARRACK_STORAGE_PUBLIC_BASE_URL`: it must
forward the path and query to the bucket with the bucket's `Host`. The bucket endpoint needs a host name of its
own (not Carrack's), or clients send their registry token along with the signature and the bucket refuses both. See
[Redirect downloads](docs/architecture.md#redirect-downloads).

### Where metadata lives

Out of the box the package index is an embedded Turso database in `CARRACK_DATA_DIR`: back that volume up, or
pick a durable backend.

- **The storage bucket** (`CARRACK_META_LOG=bucket`): nothing to run but the bucket Carrack already needs. Every
  write is in the bucket before Carrack acknowledges it, and a container with an empty volume restores from it
  (`CARRACK_DATA_DIR` can be ephemeral). One Carrack writes to a log: when a replacement restores from it, the old
  one is fenced at its next write and exits with an error, so a forgotten replica cannot fork the index. Its old
  data directory then refuses to start; remove `meta.db` from it to restore. Use a `Recreate`
  rollout, not `RollingUpdate`. Each write costs one PUT (tens of milliseconds on S3).
- **Turso Cloud** (`CARRACK_TURSO_DATABASE_URL`, `CARRACK_TURSO_AUTH_TOKEN`): the local file stays the working copy,
  every write is pushed to Turso Cloud before Carrack acknowledges it, and a replacement container with an empty
  volume restores from it. Run exactly one Carrack per database.
- **Postgres** (`CARRACK_DATABASE_URL=postgres://...`): for several replicas behind a load balancer; durability is
  your Postgres's.

See [Metadata durability](docs/architecture.md#metadata-durability) for the consistency details.

## Security

Report vulnerabilities privately through [GitHub security advisories](https://github.com/willothy/carrack/security/advisories/new);
[SECURITY.md](SECURITY.md) has the supported versions and response targets. [docs/security.md](docs/security.md) is
the threat model: the assets, the trust boundaries (clients, IdPs, Carrack Cloud, the bucket, the metadata store,
upstreams), the mitigation for each threat, and the known gaps.

Releases are signed and attested. Check an image or an archive before you run it:

```sh
cosign verify ghcr.io/willothy/carrack:0.1.0 \
  --certificate-identity-regexp '^https://github.com/willothy/carrack/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/willothy/carrack:0.1.0 --repo willothy/carrack
gh attestation verify carrack-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo willothy/carrack
```

[docs/releasing.md](docs/releasing.md#verifying-a-release) covers the checksums, the SBOMs, and the Helm chart.

## Develop

```sh
cargo test --workspace
cargo build -p carrack-server && scripts/oci-conformance.sh   # needs Go
cargo build -p carrack-server && scripts/npm-e2e.sh           # needs node and npmjs; ports 5066 and 5067
cargo build -p carrack-server && scripts/cargo-e2e.sh         # needs jq; uses port 5077
cargo build -p carrack-server && scripts/pypi-e2e.sh          # needs uv, jq, the internet (PyPI); port 5351
cargo build -p carrack-server && scripts/go-e2e.sh            # go, jq, the internet (docker on macOS); ports 5371, 5372
cargo build -p carrack-server && scripts/luarocks-e2e.sh      # needs docker, jq, unzip, the internet; port 5381
cargo build -p carrack-server && scripts/sso-e2e.sh           # needs docker, jq; Dex on 5590, carrack on 5089
cargo build -p carrack-server && scripts/gc-e2e.sh            # needs docker, node, cargo, jq; uses port 5111
cargo build -p carrack-server && scripts/meta-log-e2e.sh      # needs docker, node, cargo, jq; uses port 5121
cargo build -p carrack-server && scripts/proxy-e2e.sh         # needs docker, node, cargo, jq, the internet; port 5131
cargo build -p carrack-server -p carrack-cloud && scripts/cloud-e2e.sh   # docker, node, jq; ports 5151-5153, 5159, Postgres 5450
cargo build -p carrack-server && scripts/webhooks-e2e.sh      # needs docker, node, cargo, jq; ports 5211, 5212, 5215
cargo build -p carrack-server && scripts/operations-e2e.sh    # docker, node, jq; ports 5171-5174, Jaeger 16686 and 4317
cargo build -p carrack-server -p carrack-cloud && scripts/saml-e2e.sh    # docker, jq; ports 5242-5247, Keycloak 8481
cargo build -p carrack-server -p carrack-cloud && scripts/scim-e2e.sh    # docker, node, cargo, jq; ports 5234-5238
cargo build -p carrack-server && scripts/signing-e2e.sh       # docker, cosign v3, jq, the internet (cgr.dev); port 5265
cargo deny check                                             # advisories, licenses, bans, sources (deny.toml)
scripts/fuzz.sh 60                                           # every fuzz target for a minute; needs cargo-fuzz
```

The fuzz targets in `fuzz/` drive the real handlers in process (docs/security.md lists what each covers) and build
with the nightly in `fuzz/rust-toolchain.toml`. A crash leaves its input in `fuzz/artifacts/<target>/`; fix it with
a regression test beside the code, not in the fuzz crate.

Releases are cut by pushing a `v*` tag; [docs/releasing.md](docs/releasing.md) covers the version, the changelog
(`git cliff`), what the release workflow publishes, its dry runs, and how to verify signatures.

Every metadata backend runs the same suite in `crates/meta-tests`. Postgres and Turso sync tests skip unless
pointed at a server; the scripts take `CARRACK_DATABASE_URL` to run against Postgres:

```sh
docker run -d --name carrack-pg -p 5433:5432 -e POSTGRES_PASSWORD=carrack postgres:17
export CARRACK_TEST_POSTGRES_URL=postgres://postgres:carrack@localhost:5433/postgres
cargo test -p carrack-meta-tests -p carrack-server -p carrack-cloud   # suite, HTTP tests, and the cloud on Postgres

tursodb --sync-server 127.0.0.1:8081 --sync-dir /tmp/turso-sync &   # tursodb 0.8.4 from the turso releases
CARRACK_TEST_TURSO_SYNC_URL=http://127.0.0.1:8081 cargo test -p carrack-meta-tests --test turso_sync

# The bucket log on S3 semantics: MinIO (the Docker Hub image is gone; Chainguard's works).
docker run -d --name carrack-minio -p 9121:9000 -e MINIO_ROOT_USER=carrack -e MINIO_ROOT_PASSWORD=carrackcarrack \
  cgr.dev/chainguard/minio server /tmp/data
curl -sf --aws-sigv4 aws:amz:us-east-1:s3 --user carrack:carrackcarrack -X PUT http://127.0.0.1:9121/carrack-test
export AWS_ENDPOINT=http://127.0.0.1:9121 AWS_ALLOW_HTTP=true AWS_REGION=us-east-1 \
  AWS_ACCESS_KEY_ID=carrack AWS_SECRET_ACCESS_KEY=carrackcarrack
CARRACK_TEST_S3_URL=s3://carrack-test cargo test -p carrack-meta-tests --test turso_s3 --test bucket_log
CARRACK_TEST_BUCKET_LOG=1 cargo test -p carrack-server     # HTTP tests on a bucket-logged store
CARRACK_STORAGE_URL=s3://carrack-test/e2e scripts/meta-log-e2e.sh
CARRACK_STORAGE_URL=s3://carrack-test/redirects scripts/redirect-e2e.sh   # ports 5161-5163
CARRACK_STORAGE_URL=s3://carrack-test/conformance CARRACK_STORAGE_REDIRECTS=on scripts/oci-conformance.sh

CARRACK_DATABASE_URL=postgres://postgres:carrack@localhost:5433/postgres scripts/oci-conformance.sh
```

## Dashboard

`dashboard/` is a web dashboard (TanStack Start) for registries, packages, tokens, the audit log, members, teams and
invitations, suspending and removing members, SCIM provisioning, single sign-on, trust policies, and webhooks (with their delivery log), with package search (press ⌘K), OCI image sizes and layers, signature policies with signed/unsigned badges on image versions, retention
policies with a live preview of what they delete, and garbage collection runs for instance administrators. It is one
build that runs on Vercel, as a Node server, or as a container, and it works against any Carrack server: the browser
calls the Carrack API directly with the signed-in token, so a server on a private network works as long as the user's
browser can reach it. The token is kept in memory and in the tab's `sessionStorage` only, and every page is served
with a strict nonce-based Content Security Policy whose `connect-src` allows only the Carrack server it resolved.

The dashboard runs in one of three shapes (see [docs/architecture.md](docs/architecture.md#dashboard)):

- **Full self-hosted** (`CARRACK_API_URL`): one Carrack server. People sign in through their org's single sign-on; a new
  server is set up at `/setup`.
- **Carrack Cloud, hosted** (the host is `CARRACK_CLOUD_PRIMARY_HOST`): the Carrack-run server from Carrack Cloud.
  People sign in (or create their account) at Carrack Cloud with the methods it has configured, before the registry is
  involved, then pick an org, accept invitations, create orgs, and register self-hosted servers in the Self-host area.
  There is no API-token sign-in: tokens are for clients and automation.
- **Carrack Cloud, linked** (the host is `<slug>.CARRACK_CLOUD_TENANT_DOMAIN`): a customer's own server that registered
  with Carrack Cloud, looked up in the cloud's tenant registry (cached for 60 seconds). People sign in through the server's Carrack Cloud
  client. Unknown hosts get a 404 page.

| Variable | Meaning |
| --- | --- |
| `CARRACK_API_URL` | The Carrack server, for a dashboard deployed next to one (`https://registry.example.com`). Takes precedence over the cloud settings |
| `CARRACK_CLOUD_URL` | Carrack Cloud (`https://cloud.carrack.dev`), for the hosted and linked shapes |
| `CARRACK_CLOUD_PRIMARY_HOST` | The hosted dashboard's host (`app.carrack.dev`) |
| `CARRACK_CLOUD_TENANT_DOMAIN` | The domain under which linked servers get dashboards (`carrack.dev` serves `acme.carrack.dev`) |
| `CARRACK_SERVER_IMAGE` | The image in the Self-host area's `docker run` command (default `ghcr.io/willothy/carrack`) |
| `PORT` | Listen port of the Node server (default 3000) |

The Carrack server must allow the dashboard's origin for CORS and SSO redirects with `CARRACK_DASHBOARD_ORIGINS`.

```sh
cd dashboard
pnpm install
pnpm build && CARRACK_API_URL=https://registry.example.com pnpm start   # Node server on :3000
docker build -t carrack-dashboard . && docker run -p 3000:3000 -e CARRACK_API_URL=https://registry.example.com carrack-dashboard
```

On Vercel, import the repository with `dashboard` as the root directory and set `CARRACK_API_URL` or the `CARRACK_CLOUD_*` variables;
the build detects Vercel and emits its output format (`pnpm build:vercel` reproduces it locally).

To develop, `scripts/dev-carrack.sh` runs a Carrack on port 5480 and seeds it once with OCI, npm, and cargo packages
published by the real clients, plus a Dex identity provider on port 5591 for single sign-on (it needs a built carrack,
docker, node, cargo, jq, and openssl). Sign in to org `acme` with single sign-on as
`ada@example.com` (an acme administrator; the tests also make her an instance administrator), `grace@example.com`,
or `lin@example.com` (whom only the sessions test uses), password `password`. The tokens it writes to
`dashboard/.carrack/` are for the CLI and the tests:

```sh
cargo build -p carrack-server
cd dashboard
scripts/dev-carrack.sh &                                  # state in dashboard/.carrack; delete it to reseed
CARRACK_API_URL=http://localhost:5480 pnpm dev            # http://localhost:3480
pnpm test                                                # Playwright tests; starts what is not running
SCREENSHOTS_DIR=/tmp/shots pnpm test e2e/screenshots.spec.ts e2e/shell-screenshots.spec.ts e2e/cloud-screenshots.spec.ts e2e/cloud-security.spec.ts  # light and dark
pnpm exec playwright test -c playwright.saml.config.ts   # SAML setup and sign-in against Keycloak (5248, 5249, 8481)
```

The ports, Dex container name, and allowed dashboard origins are `CARRACK_DEV_PORT`, `CARRACK_DEV_DEX_PORT`,
`CARRACK_DEV_DEX_CONTAINER`, and `CARRACK_DEV_DASHBOARDS`; point the tests at a running dashboard with
`PLAYWRIGHT_BASE_URL` (and `CARRACK_DEV_PORT` for the tests that talk to Carrack directly). `e2e/setup.spec.ts` starts its
own empty Carrack and dashboard on `CARRACK_DEV_SETUP_PORT` and `CARRACK_DEV_SETUP_DASHBOARD_PORT` (default 5586 and 5587)
and walks `/setup` to a garbage collection run. `CARRACK_E2E=self-hosted` or `CARRACK_E2E=cloud` starts only that side's
servers.

The `cloud` Playwright project tests the hosted and linked shapes against the real Carrack Cloud:
`scripts/dev-cloud.sh` starts carrack-cloud on Postgres in dev mode (sign-in links go to its log), a hosted server, and
a linked server registered with a tenant token, as `scripts/cloud-e2e.sh` does, and seeds orgs, teams, and
invitations through the real sign-in (ports `CARRACK_DEV_CLOUD_PORT`, `CARRACK_DEV_HOSTED_PORT`,
`CARRACK_DEV_LINKED_PORT`, `CARRACK_DEV_CLOUD_PG_PORT`, default 5581-5584; it needs
`cargo build -p carrack-server -p carrack-cloud`). A second dashboard on `DASHBOARD_CLOUD_PORT` (default 3481) serves
`localhost` as the primary host and `<slug>.carrack.localhost` as linked servers; browsers resolve `*.localhost` to
this machine. The tests sign in with the email link from the cloud's log.

```sh
scripts/dev-cloud.sh &                                   # ada@example.com administers the seed orgs; links in .carrack-cloud/cloud.log
PORT=3481 CARRACK_CLOUD_URL=http://localhost:5581 CARRACK_CLOUD_PRIMARY_HOST=localhost \
  CARRACK_CLOUD_TENANT_DOMAIN=carrack.localhost pnpm dev --bypass-lock   # http://localhost:3481
```

## Homepage

`site/` is the public homepage at [carrack.dev](https://carrack.dev): a static Astro site that
reuses the dashboard's theme (`pnpm check` fails when the copies differ), deployed to the Vercel project
`carrack-site`. See [site/README.md](site/README.md).

```sh
cd site && pnpm install && pnpm dev      # http://localhost:5301
pnpm build && pnpm test                  # static build and Playwright smoke tests
```
