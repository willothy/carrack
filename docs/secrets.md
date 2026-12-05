# Secrets

What Carrack holds that would hurt if it leaked, how to avoid holding it at all, and how to rotate each kind.
Settings are in [docs/configuration.md](configuration.md); every secret setting takes `file:` and `env:` references
and a `_FILE` variable, and the ones that matter for rotation reload from their file without a restart.

| Secret | Where | Avoid holding it | Rotate |
| --- | --- | --- | --- |
| Bucket credentials | the platform | workload identity (below) | [Bucket credentials](#bucket-credentials) |
| Database password | `CARRACK_DATABASE_URL` / `_PASSWORD` | IAM database auth through a sidecar, or a short-lived password a secret manager writes to a file | [Database credentials](#database-credentials) |
| Turso Cloud token | `CARRACK_TURSO_AUTH_TOKEN` | | [Turso Cloud token](#turso-cloud-token) |
| Encryption keys | `CARRACK_ENCRYPTION_KEYS`, `CARRACK_ENCRYPTION_KEY` | `CARRACK_KMS_KEY` (envelope encryption) | [Encryption keyring](#encryption-keyring) |
| Session signing keys | the metadata database | generated and rotated by Carrack | [Session signing keys](#session-signing-keys) |
| Bootstrap token | `CARRACK_BOOTSTRAP_TOKEN` | the one-time setup token | [Administrator tokens](#administrator-tokens) |
| Carrack Cloud credentials (linked server) | the metadata database, sealed | none to configure: a key pair made at registration | [Carrack Cloud key](#carrack-cloud-key) |
| Carrack Cloud client secret (hosted server) | `CARRACK_CLOUD_CLIENT_SECRET` and the cloud's `CARRACK_CLOUD_PRIMARY_CLIENT_SECRET` | | [Hosted client secret](#hosted-client-secret) |
| ID token signing keys (cloud) | the cloud's database, sealed | generated and rotated by the cloud | `CARRACK_CLOUD_KEY_ROTATION` |
| IdP client secrets (SSO, company SSO), upstream passwords | the database, sealed | | set a new one through the API; the keyring protects it |

## Keyless bucket access

Carrack reaches object storage through each cloud's standard credential chain, so on a platform with workload
identity it needs no access keys: leave `AWS_ACCESS_KEY_ID`, `GOOGLE_SERVICE_ACCOUNT`, and `AZURE_STORAGE_ACCOUNT_KEY`
unset and grant the workload's identity access to the bucket. Credentials are short-lived and refreshed by Carrack
before they expire.

- **AWS (S3).** The chain takes `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` if set, and otherwise web identity, the
  ECS task role, EKS Pod Identity, or the instance role (IMDSv2), whichever the environment provides.
  - *EKS with IRSA:* annotate the service account with `eks.amazonaws.com/role-arn`; the webhook sets
    `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`, which Carrack exchanges with STS.
  - *EKS Pod Identity:* associate the role with the service account; the agent sets
    `AWS_CONTAINER_CREDENTIALS_FULL_URI`.
  - *ECS/Fargate:* give the task a task role. *EC2:* attach an instance profile.
  - The role needs `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, and `s3:ListBucket` on the bucket (and its
    prefix). The bucket change log needs conditional writes, which S3 has.
- **Google Cloud (GCS).** Without `GOOGLE_SERVICE_ACCOUNT` or `GOOGLE_APPLICATION_CREDENTIALS`, Carrack asks the
  metadata server. On GKE, enable Workload Identity Federation for GKE and bind the Kubernetes service account to a
  Google service account (or grant the principal directly) with `roles/storage.objectUser` on the bucket. On
  Compute Engine and Cloud Run, the attached service account is used.
- **Azure (Blob Storage).** With `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and `AZURE_FEDERATED_TOKEN_FILE` (which the
  AKS workload identity webhook sets for a labeled pod), Carrack uses workload identity; on a VM or Container Apps
  with a managed identity it uses the instance metadata endpoint. Grant the identity *Storage Blob Data
  Contributor* on the container. Set `AZURE_STORAGE_ACCOUNT_NAME` (or put the account in the `az://` URL).
- **Fly.io.** Tigris, Fly's object storage, authenticates with access keys only: `fly storage create` stores a key
  pair scoped to the bucket as app secrets. Scope it to the one bucket and rotate it in the Tigris dashboard (create
  the new key, `fly secrets set` both variables, which restarts the machines, then delete the old key). To keep no
  keys at all on Fly, use S3 with Fly's OIDC identity: set `AWS_ROLE_ARN` to a role whose trust policy accepts
  Fly's issuer (`https://oidc.fly.io/<org>`) for your app, and Fly Machines get a token at `/.fly/oidc_token` with
  `AWS_WEB_IDENTITY_TOKEN_FILE` pointing at it, which the web identity step of the chain uses.

## Envelope encryption

Stored secrets (IdP client secrets, upstream passwords, the Carrack Cloud key, and on the cloud its signing keys and
company IdP secrets) are sealed with AES-256-GCM under the keyring's active key. Each stored value names the key that
sealed it, so a keyring can hold several keys: every key decrypts, one encrypts.

With `CARRACK_KMS_KEY`, the keys are data keys that a KMS wraps: Carrack generates a 256-bit data key, has the KMS
encrypt it, and stores only the wrapped form in the metadata database (in the cloud, in its database). At startup
it asks the KMS to unwrap it. The key that unwraps never leaves the KMS, and Carrack authenticates to the KMS with
the platform's identity, so nothing long-lived is configured.

- **AWS KMS:** `CARRACK_KMS_KEY=awskms:alias/carrack` (a key id, ARN, or alias), with credentials from the same chain
  as S3 (IRSA, Pod Identity, task or instance role). The role needs `kms:Encrypt` and `kms:Decrypt` on the key.
  Wrapping binds the encryption context `purpose=gantry-data-key` (historical: it predates the rename to Carrack and stays, so keys wrapped under it still unwrap); a key policy can require it.
- **HashiCorp Vault transit:** `CARRACK_KMS_KEY=vault:carrack` (a transit key; `vault:<mount>/<key>` for another
  mount), with `VAULT_ADDR` or `CARRACK_KMS_ENDPOINT`. Carrack authenticates with Kubernetes auth
  (`CARRACK_VAULT_KUBERNETES_ROLE`, using the pod's service account token, signing in again before the Vault token
  lapses), or with a token: `CARRACK_VAULT_TOKEN=file:/vault/token` pointing at Vault Agent's sink, which reloads as
  the agent renews it, else `VAULT_TOKEN`, else `~/.vault-token`. The policy needs `update` on
  `transit/encrypt/<key>` and `transit/decrypt/<key>`.

Replicas agree on one data key per KMS key: the first to start stores its wrapped key, and the others unwrap that
one. `CARRACK_KMS_KEY` takes a list; the first wraps the data key that encrypts, and the rest unwrap data keys stored
earlier, for moving between KMS keys.

## Rotation runbooks

### Encryption keyring

To replace a local key:

1. Generate one (`openssl rand -base64 32`) and add it to `CARRACK_ENCRYPTION_KEYS` with a new id, keeping the old:
   `2026-06=<new>,2025-01=<old>`. Make it active with `CARRACK_ENCRYPTION_ACTIVE_KEY=2026-06` (or list it first). If
   the keys come from a file, rewrite the file: every replica reloads it within seconds; otherwise restart them.
2. Re-encrypt what is stored: `carrack keys rotate` (with the server's settings; with embedded metadata, stop the
   server first) or `POST /api/v1/keys/rotate` with an instance administrator token on a running server. It prints
   how many values it re-sealed, and audits each (`secret.reseal`) and the run (`keys.rotate`). On Carrack Cloud,
   `carrack-cloud keys rotate`.
3. Remove the old key from the keyring. Values still sealed with it would fail with an error naming the key, so
   run step 2 again first if anything was saved meanwhile: it reports `resealed: 0` when nothing needs the old key.

A server configured with only `CARRACK_ENCRYPTION_KEY` has one key, id `default`; values it stored before keyrings
existed carry no key id and decrypt with any key in the ring. Moving to a KMS is the same procedure: set
`CARRACK_KMS_KEY` (its data key becomes active), keep `CARRACK_ENCRYPTION_KEY` until `keys rotate` has run, then
remove it. To move between KMS keys, put the new key first in `CARRACK_KMS_KEY` and the old one after it, rotate,
then drop the old one. `scripts/kms-e2e.sh` walks a server from a static key to Vault to AWS KMS this way.

Rotating the KMS key itself (AWS automatic key rotation, `vault write -f transit/keys/carrack/rotate`) needs nothing
from Carrack: the KMS keeps decrypting what older key versions wrapped.

### Session signing keys

The keys that sign protocol sessions (the bearer tokens `docker login` gets from `/v2/token`) live in the metadata
database and rotate on their own every `CARRACK_SESSION_KEY_ROTATION` (default 24h). One replica rotates, holding the
`session-keys` lease; every replica reloads the keyring each minute, and at once when it sees a session signed with
a key it does not know. A replaced key verifies sessions for an hour and a minute more (the longest session, plus
the reload interval), then stops; sessions last 15 minutes. To rotate now, for instance after a database leak,
set `CARRACK_SESSION_KEY_ROTATION=5m` until a rotation is logged. Clients whose session stops verifying get a 401 and
sign in again on their own.

### Administrator tokens

A new server with no administrator logs a setup URL and a one-time setup token, valid for an hour: open
`https://<server>/setup`, enter the token, and keep the administrator token it shows (or `POST /setup` with
`{"token": "..."}` for JSON). The setup token is spent on use, and is never accepted as a credential. Restarting an
empty server logs a new one. Cloud-mode servers need neither: people sign in through Carrack Cloud.

For automation, `CARRACK_BOOTSTRAP_TOKEN` (from `carrack token generate`) still creates an instance administrator
token on first start, and `CARRACK_BOOTSTRAP_TOKEN_EXPIRES` (`24h`, or an RFC 3339 time) makes it expire. Once setup
is done, create the tokens you need, revoke the bootstrap token, and remove the variable: a revoked or expired
bootstrap token stays so across restarts.

### Database credentials

Point `CARRACK_DATABASE_PASSWORD` (or the whole `CARRACK_DATABASE_URL`) at a file that your secret manager updates,
such as a Kubernetes secret, Vault Agent's template, or the External Secrets Operator. To rotate:

1. Create the new password in Postgres (or let the secret manager do it): `ALTER ROLE carrack PASSWORD '...'`.
   Postgres checks the password only when a connection opens, so open connections keep working.
2. Update the file. Each replica logs that new connections use the reloaded credentials.
3. Connections opened from then on use the new password; the pool replaces old ones as they close. To retire the old
   password at once, terminate the role's old backends after step 2.

For a dual-user scheme (two roles that take turns), change `CARRACK_DATABASE_URL`'s user the same way. Carrack Cloud
does the same with `CARRACK_CLOUD_DATABASE_URL` and `CARRACK_CLOUD_DATABASE_PASSWORD`.

### Turso Cloud token

Create tokens that expire (`turso db tokens create <db> --expiration 30d`) and rotate before they do: create the
next one, write it to the file `CARRACK_TURSO_AUTH_TOKEN` names, and let the old one expire; the log shows the reload,
and the next write pushes with the new token. To revoke at once, `turso db tokens invalidate <db>` invalidates every
token of the database, then create and write a new one. Writes made between the two fail, stay committed locally,
and push with the next write that succeeds.

### Bucket credentials

With workload identity, there is nothing to rotate. With access keys, the object store client reads them at
startup: create the new key, update the variables, restart (a rolling restart for Postgres-backed replicas; a
`Recreate` for single-writer embedded metadata), then delete the old key.

### Carrack Cloud key

A linked server registers with a fresh ES256 key pair: the cloud stores only its public key set, the server keeps
the private key sealed with its keyring, and signs a short-lived client assertion (`private_key_jwt`, RFC 7523) for
each token request. The cloud accepts an assertion only for five minutes and only once. A server rolls its key by
calling `POST /v1/servers/keys` with an assertion signed by its current key; registering again with a new
registration token makes a new key too. A server registered with a client secret before keys rolls to a key on
its next start, which retires the secret at the cloud. Rotating the encryption keyring re-seals the private key
with everything else.

### Hosted client secret

The hosted server still uses a client secret. Set the new one on the cloud (`CARRACK_CLOUD_PRIMARY_CLIENT_SECRET`,
which reloads and replaces the stored hash) and on the server (`CARRACK_CLOUD_CLIENT_SECRET`, which reloads) together:
sign-ins that start between the two updates fail and are retried by the user.
