CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT COLLATE "C" NOT NULL UNIQUE,
    name TEXT,
    picture TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    last_login_at TIMESTAMPTZ
);

-- How a user signs in: `github`, `google`, `email`, or `company:<id>`, and
-- their id there.
CREATE TABLE identities (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (provider, subject)
);

CREATE INDEX identities_by_user ON identities (user_id);

-- Browser sessions on the cloud's own pages.
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    company_id TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

-- Sign-ins waiting for an upstream IdP's callback; `id` hashes the state.
CREATE TABLE login_states (
    id TEXT PRIMARY KEY,
    method TEXT NOT NULL,
    company_id TEXT,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    return_to TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX login_states_by_expiry ON login_states (expires_at);

-- Email sign-in links; `id` hashes the link's token.
CREATE TABLE magic_links (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    return_to TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX magic_links_by_expiry ON magic_links (expires_at);

CREATE TABLE companies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users (id),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX companies_by_owner ON companies (owner_id);

CREATE TABLE company_sso (
    company_id TEXT PRIMARY KEY REFERENCES companies (id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE company_domains (
    company_id TEXT NOT NULL REFERENCES companies (id) ON DELETE CASCADE,
    domain TEXT COLLATE "C" NOT NULL,
    verification_token TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    PRIMARY KEY (company_id, domain)
);

-- A domain belongs to at most one company once verified.
CREATE UNIQUE INDEX company_domains_verified ON company_domains (domain) WHERE verified_at IS NOT NULL;

CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    slug TEXT COLLATE "C" NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users (id),
    server_url TEXT,
    registered_at TIMESTAMPTZ,
    registration_token_hash TEXT,
    registration_token_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX tenants_by_owner ON tenants (owner_id);

-- OIDC clients: the dashboard (public), the hosted server, and each linked
-- server. `secret_hash` is null for public clients.
CREATE TABLE oauth_clients (
    id TEXT PRIMARY KEY,
    secret_hash TEXT,
    kind TEXT NOT NULL,
    tenant_id TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    redirect_uris JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX oauth_clients_by_tenant ON oauth_clients (tenant_id);

-- Authorization codes; `id` hashes the code.
CREATE TABLE auth_codes (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    code_challenge TEXT,
    companies JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX auth_codes_by_expiry ON auth_codes (expires_at);

-- ID token signing keys. The private key is sealed with the encryption key.
CREATE TABLE signing_keys (
    kid TEXT PRIMARY KEY,
    private_key BYTEA NOT NULL,
    public_jwk JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ
);

-- Cloud API tokens (`ckc_<id>_<secret>`). Scope `cloud` reaches the API;
-- `openid` only userinfo.
CREATE TABLE api_tokens (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id TEXT,
    scope TEXT NOT NULL,
    companies JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX api_tokens_by_user ON api_tokens (user_id);

CREATE TABLE audit_chains (
    chain TEXT PRIMARY KEY,
    head TEXT NOT NULL
);

CREATE TABLE audit_events (
    seq BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    at TIMESTAMPTZ NOT NULL,
    actor JSONB NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details JSONB NOT NULL,
    ip TEXT,
    user_agent TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
