-- Text compared or ordered by the API (names, tags, slugs, emails) uses the
-- "C" collation so listings and `after` cursors follow byte order, as they do
-- on Turso, whatever the database's default collation is.

CREATE TABLE orgs (
    id TEXT PRIMARY KEY,
    slug TEXT COLLATE "C" NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE registries (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug TEXT COLLATE "C" NOT NULL,
    format TEXT NOT NULL,
    visibility TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (org_id, slug)
);

CREATE TABLE packages (
    id TEXT PRIMARY KEY,
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    name TEXT COLLATE "C" NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (registry_id, name)
);

CREATE INDEX packages_by_folded_name ON packages (registry_id, (replace(lower(name), '-', '_')));

CREATE TABLE versions (
    id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    digest TEXT,
    size BIGINT NOT NULL,
    metadata JSONB NOT NULL,
    yanked BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL,
    created_by TEXT,
    UNIQUE (package_id, version)
);

CREATE INDEX versions_by_digest ON versions (digest);

CREATE TABLE version_refs (
    version_id TEXT NOT NULL REFERENCES versions (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (version_id, kind, digest)
);

CREATE INDEX version_refs_by_digest ON version_refs (digest, kind);

CREATE TABLE tags (
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    name TEXT COLLATE "C" NOT NULL,
    version_id TEXT NOT NULL REFERENCES versions (id) ON DELETE CASCADE,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (package_id, name)
);

CREATE INDEX tags_by_version ON tags (version_id);

-- `referenced_at` and `claimed_at` drive garbage collection; see the
-- MetaStore docs on claim_blob.
CREATE TABLE blobs (
    digest TEXT PRIMARY KEY,
    size BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    referenced_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ
);

CREATE TABLE package_blobs (
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    digest TEXT NOT NULL REFERENCES blobs (digest),
    media_type TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    referenced_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (package_id, digest)
);

CREATE INDEX package_blobs_by_digest ON package_blobs (digest);

CREATE TABLE uploads (
    id TEXT PRIMARY KEY,
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    size BIGINT NOT NULL DEFAULT 0,
    parts BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX uploads_by_registry ON uploads (registry_id);

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT COLLATE "C" NOT NULL,
    name TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    last_login_at TIMESTAMPTZ
);

CREATE TABLE user_identities (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, subject)
);

CREATE INDEX user_identities_by_user ON user_identities (user_id);

CREATE TABLE tokens (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    org_id TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    user_id TEXT,
    name TEXT NOT NULL,
    description TEXT,
    secret_hash TEXT NOT NULL,
    grants JSONB NOT NULL,
    instance_admin BOOLEAN NOT NULL DEFAULT false,
    allowed_cidrs JSONB NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    created_by TEXT,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX tokens_by_org ON tokens (org_id);
CREATE INDEX tokens_by_user ON tokens (user_id);

-- One row per audit chain (an org's, or '' for the instance), holding the
-- hash of its newest event. Appending locks the row, so writers on any
-- replica take turns per chain and each event links to the one before it.
CREATE TABLE audit_chains (
    chain TEXT PRIMARY KEY,
    head TEXT NOT NULL
);

CREATE TABLE audit_events (
    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    at TIMESTAMPTZ NOT NULL,
    chain TEXT NOT NULL,
    org_id TEXT,
    actor JSONB NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details JSONB NOT NULL,
    ip TEXT,
    user_agent TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE INDEX audit_events_by_chain ON audit_events (chain, seq);

CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    value BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE org_members (
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE INDEX org_members_by_user ON org_members (user_id);

CREATE TABLE teams (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug TEXT COLLATE "C" NOT NULL,
    name TEXT NOT NULL,
    idp_group TEXT,
    grants JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (org_id, slug)
);

CREATE TABLE team_members (
    team_id TEXT NOT NULL REFERENCES teams (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX team_members_by_user ON team_members (user_id);

CREATE TABLE sso_connections (
    org_id TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret BYTEA NOT NULL,
    scopes JSONB NOT NULL,
    groups_claim TEXT,
    allowed_domains JSONB NOT NULL,
    default_role TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE sso_states (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    idp_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    client_state TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sso_states_by_expiry ON sso_states (expires_at);

CREATE TABLE sso_codes (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_challenge TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sso_codes_by_expiry ON sso_codes (expires_at);

CREATE TABLE trust_policies (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT,
    claims JSONB NOT NULL,
    grants JSONB NOT NULL,
    ttl_seconds BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    created_by TEXT
);

CREATE INDEX trust_policies_by_org ON trust_policies (org_id);

CREATE TABLE retention_policies (
    registry_id TEXT PRIMARY KEY REFERENCES registries (id) ON DELETE CASCADE,
    policy JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE gc_runs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    org_id TEXT,
    registry_id TEXT,
    trigger TEXT NOT NULL,
    requested_by TEXT,
    dry_run BOOLEAN NOT NULL,
    status TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    stats JSONB NOT NULL,
    errors JSONB NOT NULL
);

CREATE TABLE leases (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
