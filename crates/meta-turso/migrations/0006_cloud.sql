-- Sign-ins through Carrack Cloud have no org. The rows are short-lived, so
-- sign-ins in flight during the upgrade are dropped rather than copied.
DROP TABLE sso_states;

CREATE TABLE sso_states (
    id TEXT PRIMARY KEY,
    org_id TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    idp_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    client_state TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

DROP TABLE sso_codes;

CREATE TABLE sso_codes (
    id TEXT PRIMARY KEY,
    org_id TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_challenge TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    teams TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    invited_by TEXT,
    UNIQUE (org_id, email)
);

CREATE INDEX invitations_by_email ON invitations (email);

CREATE TABLE org_domains (
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (org_id, domain)
);

CREATE INDEX org_domains_by_domain ON org_domains (domain);

CREATE TABLE cloud_link (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cloud_url TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    public_url TEXT NOT NULL,
    tenant TEXT NOT NULL,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret BLOB NOT NULL,
    dashboard_origin TEXT,
    registered_at INTEGER NOT NULL
);
