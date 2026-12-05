-- Sign-ins through Carrack Cloud have no org.
ALTER TABLE sso_states ALTER COLUMN org_id DROP NOT NULL;
ALTER TABLE sso_codes ALTER COLUMN org_id DROP NOT NULL;

CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    email TEXT COLLATE "C" NOT NULL,
    role TEXT NOT NULL,
    teams JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    invited_by TEXT,
    UNIQUE (org_id, email)
);

CREATE INDEX invitations_by_email ON invitations (email);

CREATE TABLE org_domains (
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    domain TEXT COLLATE "C" NOT NULL,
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
    client_secret BYTEA NOT NULL,
    dashboard_origin TEXT,
    registered_at TIMESTAMPTZ NOT NULL
);
