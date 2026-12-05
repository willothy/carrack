-- SAML connections, verified domains, SSO enforcement, and what sign-ins
-- record for them.
CREATE TABLE saml_connections (
    org_id TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    idp_entity_id TEXT NOT NULL,
    sso_url TEXT NOT NULL,
    certificates JSONB NOT NULL,
    metadata_url TEXT,
    email_attribute TEXT,
    name_attribute TEXT,
    groups_attribute TEXT,
    allowed_domains JSONB NOT NULL,
    default_role TEXT NOT NULL,
    idp_initiated BOOLEAN NOT NULL,
    idp_initiated_redirect_uri TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- Consumed assertion IDs, kept until the assertion would expire.
CREATE TABLE saml_assertions (
    issuer TEXT NOT NULL,
    id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, id)
);

CREATE INDEX saml_assertions_by_expiry ON saml_assertions (expires_at);

CREATE TABLE verified_domains (
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    domain TEXT COLLATE "C" NOT NULL,
    token TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, domain)
);

CREATE TABLE sso_policies (
    org_id TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    enforced BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT
);

CREATE TABLE session_sign_ins (
    token_id TEXT PRIMARY KEY REFERENCES tokens (id) ON DELETE CASCADE,
    sign_in JSONB NOT NULL
);

ALTER TABLE sso_states ADD COLUMN test BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE sso_codes ADD COLUMN sign_in JSONB;
