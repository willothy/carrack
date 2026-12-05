-- SAML company SSO, SSO enforcement for verified domains, and consumed
-- assertion IDs. A company has one SSO connection: a company_sso row (OIDC)
-- or a company_saml row.
CREATE TABLE company_saml (
    company_id TEXT PRIMARY KEY REFERENCES companies (id) ON DELETE CASCADE,
    idp_entity_id TEXT NOT NULL,
    sso_url TEXT NOT NULL,
    certificates JSONB NOT NULL,
    metadata_url TEXT,
    email_attribute TEXT,
    name_attribute TEXT,
    idp_initiated BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

ALTER TABLE companies ADD COLUMN enforce_sso BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE saml_assertions (
    issuer TEXT NOT NULL,
    id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, id)
);

CREATE INDEX saml_assertions_by_expiry ON saml_assertions (expires_at);
