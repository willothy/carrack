-- Users holding the instance administrator role.
CREATE TABLE instance_admins (
    user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    granted_at TIMESTAMPTZ NOT NULL,
    granted_by TEXT
);

-- How people must have signed in to Carrack Cloud to act in an org.
-- `allowed_methods` is null for every method.
CREATE TABLE org_security (
    org_id TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    require_two_factor BOOLEAN NOT NULL,
    allowed_methods JSONB,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT
);
