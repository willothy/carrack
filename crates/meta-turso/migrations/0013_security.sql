-- Users holding the instance administrator role.
CREATE TABLE instance_admins (
    user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    granted_at INTEGER NOT NULL,
    granted_by TEXT
);

-- How people must have signed in to Carrack Cloud to act in an org.
-- `allowed_methods` is a JSON array, or null for every method.
CREATE TABLE org_security (
    org_id TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    require_two_factor INTEGER NOT NULL,
    allowed_methods TEXT,
    updated_at INTEGER NOT NULL,
    updated_by TEXT
);
