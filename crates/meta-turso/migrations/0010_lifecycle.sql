-- User lifecycle and SCIM provisioning. A suspended user or member keeps
-- their rows; suspension only blocks access.
ALTER TABLE users ADD COLUMN suspended_at INTEGER;
ALTER TABLE org_members ADD COLUMN suspended_at INTEGER;

CREATE INDEX users_by_email ON users (email);

-- What an org's SCIM client set on a member. `user_name_key` is the user
-- name in ASCII lowercase, unique in the org.
CREATE TABLE scim_users (
    id TEXT NOT NULL,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    user_name TEXT NOT NULL,
    user_name_key TEXT NOT NULL,
    external_id TEXT,
    attributes TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, user_id),
    UNIQUE (org_id, user_name_key)
);

CREATE UNIQUE INDEX scim_users_by_id ON scim_users (org_id, id);
CREATE INDEX scim_users_by_external_id ON scim_users (org_id, external_id);

CREATE TABLE scim_groups (
    team_id TEXT PRIMARY KEY REFERENCES teams (id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    external_id TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX scim_groups_by_org ON scim_groups (org_id);
