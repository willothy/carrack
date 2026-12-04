ALTER TABLE registries ADD COLUMN upstream_url TEXT;
ALTER TABLE registries ADD COLUMN upstream_username TEXT;
ALTER TABLE registries ADD COLUMN upstream_password BYTEA;
ALTER TABLE registries ADD COLUMN upstream_ttl BIGINT;

CREATE TABLE upstream_entries (
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    key TEXT COLLATE "C" NOT NULL,
    digest TEXT NOT NULL,
    size BIGINT NOT NULL,
    etag TEXT,
    fetched_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (registry_id, key)
);

CREATE INDEX upstream_entries_by_digest ON upstream_entries (digest);
