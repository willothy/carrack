ALTER TABLE registries ADD COLUMN upstream_url TEXT;
ALTER TABLE registries ADD COLUMN upstream_username TEXT;
ALTER TABLE registries ADD COLUMN upstream_password BLOB;
ALTER TABLE registries ADD COLUMN upstream_ttl INTEGER;

CREATE TABLE upstream_entries (
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    etag TEXT,
    fetched_at INTEGER NOT NULL,
    PRIMARY KEY (registry_id, key)
);

CREATE INDEX upstream_entries_by_digest ON upstream_entries (digest);
