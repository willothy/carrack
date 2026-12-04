ALTER TABLE blobs ADD COLUMN referenced_at INTEGER;
ALTER TABLE blobs ADD COLUMN claimed_at INTEGER;
UPDATE blobs SET referenced_at = created_at;

ALTER TABLE package_blobs ADD COLUMN referenced_at INTEGER;
UPDATE package_blobs SET referenced_at = created_at;

CREATE INDEX package_blobs_by_digest ON package_blobs (digest);
CREATE INDEX versions_by_digest ON versions (digest);

CREATE TABLE retention_policies (
    registry_id TEXT PRIMARY KEY REFERENCES registries (id) ON DELETE CASCADE,
    policy TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE gc_runs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    org_id TEXT,
    registry_id TEXT,
    trigger TEXT NOT NULL,
    requested_by TEXT,
    dry_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    stats TEXT NOT NULL,
    errors TEXT NOT NULL
);

CREATE TABLE leases (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
