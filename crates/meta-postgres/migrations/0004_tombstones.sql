CREATE TABLE version_tombstones (
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    package_name TEXT COLLATE "C" NOT NULL,
    version TEXT COLLATE "C" NOT NULL,
    unpublished_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (registry_id, package_name, version)
);
