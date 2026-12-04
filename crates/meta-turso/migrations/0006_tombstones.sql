CREATE TABLE version_tombstones (
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    unpublished_at INTEGER NOT NULL,
    PRIMARY KEY (registry_id, package_name, version)
);
