-- Signature policies for OCI registries, and the verdicts cached under them.
CREATE TABLE signature_policies (
    registry_id TEXT PRIMARY KEY REFERENCES registries (id) ON DELETE CASCADE,
    policy JSONB NOT NULL,
    revision TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE signature_verdicts (
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    registry_id TEXT NOT NULL REFERENCES registries (id) ON DELETE CASCADE,
    version_id TEXT NOT NULL REFERENCES versions (id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    status TEXT NOT NULL,
    details JSONB NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (package_id, digest)
);

CREATE INDEX signature_verdicts_by_registry ON signature_verdicts (registry_id, revision, status);
CREATE INDEX signature_verdicts_by_version ON signature_verdicts (version_id);
