-- Folded names (see carrack_core::search) for crates.io-style lookups.
ALTER TABLE packages ADD COLUMN folded_name TEXT NOT NULL DEFAULT '';
UPDATE packages SET folded_name = replace(lower(name), '-', '_');
CREATE INDEX packages_by_folded_name ON packages (registry_id, folded_name);

-- Name grams for substring search: the three characters at every position of
-- the folded name, padded with '$'.
CREATE TABLE package_grams (
    gram TEXT NOT NULL,
    registry_id TEXT NOT NULL,
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    PRIMARY KEY (gram, registry_id, package_id)
);

CREATE INDEX package_grams_by_package ON package_grams (package_id);

WITH RECURSIVE positions (id, registry_id, padded, i) AS (
    SELECT id, registry_id, folded_name || '$$', 1 FROM packages WHERE folded_name != ''
    UNION ALL
    SELECT id, registry_id, padded, i + 1 FROM positions WHERE i < length(padded) - 2
)
INSERT INTO package_grams (gram, registry_id, package_id)
SELECT DISTINCT substr(padded, i, 3), registry_id, id FROM positions;

-- The latest version of each package.
CREATE INDEX versions_by_package_age ON versions (package_id, created_at, id);

-- Audit filters.
ALTER TABLE audit_events ADD COLUMN actor_id TEXT;
ALTER TABLE audit_events ADD COLUMN actor_name TEXT;
UPDATE audit_events SET actor_id = json_extract(actor, '$.id'), actor_name = json_extract(actor, '$.name');
CREATE INDEX audit_events_by_actor_id ON audit_events (chain, actor_id, seq);
CREATE INDEX audit_events_by_actor_name ON audit_events (chain, actor_name, seq);
CREATE INDEX audit_events_by_action ON audit_events (chain, action, seq);
CREATE INDEX audit_events_by_target ON audit_events (chain, target);
CREATE INDEX audit_events_by_time ON audit_events (chain, at);
