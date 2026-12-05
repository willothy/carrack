-- Folded names (see carrack_core::search) for crates.io-style lookups.
ALTER TABLE packages ADD COLUMN folded_name TEXT COLLATE "C" NOT NULL DEFAULT '';
UPDATE packages SET folded_name = replace(lower(name), '-', '_');
DROP INDEX packages_by_folded_name;
CREATE INDEX packages_by_folded_name ON packages (registry_id, folded_name);

-- Name grams for substring search: the three characters at every position of
-- the folded name, padded with '$'.
CREATE TABLE package_grams (
    gram TEXT COLLATE "C" NOT NULL,
    registry_id TEXT NOT NULL,
    package_id TEXT NOT NULL REFERENCES packages (id) ON DELETE CASCADE,
    PRIMARY KEY (gram, registry_id, package_id)
);

CREATE INDEX package_grams_by_package ON package_grams (package_id);

INSERT INTO package_grams (gram, registry_id, package_id)
SELECT DISTINCT substr(p.folded_name || '$$', i, 3), p.registry_id, p.id
FROM packages p, generate_series(1, length(p.folded_name)) AS i;

-- The latest version of each package.
CREATE INDEX versions_by_package_age ON versions (package_id, created_at, id);

-- Audit filters. Prefix filters are byte-order ranges, so action and target
-- compare in the "C" collation.
ALTER TABLE audit_events
    ADD COLUMN actor_id TEXT,
    ADD COLUMN actor_name TEXT,
    ALTER COLUMN action TYPE TEXT COLLATE "C",
    ALTER COLUMN target TYPE TEXT COLLATE "C";
UPDATE audit_events SET actor_id = actor ->> 'id', actor_name = actor ->> 'name';
CREATE INDEX audit_events_by_actor_id ON audit_events (chain, actor_id, seq);
CREATE INDEX audit_events_by_actor_name ON audit_events (chain, actor_name, seq);
CREATE INDEX audit_events_by_action ON audit_events (chain, action, seq);
CREATE INDEX audit_events_by_target ON audit_events (chain, target);
CREATE INDEX audit_events_by_time ON audit_events (chain, at);
