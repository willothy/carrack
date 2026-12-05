-- A server registered with Carrack Cloud signs client assertions with its own
-- key instead of holding a client secret.
ALTER TABLE cloud_link ADD COLUMN private_key BLOB;

-- Keys that sign protocol sessions; replaced keys verify until verify_until.
CREATE TABLE session_keys (
    id TEXT PRIMARY KEY,
    secret BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    verify_until INTEGER
);
