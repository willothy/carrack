-- A server registered with Carrack Cloud signs client assertions with its own
-- key instead of holding a client secret.
ALTER TABLE cloud_link ADD COLUMN private_key BYTEA;

-- Keys that sign protocol sessions; replaced keys verify until verify_until.
CREATE TABLE session_keys (
    id TEXT PRIMARY KEY,
    secret BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    verify_until TIMESTAMPTZ
);
