-- Registry servers authenticate with their own key (private_key_jwt): the
-- cloud keeps only the public key set. Clients registered with a secret keep
-- it until they roll to a key.
ALTER TABLE oauth_clients ADD COLUMN jwks JSONB;

-- Client assertions seen, so each is accepted once; rows outlive their
-- assertion's expiry only until the next check prunes them.
CREATE TABLE client_assertions (
    client_id TEXT NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    jti TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (client_id, jti)
);

-- Data keys of the encryption keyring, wrapped by a KMS.
CREATE TABLE kms_data_keys (
    name TEXT PRIMARY KEY,
    wrapped BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
