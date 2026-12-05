-- Two-factor authentication for sign-ins with GitHub, Google, or an email link (company SSO sign-ins leave it to
-- the company's IdP), the sign-in methods people turned off, and what the account settings show of sessions.

-- An authenticator app (TOTP, RFC 6238). The secret is sealed with the encryption key, bound to the user.
-- `confirmed_at` is null until the person entered a first code. `last_step` is the newest 30-second step a code was
-- accepted for: codes for it or earlier steps are replays.
CREATE TABLE totp_factors (
    user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret BYTEA NOT NULL,
    confirmed_at TIMESTAMPTZ,
    last_step BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL
);

-- Passkeys and security keys (WebAuthn). `id` is the credential id, base64url; `passkey` is webauthn-rs's
-- credential record (public key, counter, backup state).
CREATE TABLE webauthn_credentials (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    passkey JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX webauthn_credentials_by_user ON webauthn_credentials (user_id);

-- WebAuthn registrations and assertions in progress; `id` hashes the handle the browser holds.
CREATE TABLE webauthn_ceremonies (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX webauthn_ceremonies_by_expiry ON webauthn_ceremonies (expires_at);

-- Single-use recovery codes, stored hashed.
CREATE TABLE recovery_codes (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- Wrong second factors, for rate limits per account.
CREATE TABLE two_factor_failures (
    id BIGSERIAL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    failed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX two_factor_failures_by_user ON two_factor_failures (user_id, failed_at);

-- Sign-in methods (`github`, `google`, `email`) a person unlinked: signing in with one no longer links it again
-- by email address. Linking it from the account settings removes the row.
CREATE TABLE unlinked_providers (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    unlinked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, provider)
);

-- How each browser session signed in, whether it passed the second factor, and where it was seen.
ALTER TABLE sessions ADD COLUMN method TEXT;
ALTER TABLE sessions ADD COLUMN second_factor TEXT;
ALTER TABLE sessions ADD COLUMN ip TEXT;
ALTER TABLE sessions ADD COLUMN user_agent TEXT;
ALTER TABLE sessions ADD COLUMN last_seen_at TIMESTAMPTZ;
-- When the session last confirmed it is the person with a second factor: changes to the account accept that for a
-- few minutes instead of another code.
ALTER TABLE sessions ADD COLUMN step_up_at TIMESTAMPTZ;
-- An identity a first factor named for an account with two-factor authentication: it is linked only once the
-- session passes the second factor.
ALTER TABLE sessions ADD COLUMN pending_identity JSONB;

-- The authentication methods (`amr`) an authorization code's ID token names, and the session behind codes and
-- tokens, so revoking a session revokes the tokens it issued.
ALTER TABLE auth_codes ADD COLUMN amr JSONB;
ALTER TABLE auth_codes ADD COLUMN session_id TEXT;
ALTER TABLE api_tokens ADD COLUMN session_id TEXT;

CREATE INDEX api_tokens_by_session ON api_tokens (session_id) WHERE session_id IS NOT NULL;

-- A GitHub sign-in started from the account settings links GitHub to this user instead of signing in.
ALTER TABLE login_states ADD COLUMN link_user_id TEXT;
