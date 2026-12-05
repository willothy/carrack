//! Two-factor authentication for Carrack Cloud accounts: an authenticator app
//! (TOTP, RFC 6238), passkeys and security keys (WebAuthn), and single-use
//! recovery codes.
//!
//! Once an account has a factor, a sign-in with GitHub, Google, or an email
//! link opens a session that can do nothing until it passes one
//! ([`crate::accounts::session`] ignores it). A sign-in through a company's
//! SSO is not asked: the company's identity provider owns the second factor
//! there. Wrong codes and failed assertions are counted per account and
//! rate limited, and every attempt is audited.

use carrack_core::{Error, Result, auth::hash_secret};
use carrack_oidc::random_secret;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, types::Json};
use totp_rs::{Builder, Totp};
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Uuid,
};

use crate::{
    Cloud, Origin,
    accounts::{self, User},
    audit,
    db::db_err,
};

/// Second factors, as sessions and audit events name them.
pub const TOTP: &str = "totp";
pub const WEBAUTHN: &str = "webauthn";
pub const RECOVERY: &str = "recovery";

/// At most this many wrong second factors per session or token in
/// `SHORT_WINDOW`...
const SHORT_LIMIT: i64 = 5;
const SHORT_WINDOW: Duration = Duration::minutes(15);
/// ...and this many in a day.
const DAY_LIMIT: i64 = 20;
const DAY_WINDOW: Duration = Duration::days(1);
/// Across every session and token, at most this many wrong second factors
/// in a day before authenticator codes stop being checked: new sessions
/// from the first factor alone cannot guess on for ever. Recovery codes and
/// passkeys, which cannot be guessed, still work, so the owner keeps a way
/// in.
const ACCOUNT_DAY_LIMIT: i64 = 100;

const RECOVERY_CODES: usize = 10;
/// How long a WebAuthn ceremony may take.
const CEREMONY_TTL: Duration = Duration::minutes(5);

/// Associated data for a sealed TOTP secret.
pub fn totp_context(user_id: &str) -> String {
    format!("totp:{user_id}")
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PasskeyView {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// An account's factors.
#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    /// When the authenticator app was confirmed.
    pub totp: Option<DateTime<Utc>>,
    pub passkeys: Vec<PasskeyView>,
    pub recovery_codes_remaining: i64,
}

pub async fn status(cloud: &Cloud, user_id: &str) -> Result<Status> {
    let totp: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT confirmed_at FROM totp_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL")
            .bind(user_id)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    let passkeys: Vec<PasskeyView> = sqlx::query_as(
        "SELECT id, name, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    let recovery_codes_remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL")
            .bind(user_id)
            .fetch_one(&cloud.db)
            .await
            .map_err(db_err)?;
    Ok(Status { enabled: totp.is_some() || !passkeys.is_empty(), totp, passkeys, recovery_codes_remaining })
}

/// Whether the account has a confirmed authenticator app or a passkey.
pub async fn enabled(conn: &mut PgConnection, user_id: &str) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM totp_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL) \
         OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = $1)",
    )
    .bind(user_id)
    .fetch_one(conn)
    .await
    .map_err(db_err)
}

/// What checking a second factor came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Passed with this factor. For a sign-in, the cookie value of the new
    /// session that replaced the one passing it.
    Verified(&'static str, Option<String>),
    Wrong,
    /// Too many wrong attempts lately; nothing was checked.
    Limited,
}

/// Who is checking a factor and why, for the audit events: signing in, or
/// confirming a change to the account.
pub struct Attempt<'a> {
    pub user: &'a User,
    pub origin: &'a Origin,
    /// The session or token making the attempt.
    pub credential: Option<&'a str>,
    /// `sign_in`, or the change it confirms (`totp.remove`, ...).
    pub purpose: &'a str,
    /// The session that passes its second factor with this attempt.
    pub session: Option<&'a str>,
}

impl Attempt<'_> {
    async fn audit(&self, conn: &mut PgConnection, action: &str, mut details: Value) -> Result<()> {
        details["purpose"] = json!(self.purpose);
        let record = audit::record(self.user.actor(self.credential), self.origin, action, &self.user.id, details);
        audit::append(conn, &record).await
    }

    /// Locks the account's attempts and says whether it is over its limits,
    /// auditing a refused attempt.
    async fn limited(&self, conn: &mut PgConnection, method: &str) -> Result<bool> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('two-factor:' || $1))")
            .bind(&self.user.id)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
        let now = Utc::now();
        sqlx::query("DELETE FROM two_factor_failures WHERE user_id = $1 AND failed_at <= $2")
            .bind(&self.user.id)
            .bind(now - DAY_WINDOW)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
        let (short, day, account): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE credential IS NOT DISTINCT FROM $3 AND failed_at > $2), \
             count(*) FILTER (WHERE credential IS NOT DISTINCT FROM $3), count(*) \
             FROM two_factor_failures WHERE user_id = $1",
        )
        .bind(&self.user.id)
        .bind(now - SHORT_WINDOW)
        .bind(self.credential)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
        let limited = short >= SHORT_LIMIT || day >= DAY_LIMIT || (method == TOTP && account >= ACCOUNT_DAY_LIMIT);
        if limited {
            self.audit(conn, "auth.two_factor_limited", json!({ "method": method })).await?;
        }
        Ok(limited)
    }

    async fn failed(&self, conn: &mut PgConnection, method: &str, reason: &str) -> Result<()> {
        sqlx::query("INSERT INTO two_factor_failures (user_id, credential, failed_at) VALUES ($1, $2, now())")
            .bind(&self.user.id)
            .bind(self.credential)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
        self.audit(conn, "auth.two_factor_failed", json!({ "method": method, "reason": reason })).await
    }

    async fn passed(&self, conn: &mut PgConnection, method: &'static str) -> Result<Outcome> {
        let session = match self.session {
            Some(old) => accounts::rotate_session(conn, self.origin, self.user, old, method).await?.map(|(_, v)| v),
            None => None,
        };
        self.audit(conn, "auth.two_factor", json!({ "method": method })).await?;
        Ok(Outcome::Verified(method, session))
    }
}

/// How long confirming a second factor lets a session change the account
/// without confirming again.
pub const STEP_UP_TTL: Duration = Duration::minutes(5);

/// Until when `session` may change the account without another second
/// factor, if it confirmed one in the last `STEP_UP_TTL`.
pub async fn stepped_up(conn: &mut PgConnection, session: &str) -> Result<Option<DateTime<Utc>>> {
    let at: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT step_up_at FROM sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(session)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(at.flatten().map(|at| at + STEP_UP_TTL).filter(|until| *until > Utc::now()))
}

/// Records that `session` just confirmed a second factor.
pub async fn record_step_up(conn: &mut PgConnection, session: &str) -> Result<DateTime<Utc>> {
    let at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE sessions SET step_up_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING step_up_at",
    )
    .bind(session)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(Error::Unauthenticated)?;
    Ok(at + STEP_UP_TTL)
}

/// Checks a code from the authenticator app (six digits) or a recovery
/// code. An app code is accepted once: a code for a time step at or before
/// the last accepted one is a replay. A recovery code works once.
pub async fn verify_code(cloud: &Cloud, attempt: &Attempt<'_>, code: &str) -> Result<Outcome> {
    let code = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_lowercase();
    let method = if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) { TOTP } else { RECOVERY };
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    if attempt.limited(&mut tx, method).await? {
        tx.commit().await.map_err(db_err)?;
        return Ok(Outcome::Limited);
    }
    let checked = if method == TOTP {
        let factor: Option<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT secret, last_step FROM totp_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL FOR UPDATE",
        )
        .bind(&attempt.user.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        match factor {
            None => Err("no_authenticator"),
            Some((sealed, last_step)) => {
                let totp = totp(cloud, &attempt.user.id, &attempt.user.email, &sealed)?;
                match totp.check(&code, Utc::now().timestamp() as u64) {
                    None => Err("wrong"),
                    Some(step) if step as i64 <= last_step => Err("replay"),
                    Some(step) => {
                        sqlx::query("UPDATE totp_factors SET last_step = $2 WHERE user_id = $1")
                            .bind(&attempt.user.id)
                            .bind(step as i64)
                            .execute(&mut *tx)
                            .await
                            .map_err(db_err)?;
                        Ok(TOTP)
                    }
                }
            }
        }
    } else {
        // Codes from before keyed digests are plain SHA-256.
        let mut digests = recovery_digests(cloud, &attempt.user.id, &code);
        digests.push(hash_secret(&code));
        let used = sqlx::query(
            "UPDATE recovery_codes SET used_at = now() WHERE user_id = $1 AND code_hash = ANY($2) AND used_at IS NULL",
        )
        .bind(&attempt.user.id)
        .bind(&digests)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if used == 1 { Ok(RECOVERY) } else { Err("wrong") }
    };
    let outcome = match checked {
        Ok(method) => attempt.passed(&mut tx, method).await?,
        Err(reason) => {
            attempt.failed(&mut tx, method, reason).await?;
            Outcome::Wrong
        }
    };
    tx.commit().await.map_err(db_err)?;
    Ok(outcome)
}

fn totp(cloud: &Cloud, user_id: &str, email: &str, sealed: &[u8]) -> Result<Totp> {
    let secret = cloud.config.encryption_key.decrypt(&totp_context(user_id), sealed)?;
    totp_for(secret, email)
}

fn totp_for(secret: Vec<u8>, email: &str) -> Result<Totp> {
    Builder::new()
        .with_secret(secret)
        .with_account_name(email)
        .with_issuer(Some("Carrack"))
        .build()
        .map_err(|e| Error::internal(format!("TOTP: {e}")))
}

/// A new authenticator app waiting for its first code: the secret to type
/// in, the `otpauth://` URI, and that URI as a QR code (SVG).
#[derive(Serialize)]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
    pub qr_svg: String,
}

/// Starts adding an authenticator app, replacing one not yet confirmed.
/// An account has one app: a confirmed one has to be removed first.
pub async fn begin_totp(cloud: &Cloud, user: &User) -> Result<TotpSetup> {
    let secret: [u8; 20] = rand::rng().random();
    let totp = totp_for(secret.to_vec(), &user.email)?;
    let sealed = cloud.config.encryption_key.encrypt(&totp_context(&user.id), &secret)?;
    let stored = sqlx::query(
        "INSERT INTO totp_factors (user_id, secret, created_at) VALUES ($1, $2, now()) \
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, created_at = excluded.created_at, last_step = 0 \
         WHERE totp_factors.confirmed_at IS NULL",
    )
    .bind(&user.id)
    .bind(&sealed)
    .execute(&cloud.db)
    .await
    .map_err(db_err)?
    .rows_affected();
    if stored == 0 {
        return Err(Error::Conflict("an authenticator app is already set up; remove it first".into()));
    }
    let uri = totp.to_url().map_err(|e| Error::internal(format!("TOTP: {e}")))?;
    let qr_svg = qrcode::QrCode::new(uri.as_bytes())
        .map_err(|e| Error::internal(format!("QR code: {e}")))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build();
    Ok(TotpSetup { secret: totp.secret().to_base32(), uri, qr_svg })
}

/// Confirms the pending authenticator app with its first code. Returns the
/// recovery codes when this turned two-factor authentication on.
pub async fn confirm_totp(cloud: &Cloud, attempt: &Attempt<'_>, code: &str) -> Result<(Outcome, Option<Vec<String>>)> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    if attempt.limited(&mut tx, TOTP).await? {
        tx.commit().await.map_err(db_err)?;
        return Ok((Outcome::Limited, None));
    }
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT secret FROM totp_factors WHERE user_id = $1 AND confirmed_at IS NULL FOR UPDATE")
            .bind(&attempt.user.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    let Some(sealed) = sealed else {
        return Err(Error::invalid("there is no authenticator app waiting for its first code; start again"));
    };
    let totp = totp(cloud, &attempt.user.id, &attempt.user.email, &sealed)?;
    let Some(step) = totp.check(&code, Utc::now().timestamp() as u64) else {
        attempt.failed(&mut tx, TOTP, "wrong").await?;
        tx.commit().await.map_err(db_err)?;
        return Ok((Outcome::Wrong, None));
    };
    let first = !enabled(&mut tx, &attempt.user.id).await?;
    sqlx::query("UPDATE totp_factors SET confirmed_at = now(), last_step = $2 WHERE user_id = $1")
        .bind(&attempt.user.id)
        .bind(step as i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    attempt.audit(&mut tx, "two_factor.totp.add", json!({})).await?;
    let codes = if first { Some(replace_recovery_codes(cloud, &mut tx, attempt).await?) } else { None };
    tx.commit().await.map_err(db_err)?;
    Ok((Outcome::Verified(TOTP, None), codes))
}

/// A recovery code's keyed digests (see `EncryptionKey::digests`): about 50
/// bits of code would fall to a brute force from a plain hash in a
/// database leak, not without the encryption key.
fn recovery_digests(cloud: &Cloud, user_id: &str, code: &str) -> Vec<String> {
    cloud.encryption_key().digests(&format!("recovery-code:{user_id}"), code.as_bytes())
}

/// Replaces the account's recovery codes with new ones, returned once.
pub async fn replace_recovery_codes(
    cloud: &Cloud,
    conn: &mut PgConnection,
    attempt: &Attempt<'_>,
) -> Result<Vec<String>> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(&attempt.user.id)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    let raw: Vec<String> = {
        let mut rng = rand::rng();
        (0..RECOVERY_CODES)
            .map(|_| (0..10).map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char).collect())
            .collect()
    };
    for code in &raw {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, now())")
            .bind(&attempt.user.id)
            .bind(&recovery_digests(cloud, &attempt.user.id, code)[0])
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    attempt.audit(conn, "two_factor.recovery_codes.generate", json!({ "count": RECOVERY_CODES })).await?;
    Ok(raw.iter().map(|code| format!("{}-{}", &code[..5], &code[5..])).collect())
}

/// Removes the authenticator app, or the passkey with id `passkey`.
/// Removing the last factor turns two-factor authentication off and drops
/// the recovery codes. Returns false when there was no such factor.
pub async fn remove(cloud: &Cloud, attempt: &Attempt<'_>, passkey: Option<&str>) -> Result<bool> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let removed = match passkey {
        None => {
            sqlx::query("DELETE FROM totp_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL")
                .bind(&attempt.user.id)
                .execute(&mut *tx)
                .await
        }
        Some(id) => {
            sqlx::query("DELETE FROM webauthn_credentials WHERE user_id = $1 AND id = $2")
                .bind(&attempt.user.id)
                .bind(id)
                .execute(&mut *tx)
                .await
        }
    }
    .map_err(db_err)?
    .rows_affected();
    if removed == 0 {
        return Ok(false);
    }
    let (action, details) = match passkey {
        None => ("two_factor.totp.remove", json!({})),
        Some(id) => ("two_factor.passkey.remove", json!({ "passkey": id })),
    };
    attempt.audit(&mut tx, action, details).await?;
    if !enabled(&mut tx, &attempt.user.id).await? {
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
            .bind(&attempt.user.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        attempt.audit(&mut tx, "two_factor.disable", json!({})).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(true)
}

/// WebAuthn's user handle: stable per account, and not its id.
fn user_handle(user_id: &str) -> Uuid {
    // The label is historical (from before the rename to Carrack): registered passkeys hold handles derived
    // with it, so it must not change.
    let digest = Sha256::digest(format!("gantry-webauthn:{user_id}").as_bytes());
    Uuid::from_bytes(digest[..16].try_into().expect("16 bytes"))
}

fn webauthn(cloud: &Cloud) -> Result<&webauthn_rs::Webauthn> {
    cloud.webauthn.as_ref().ok_or_else(|| Error::invalid("passkeys are not available on this server"))
}

async fn passkeys(conn: &mut PgConnection, user_id: &str) -> Result<Vec<(String, Passkey)>> {
    let rows: Vec<(String, Json<Passkey>)> =
        sqlx::query_as("SELECT id, passkey FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at")
            .bind(user_id)
            .fetch_all(conn)
            .await
            .map_err(db_err)?;
    Ok(rows.into_iter().map(|(id, Json(passkey))| (id, passkey)).collect())
}

async fn store_ceremony(cloud: &Cloud, user_id: &str, kind: &str, state: Value) -> Result<String> {
    let handle = random_secret();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE expires_at <= now()").execute(&mut *tx).await.map_err(db_err)?;
    sqlx::query("INSERT INTO webauthn_ceremonies (id, user_id, kind, state, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(hash_secret(&handle))
        .bind(user_id)
        .bind(kind)
        .bind(Json(state))
        .bind(Utc::now() + CEREMONY_TTL)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(handle)
}

/// Takes a ceremony, so it completes once.
async fn take_ceremony(conn: &mut PgConnection, user_id: &str, kind: &str, handle: &str) -> Result<Value> {
    let state: Option<Json<Value>> = sqlx::query_scalar(
        "DELETE FROM webauthn_ceremonies WHERE id = $1 AND user_id = $2 AND kind = $3 AND expires_at > now() \
         RETURNING state",
    )
    .bind(hash_secret(handle))
    .bind(user_id)
    .bind(kind)
    .fetch_optional(conn)
    .await
    .map_err(db_err)?;
    state.map(|Json(state)| state).ok_or_else(|| Error::invalid("this passkey prompt expired; try again"))
}

/// Starts registering a passkey or security key called `name`; returns the
/// options for `navigator.credentials.create` and the ceremony's handle.
pub async fn begin_passkey(cloud: &Cloud, user: &User, name: &str) -> Result<(CreationChallengeResponse, String)> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(Error::invalid("name the key in 1 to 64 characters"));
    }
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    let exclude = passkeys(&mut conn, &user.id).await?.into_iter().map(|(_, p)| p.cred_id().clone()).collect();
    let display = user.name.as_deref().unwrap_or(&user.email);
    let (options, state) = webauthn(cloud)?
        .start_passkey_registration(user_handle(&user.id), &user.email, display, Some(exclude))
        .map_err(|e| Error::internal(format!("WebAuthn: {e}")))?;
    // Whether two-factor authentication was on when it started: a ceremony
    // started without it may not finish once it is on (see `finish_passkey`).
    let two_factor = enabled(&mut conn, &user.id).await?;
    let state = json!({ "name": name, "registration": state, "two_factor": two_factor });
    Ok((options, store_ceremony(cloud, &user.id, "register", state).await?))
}

/// Finishes registering a passkey. Returns the recovery codes when this
/// turned two-factor authentication on.
pub async fn finish_passkey(
    cloud: &Cloud,
    attempt: &Attempt<'_>,
    handle: &str,
    credential: &RegisterPublicKeyCredential,
) -> Result<Option<Vec<String>>> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let state = take_ceremony(&mut tx, &attempt.user.id, "register", handle).await?;
    let name = state["name"].as_str().unwrap_or("Passkey").to_owned();
    let registration: PasskeyRegistration =
        serde_json::from_value(state["registration"].clone()).map_err(Error::internal)?;
    let passkey = webauthn(cloud)?
        .finish_passkey_registration(credential, &registration)
        .map_err(|e| Error::invalid(format!("the key could not be registered: {e}")))?;
    let id = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, passkey.cred_id());
    let first = !enabled(&mut tx, &attempt.user.id).await?;
    if !first && state["two_factor"] != json!(true) {
        return Err(Error::forbidden(
            "two-factor authentication was turned on after this key's registration started; start again",
        ));
    }
    sqlx::query(
        "INSERT INTO webauthn_credentials (id, user_id, name, passkey, created_at) VALUES ($1, $2, $3, $4, now())",
    )
    .bind(&id)
    .bind(&attempt.user.id)
    .bind(&name)
    .bind(Json(&passkey))
    .execute(&mut *tx)
    .await
    .map_err(|e| match db_err(e) {
        Error::Conflict(_) => Error::Conflict("this key is already registered".into()),
        other => other,
    })?;
    attempt.audit(&mut tx, "two_factor.passkey.add", json!({ "passkey": id, "name": name })).await?;
    let codes = if first { Some(replace_recovery_codes(cloud, &mut tx, attempt).await?) } else { None };
    tx.commit().await.map_err(db_err)?;
    Ok(codes)
}

/// Starts an assertion with any of the account's passkeys.
pub async fn begin_assertion(cloud: &Cloud, user: &User) -> Result<(RequestChallengeResponse, String)> {
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    let keys: Vec<Passkey> = passkeys(&mut conn, &user.id).await?.into_iter().map(|(_, p)| p).collect();
    if keys.is_empty() {
        return Err(Error::invalid("this account has no passkeys"));
    }
    let (options, state) =
        webauthn(cloud)?.start_passkey_authentication(&keys).map_err(|e| Error::internal(format!("WebAuthn: {e}")))?;
    let state = serde_json::to_value(state).map_err(Error::internal)?;
    Ok((options, store_ceremony(cloud, &user.id, "authenticate", state).await?))
}

/// Checks a passkey assertion. A failed one counts against the account's
/// limits like a wrong code.
pub async fn finish_assertion(
    cloud: &Cloud,
    attempt: &Attempt<'_>,
    handle: &str,
    credential: &PublicKeyCredential,
) -> Result<Outcome> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    if attempt.limited(&mut tx, WEBAUTHN).await? {
        tx.commit().await.map_err(db_err)?;
        return Ok(Outcome::Limited);
    }
    let state = take_ceremony(&mut tx, &attempt.user.id, "authenticate", handle).await?;
    let state: PasskeyAuthentication = serde_json::from_value(state).map_err(Error::internal)?;
    let result = match webauthn(cloud)?.finish_passkey_authentication(credential, &state) {
        Ok(result) => result,
        Err(err) => {
            tracing::info!(user = attempt.user.id, error = %err, "passkey assertion failed");
            attempt.failed(&mut tx, WEBAUTHN, "assertion").await?;
            tx.commit().await.map_err(db_err)?;
            return Ok(Outcome::Wrong);
        }
    };
    for (id, mut passkey) in passkeys(&mut tx, &attempt.user.id).await? {
        if passkey.cred_id() == result.cred_id() {
            passkey.update_credential(&result);
            sqlx::query("UPDATE webauthn_credentials SET passkey = $2, last_used_at = now() WHERE id = $1")
                .bind(&id)
                .bind(Json(&passkey))
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
    }
    let outcome = attempt.passed(&mut tx, WEBAUTHN).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_handles_are_stable_and_distinct() {
        assert_eq!(user_handle("a"), user_handle("a"));
        assert_ne!(user_handle("a"), user_handle("b"));
    }

    #[test]
    fn totp_matches_rfc_6238() {
        // RFC 6238 appendix B, SHA-1, keeping the last six of its eight digits.
        let totp = totp_for(b"12345678901234567890".to_vec(), "a@example.com").unwrap();
        assert_eq!(totp.generate(59).to_string(), "287082");
        assert_eq!(totp.generate(1111111109).to_string(), "081804");
        assert_eq!(totp.check("287082", 59), Some(1));
        assert_eq!(totp.check("287082", 89), Some(1), "one step of skew");
        assert_eq!(totp.check("287082", 119), None);
    }
}
