use chrono::{DateTime, Utc};
use gantry_core::{
    Digest, Error, Result,
    audit::{Actor, AuditEvent},
    auth::Token,
    model::{BlobLink, Org, Package, Registry, Tag, Upload, Version},
};
use turso::{Row, Value};

pub fn db_err(err: turso::Error) -> Error {
    let message = err.to_string();
    if message.contains("UNIQUE constraint failed") {
        Error::Conflict(message)
    } else {
        Error::Database(message)
    }
}

pub fn millis(at: DateTime<Utc>) -> i64 {
    at.timestamp_millis()
}

pub fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).expect("current time is representable")
}

fn value(row: &Row, idx: usize) -> Result<Value> {
    row.get_value(idx).map_err(db_err)
}

pub fn text(row: &Row, idx: usize) -> Result<String> {
    opt_text(row, idx)?.ok_or_else(|| Error::Database(format!("column {idx} is null")))
}

pub fn opt_text(row: &Row, idx: usize) -> Result<Option<String>> {
    match value(row, idx)? {
        Value::Null => Ok(None),
        Value::Text(s) => Ok(Some(s)),
        other => Err(Error::Database(format!("column {idx}: expected text, got {other:?}"))),
    }
}

pub fn int(row: &Row, idx: usize) -> Result<i64> {
    opt_int(row, idx)?.ok_or_else(|| Error::Database(format!("column {idx} is null")))
}

pub fn opt_int(row: &Row, idx: usize) -> Result<Option<i64>> {
    match value(row, idx)? {
        Value::Null => Ok(None),
        Value::Integer(i) => Ok(Some(i)),
        other => Err(Error::Database(format!("column {idx}: expected integer, got {other:?}"))),
    }
}

pub fn blob(row: &Row, idx: usize) -> Result<Vec<u8>> {
    match value(row, idx)? {
        Value::Blob(b) => Ok(b),
        other => Err(Error::Database(format!("column {idx}: expected blob, got {other:?}"))),
    }
}

pub fn ts(row: &Row, idx: usize) -> Result<DateTime<Utc>> {
    to_ts(int(row, idx)?)
}

pub fn opt_ts(row: &Row, idx: usize) -> Result<Option<DateTime<Utc>>> {
    opt_int(row, idx)?.map(to_ts).transpose()
}

fn to_ts(ms: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms).ok_or_else(|| Error::Database(format!("invalid timestamp {ms}")))
}

fn json<T: serde::de::DeserializeOwned>(row: &Row, idx: usize) -> Result<T> {
    serde_json::from_str(&text(row, idx)?).map_err(|e| Error::Database(format!("column {idx}: {e}")))
}

fn digest(s: String) -> Result<Digest> {
    s.parse().map_err(|e| Error::Database(format!("stored digest: {e}")))
}

pub const ORG_COLS: &str = "id, slug, name, created_at";

pub fn org(row: &Row) -> Result<Org> {
    Ok(Org { id: text(row, 0)?, slug: text(row, 1)?, name: text(row, 2)?, created_at: ts(row, 3)? })
}

pub const REGISTRY_COLS: &str = "id, org_id, slug, format, visibility, description, created_at";

pub fn registry(row: &Row) -> Result<Registry> {
    Ok(Registry {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        slug: text(row, 2)?,
        format: text(row, 3)?.parse()?,
        visibility: text(row, 4)?.parse()?,
        description: opt_text(row, 5)?,
        created_at: ts(row, 6)?,
    })
}

pub const PACKAGE_COLS: &str = "id, registry_id, name, created_at, updated_at";

pub fn package(row: &Row) -> Result<Package> {
    Ok(Package {
        id: text(row, 0)?,
        registry_id: text(row, 1)?,
        name: text(row, 2)?,
        created_at: ts(row, 3)?,
        updated_at: ts(row, 4)?,
    })
}

pub const VERSION_COLS: &str =
    "v.id, v.package_id, v.version, v.digest, v.size, v.metadata, v.yanked, v.created_at, v.created_by";

pub fn version(row: &Row) -> Result<Version> {
    Ok(Version {
        id: text(row, 0)?,
        package_id: text(row, 1)?,
        version: text(row, 2)?,
        digest: opt_text(row, 3)?.map(digest).transpose()?,
        size: int(row, 4)?,
        metadata: json(row, 5)?,
        yanked: int(row, 6)? != 0,
        created_at: ts(row, 7)?,
        created_by: opt_text(row, 8)?,
    })
}

pub const TAG_COLS: &str = "t.name, t.version_id, v.version, t.updated_at";

pub fn tag(row: &Row) -> Result<Tag> {
    Ok(Tag { name: text(row, 0)?, version_id: text(row, 1)?, version: text(row, 2)?, updated_at: ts(row, 3)? })
}

pub fn blob_link(row: &Row) -> Result<BlobLink> {
    Ok(BlobLink { digest: digest(text(row, 0)?)?, size: int(row, 1)?, media_type: opt_text(row, 2)? })
}

pub const UPLOAD_COLS: &str = "id, registry_id, package_name, size, parts, created_at";

pub fn upload(row: &Row) -> Result<Upload> {
    Ok(Upload {
        id: text(row, 0)?,
        registry_id: text(row, 1)?,
        package_name: text(row, 2)?,
        size: int(row, 3)?,
        parts: int(row, 4)?,
        created_at: ts(row, 5)?,
    })
}

pub const TOKEN_COLS: &str = "id, org_id, name, description, grants, instance_admin, allowed_cidrs, \
     expires_at, created_at, created_by, last_used_at, revoked_at, secret_hash";

pub fn token(row: &Row) -> Result<(Token, String)> {
    let token = Token {
        id: text(row, 0)?,
        org_id: opt_text(row, 1)?,
        name: text(row, 2)?,
        description: opt_text(row, 3)?,
        grants: json(row, 4)?,
        instance_admin: int(row, 5)? != 0,
        allowed_cidrs: json(row, 6)?,
        expires_at: opt_ts(row, 7)?,
        created_at: ts(row, 8)?,
        created_by: opt_text(row, 9)?,
        last_used_at: opt_ts(row, 10)?,
        revoked_at: opt_ts(row, 11)?,
    };
    Ok((token, text(row, 12)?))
}

pub const AUDIT_COLS: &str = "seq, id, at, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash";

pub fn audit_event(row: &Row) -> Result<AuditEvent> {
    let actor: Actor = json(row, 4)?;
    Ok(AuditEvent {
        seq: int(row, 0)?,
        id: text(row, 1)?,
        at: ts(row, 2)?,
        org_id: opt_text(row, 3)?,
        actor,
        action: text(row, 5)?,
        target: text(row, 6)?,
        details: json(row, 7)?,
        ip: opt_text(row, 8)?,
        user_agent: opt_text(row, 9)?,
        prev_hash: text(row, 10)?,
        hash: text(row, 11)?,
    })
}
