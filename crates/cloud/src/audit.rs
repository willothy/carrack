//! The cloud's audit log: every mutation records an event in the same
//! transaction, chained by hash exactly like a registry server's org chains
//! (`carrack_core::audit`), so editing or removing an event breaks the chain.

use carrack_core::{
    Error, Result,
    audit::{Actor, AuditEvent, AuditRecord, GENESIS_HASH, chain_hash, verify_events},
    model::new_id,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, types::Json};

use crate::{Cloud, Origin, db::db_err};

/// The cloud has one chain.
const CHAIN: &str = "cloud";

pub fn record(actor: Actor, origin: &Origin, action: &str, target: impl Into<String>, details: Value) -> AuditRecord {
    AuditRecord {
        org_id: None,
        actor,
        action: action.to_owned(),
        target: target.into(),
        details,
        ip: origin.ip.clone(),
        user_agent: origin.user_agent.clone(),
    }
}

/// Appends an event. The upsert locks the chain's head until the
/// transaction ends, so appends from any replica take turns.
pub async fn append(conn: &mut PgConnection, record: &AuditRecord) -> Result<()> {
    let prev: String = sqlx::query_scalar(
        "INSERT INTO audit_chains (chain, head) VALUES ($1, $2) \
         ON CONFLICT (chain) DO UPDATE SET head = audit_chains.head RETURNING head",
    )
    .bind(CHAIN)
    .bind(GENESIS_HASH)
    .fetch_one(&mut *conn)
    .await
    .map_err(db_err)?;
    let id = new_id();
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).expect("now is a valid timestamp");
    let hash = chain_hash(&prev, &id, at, record);
    sqlx::query(
        "INSERT INTO audit_events (id, at, actor, action, target, details, ip, user_agent, prev_hash, hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&id)
    .bind(at)
    .bind(Json(&record.actor))
    .bind(&record.action)
    .bind(&record.target)
    .bind(Json(&record.details))
    .bind(&record.ip)
    .bind(&record.user_agent)
    .bind(&prev)
    .bind(&hash)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE audit_chains SET head = $1 WHERE chain = $2")
        .bind(&hash)
        .bind(CHAIN)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

type EventRow = (
    i64,
    String,
    DateTime<Utc>,
    Json<Actor>,
    String,
    String,
    Json<Value>,
    Option<String>,
    Option<String>,
    String,
    String,
);

pub async fn verify(cloud: &Cloud) -> Result<usize> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, id, at, actor, action, target, details, ip, user_agent, prev_hash, hash FROM audit_events ORDER BY seq",
    )
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    let events: Vec<AuditEvent> = rows
        .into_iter()
        .map(|(seq, id, at, actor, action, target, details, ip, user_agent, prev_hash, hash)| AuditEvent {
            seq,
            id,
            at,
            org_id: None,
            actor: actor.0,
            action,
            target,
            details: details.0,
            ip,
            user_agent,
            prev_hash,
            hash,
        })
        .collect();
    verify_events(&events, GENESIS_HASH.to_owned())
        .map_err(|seq| Error::internal(format!("the audit chain is broken at event {seq}")))?;
    Ok(events.len())
}
