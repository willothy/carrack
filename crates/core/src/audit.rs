//! Tamper-evident audit log.
//!
//! Every mutation records an event in the same transaction as the change. Each
//! org has its own hash chain: an event's hash covers its contents and the
//! previous event's hash, so editing or deleting a past event breaks every
//! hash after it. Instance-level events (creating orgs) form their own chain.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    Anonymous,
    Token,
    System,
    /// A person; `id` is the user id and `name` their email.
    User,
    /// A CI job using trusted publishing; `id` is its OIDC subject and
    /// `name` the issuer.
    Workload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub id: Option<String>,
    pub name: Option<String>,
    /// The token or session a user acted through. Omitted when absent so
    /// events recorded before it existed keep their hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl Actor {
    pub fn system() -> Self {
        Self { kind: ActorKind::System, id: None, name: None, token: None }
    }

    pub fn user(user: &crate::identity::User) -> Self {
        Self { kind: ActorKind::User, id: Some(user.id.clone()), name: Some(user.email.clone()), token: None }
    }
}

/// An event about to be recorded.
#[derive(Clone, Debug)]
pub struct AuditRecord {
    pub org_id: Option<String>,
    pub actor: Actor,
    pub action: String,
    pub target: String,
    pub details: Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub id: String,
    pub at: DateTime<Utc>,
    pub org_id: Option<String>,
    pub actor: Actor,
    pub action: String,
    pub target: String,
    pub details: Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Clone, Debug, Default)]
pub struct AuditQuery {
    pub org_id: Option<String>,
    /// Only events with a sequence number below this, for paging backwards.
    pub before: Option<i64>,
    /// Only events with a sequence number above this, for paging forwards.
    pub after: Option<i64>,
    pub action: Option<String>,
    /// Only events whose action starts with this, such as `token.`.
    pub action_prefix: Option<String>,
    /// Only events whose actor has this id (a user, token, or workload
    /// subject) or this name (an email, token name, or issuer).
    pub actor: Option<String>,
    /// Only events whose target starts with this, such as `acme/containers/`.
    pub target_prefix: Option<String>,
    /// Only events at or after this time.
    pub since: Option<DateTime<Utc>>,
    /// Only events before this time.
    pub until: Option<DateTime<Utc>>,
    pub limit: usize,
    pub ascending: bool,
}

/// How far an audit export sink has got in one chain: the last event it
/// delivered. Chains are org ids, or `""` for the instance chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditExportCursor {
    pub sink: String,
    pub chain: String,
    pub seq: i64,
    pub hash: String,
    pub updated_at: DateTime<Utc>,
}

pub fn chain_hash(prev_hash: &str, id: &str, at: DateTime<Utc>, record: &AuditRecord) -> String {
    let body = serde_json::json!({
        "prev": prev_hash,
        "id": id,
        "at": at.timestamp_millis(),
        "org_id": record.org_id,
        "actor": record.actor,
        "action": record.action,
        "target": record.target,
        "details": record.details,
        "ip": record.ip,
        "user_agent": record.user_agent,
    });
    let mut out = String::new();
    canonical_json(&body, &mut out);
    hex::encode(Sha256::digest(out.as_bytes()))
}

/// Serializes JSON with object keys sorted, so the hash does not depend on
/// map ordering in whichever process wrote or reads the event.
fn canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonical_json(value, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[derive(Debug, Serialize)]
pub struct ChainVerification {
    pub events: usize,
    pub head: String,
    /// The first event whose stored hashes do not match, if any.
    pub broken_at: Option<i64>,
}

/// Checks events in ascending order, continuing from `prev_hash`.
pub fn verify_events<'a>(
    events: impl IntoIterator<Item = &'a AuditEvent>,
    mut prev_hash: String,
) -> Result<String, i64> {
    for event in events {
        let record = AuditRecord {
            org_id: event.org_id.clone(),
            actor: event.actor.clone(),
            action: event.action.clone(),
            target: event.target.clone(),
            details: event.details.clone(),
            ip: event.ip.clone(),
            user_agent: event.user_agent.clone(),
        };
        if event.prev_hash != prev_hash || chain_hash(&prev_hash, &event.id, event.at, &record) != event.hash {
            return Err(event.seq);
        }
        prev_hash = event.hash.clone();
    }
    Ok(prev_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ignores_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"y":[1,{"q":2,"p":1}],"x":"s"}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"x":"s","y":[1,{"p":1,"q":2}]},"b":1}"#).unwrap();
        let (mut sa, mut sb) = (String::new(), String::new());
        canonical_json(&a, &mut sa);
        canonical_json(&b, &mut sb);
        assert_eq!(sa, sb);
    }

    #[test]
    fn detects_tampering() {
        let at = Utc::now();
        let record = AuditRecord {
            org_id: Some("org".into()),
            actor: Actor::system(),
            action: "registry.create".into(),
            target: "acme/containers".into(),
            details: serde_json::json!({"format": "oci"}),
            ip: None,
            user_agent: None,
        };
        let hash = chain_hash(GENESIS_HASH, "e1", at, &record);
        let mut event = AuditEvent {
            seq: 1,
            id: "e1".into(),
            at: DateTime::from_timestamp_millis(at.timestamp_millis()).unwrap(),
            org_id: record.org_id.clone(),
            actor: record.actor.clone(),
            action: record.action.clone(),
            target: record.target.clone(),
            details: record.details.clone(),
            ip: None,
            user_agent: None,
            prev_hash: GENESIS_HASH.into(),
            hash: hash.clone(),
        };
        assert_eq!(verify_events([&event], GENESIS_HASH.into()), Ok(hash));
        event.target = "acme/other".into();
        assert_eq!(verify_events([&event], GENESIS_HASH.into()), Err(1));
    }
}
