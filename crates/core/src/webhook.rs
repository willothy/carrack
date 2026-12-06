//! Webhooks: org administrators subscribe an HTTPS endpoint to events.
//!
//! Events are derived from the audit log. Whenever a store appends an audit
//! event whose action is a webhook event type, it enqueues one delivery per
//! enabled webhook of the org that wants it ([`Webhook::wants`]), in the same
//! transaction, so no caller can record a change and forget its webhooks. The
//! delivery's payload ([`payload`]) is fixed when it is enqueued; a background
//! worker in the server sends it, signed ([`signature`]), until the endpoint
//! answers 2xx or the retry window closes.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::{Rng, distr::Alphanumeric};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use crate::{audit::AuditRecord, auth::glob_match};

/// The audit actions webhooks can subscribe to. A subscription names these
/// or a pattern ending in `*` (`token.*`, or `*` for all of them).
pub const EVENT_TYPES: &[&str] = &[
    "version.publish",
    "version.delete",
    "version.yank",
    "version.unyank",
    "tag.set",
    "tag.delete",
    "package.delete",
    "token.create",
    "token.revoke",
    "token.exchange",
    "member.add",
    "member.update",
    "member.remove",
    "member.suspend",
    "member.reactivate",
    "sso.update",
    "sso.delete",
    "org.security.update",
];

/// The type of the test event `POST .../ping` sends.
pub const PING: &str = "ping";

/// Prefix of signing secrets.
pub const SECRET_PREFIX: &str = "ckw_";

/// Longest response body kept in the delivery log.
pub const RESPONSE_SNIPPET: usize = 1024;

/// An org's subscription of an endpoint to events.
#[derive(Clone, Debug, Serialize)]
pub struct Webhook {
    pub id: String,
    pub org_id: String,
    pub url: String,
    pub description: Option<String>,
    /// Event types or patterns (see [`EVENT_TYPES`]).
    pub events: Vec<String>,
    /// A glob over `<registry>/<package>` that package events must match;
    /// events about no package (tokens, members, SSO) are not filtered.
    pub filter: Option<String>,
    pub enabled: bool,
    /// Why the worker disabled it (`failing`); `None` when enabled, or
    /// disabled by an administrator.
    pub disabled_reason: Option<String>,
    /// The signing secret, sealed with the encryption keyring (context: the
    /// webhook id). Never serialized.
    #[serde(skip)]
    pub secret: Vec<u8>,
    /// The secret a rotation replaced, sealed the same way: requests carry a
    /// signature with it too until `previous_secret_until`.
    #[serde(skip)]
    pub previous_secret: Option<Vec<u8>>,
    pub previous_secret_until: Option<DateTime<Utc>>,
    /// Consecutive failed attempts, across deliveries, since the last success.
    pub failures: i64,
    /// When the current streak of failures began.
    pub failing_since: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: Option<String>,
}

impl Webhook {
    /// Whether this webhook subscribes to `record`: it is enabled, its
    /// events cover the action, and a package event matches its filter.
    pub fn wants(&self, record: &AuditRecord) -> bool {
        self.enabled
            && is_event(&record.action)
            && self.events.iter().any(|pattern| event_matches(pattern, &record.action))
            && match (&self.filter, Subject::parse(&record.action, &record.target)) {
                (Some(filter), Some(subject)) => {
                    glob_match(filter, &format!("{}/{}", subject.registry, subject.package))
                }
                _ => true,
            }
    }
}

/// Whether `action` is a webhook event type.
pub fn is_event(action: &str) -> bool {
    EVENT_TYPES.contains(&action)
}

/// Whether a subscription `pattern` covers `event`.
pub fn event_matches(pattern: &str, event: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => event.starts_with(prefix),
        None => pattern == event,
    }
}

/// Whether `pattern` is a valid subscription: an event type, or a prefix
/// pattern that covers at least one.
pub fn valid_pattern(pattern: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => !prefix.contains('*') && EVENT_TYPES.iter().any(|e| e.starts_with(prefix)),
        None => is_event(pattern),
    }
}

/// What a package event is about, read from its audit target
/// (`<org>/<registry>/<package>`, then `@<version>` or `:<tag>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject<'a> {
    pub registry: &'a str,
    pub package: &'a str,
    pub version: Option<&'a str>,
    pub tag: Option<&'a str>,
}

impl<'a> Subject<'a> {
    pub fn parse(action: &str, target: &'a str) -> Option<Self> {
        if !["version.", "tag.", "package."].iter().any(|p| action.starts_with(p)) {
            return None;
        }
        let mut parts = target.splitn(3, '/');
        let (_org, registry, rest) = (parts.next()?, parts.next()?, parts.next()?);
        let subject = Self { registry, package: rest, version: None, tag: None };
        if action.starts_with("tag.") {
            // Neither npm nor OCI names contain a colon; Maven's tag is after the last.
            let (package, tag) = rest.rsplit_once(':')?;
            return Some(Self { package, tag: Some(tag), ..subject });
        }
        // Scoped npm names start with `@`; digests and versions hold none.
        match rest.rfind('@') {
            Some(i) if i > 0 => Some(Self { package: &rest[..i], version: Some(&rest[i + 1..]), ..subject }),
            _ => Some(subject),
        }
    }
}

/// The JSON body every delivery of an event carries, fixed when it is
/// enqueued so retries send the same bytes.
pub fn payload(event_id: &str, at: DateTime<Utc>, org_slug: &str, record: &AuditRecord) -> String {
    let mut body = json!({
        "id": event_id,
        "type": record.action,
        "created_at": at,
        "org": org_slug,
        "actor": record.actor,
        "target": record.target,
        "data": record.details,
    });
    if let Some(subject) = Subject::parse(&record.action, &record.target) {
        body["registry"] = json!(subject.registry);
        body["package"] = json!(subject.package);
        if let Some(version) = subject.version {
            body["version"] = json!(version);
        }
        if let Some(tag) = subject.tag {
            body["tag"] = json!(tag);
        }
    }
    body.to_string()
}

/// The body of a test event.
pub fn ping_payload(event_id: &str, at: DateTime<Utc>, org_slug: &str, webhook: &Webhook) -> String {
    json!({
        "id": event_id,
        "type": PING,
        "created_at": at,
        "org": org_slug,
        "data": { "webhook_id": webhook.id, "events": webhook.events, "filter": webhook.filter },
    })
    .to_string()
}

/// A new signing secret: `ckw_` and 40 random alphanumerics. The HMAC key
/// is the whole string.
pub fn generate_secret() -> String {
    let random: String = rand::rng().sample_iter(Alphanumeric).take(40).map(char::from).collect();
    format!("{SECRET_PREFIX}{random}")
}

/// The `Carrack-Signature` header: `t=<unix seconds>`, then `v1=<hex
/// HMAC-SHA256 of "<t>.<body>">` for each secret (the current one first, then
/// one a rotation replaced while it still signs).
pub fn signature(secrets: &[&str], timestamp: i64, body: &[u8]) -> String {
    let mut header = format!("t={timestamp}");
    for secret in secrets {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        header.push_str(",v1=");
        header.push_str(&hex::encode(mac.finalize().into_bytes()));
    }
    header
}

/// Checks a `Carrack-Signature` header the way a receiver should: some `v1`
/// matches `secret` and `t` is within `tolerance` seconds of `now`.
pub fn verify_signature(header: &str, secret: &str, body: &[u8], now: i64, tolerance: i64) -> bool {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        match part.split_once('=') {
            Some(("t", t)) => timestamp = t.parse::<i64>().ok(),
            Some(("v1", v)) => signatures.push(v),
            _ => {}
        }
    }
    let Some(timestamp) = timestamp else { return false };
    if u64::try_from(tolerance).ok().is_none_or(|tolerance| now.abs_diff(timestamp) > tolerance) {
        return false;
    }
    let expected = signature(&[secret], timestamp, body);
    let expected = expected.rsplit_once("v1=").map(|(_, v)| v).unwrap_or_default();
    signatures.iter().any(|s| subtle::ConstantTimeEq::ct_eq(s.as_bytes(), expected.as_bytes()).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryState {
    /// Waiting for its next attempt.
    Pending,
    Succeeded,
    /// Gave up: the retry window closed without a 2xx.
    Failed,
}

impl DeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One event on its way to one webhook.
#[derive(Clone, Debug, Serialize)]
pub struct WebhookDelivery {
    pub id: String,
    pub webhook_id: String,
    pub org_id: String,
    /// The audit event's id (a new id for pings): the same for every attempt
    /// and redelivery, so receivers can drop duplicates.
    pub event_id: String,
    pub event_type: String,
    #[serde(skip)]
    pub payload: String,
    pub state: DeliveryState,
    pub attempts: i64,
    pub created_at: DateTime<Utc>,
    /// Retries stop once the retry window, counted from here, closes: when
    /// it was enqueued, or last redelivered.
    pub retry_from: DateTime<Utc>,
    pub next_attempt_at: DateTime<Utc>,
}

/// One request to a webhook's endpoint, as the delivery log shows it.
#[derive(Clone, Debug, Serialize)]
pub struct WebhookAttempt {
    pub id: String,
    pub delivery_id: String,
    pub webhook_id: String,
    pub event_id: String,
    pub event_type: String,
    pub at: DateTime<Utc>,
    /// The response status, or `None` when no response arrived.
    pub status: Option<i64>,
    pub latency_ms: i64,
    pub success: bool,
    /// Why no response arrived (connection refused, timeout, a refused
    /// address).
    pub error: Option<String>,
    /// The start of the response body, at most [`RESPONSE_SNIPPET`] bytes.
    pub response: Option<String>,
}

/// What the worker decided after an attempt.
#[derive(Clone, Debug)]
pub struct AttemptOutcome {
    pub attempt: WebhookAttempt,
    /// The claim the attempt was made under; an expired claim records nothing.
    pub claim: String,
    /// When to try again; `None` ends the delivery (succeeded, or failed).
    pub retry_at: Option<DateTime<Utc>>,
    /// How many attempts per webhook the delivery log keeps.
    pub keep_attempts: i64,
    /// Disables the webhook when the attempt failed and its streak reaches
    /// both of these, recording `audit`.
    pub disable_after_failures: i64,
    pub disable_after: chrono::TimeDelta,
    pub disable_audit: AuditRecord,
}

/// What recording an attempt did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttemptRecorded {
    /// False when the claim had expired (another worker may have the
    /// delivery now); nothing was recorded.
    pub recorded: bool,
    /// The failure streak disabled the webhook.
    pub disabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Actor;

    fn record(action: &str, target: &str) -> AuditRecord {
        AuditRecord {
            org_id: Some("org".into()),
            actor: Actor::system(),
            action: action.into(),
            target: target.into(),
            details: json!({}),
            ip: None,
            user_agent: None,
        }
    }

    #[test]
    fn subjects_parse_every_format() {
        let parse = |action, target| Subject::parse(action, target).unwrap();
        let npm = parse("version.publish", "acme/js/@acme/left-pad@1.2.3");
        assert_eq!((npm.registry, npm.package, npm.version), ("js", "@acme/left-pad", Some("1.2.3")));
        assert_eq!(parse("package.delete", "acme/js/@acme/left-pad").version, None);
        let tag = parse("tag.set", "acme/js/@acme/left-pad:beta");
        assert_eq!((tag.package, tag.tag), ("@acme/left-pad", Some("beta")));
        let oci = parse("version.publish", "acme/containers/team/api@sha256:ab12");
        assert_eq!((oci.package, oci.version), ("team/api", Some("sha256:ab12")));
        assert_eq!(parse("tag.delete", "acme/containers/team/api:v1").package, "team/api");
        assert_eq!(parse("version.yank", "acme/crates/serde@1.0.0").package, "serde");
        let maven = parse("version.delete", "acme/jvm/com.acme:lib@1.0-20261205.123456-1");
        assert_eq!((maven.package, maven.version), ("com.acme:lib", Some("1.0-20261205.123456-1")));
        let snapshot = parse("tag.delete", "acme/jvm/com.acme:lib:1.0-SNAPSHOT");
        assert_eq!((snapshot.package, snapshot.tag), ("com.acme:lib", Some("1.0-SNAPSHOT")));
        assert_eq!(Subject::parse("token.create", "acme/x/y"), None);
    }

    #[test]
    fn subscriptions_match_events_and_filters() {
        let mut hook = Webhook {
            id: "w".into(),
            org_id: "org".into(),
            url: "https://example.com".into(),
            description: None,
            events: vec!["version.publish".into(), "token.*".into()],
            filter: Some("js/@acme/*".into()),
            enabled: true,
            disabled_reason: None,
            secret: Vec::new(),
            previous_secret: None,
            previous_secret_until: None,
            failures: 0,
            failing_since: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            created_by: None,
        };
        assert!(hook.wants(&record("version.publish", "acme/js/@acme/a@1.0.0")));
        assert!(!hook.wants(&record("version.publish", "acme/js/other@1.0.0")));
        assert!(!hook.wants(&record("version.delete", "acme/js/@acme/a@1.0.0")));
        assert!(hook.wants(&record("token.revoke", "t1")), "the filter only narrows package events");
        assert!(!hook.wants(&record("registry.create", "acme/js")), "not an event type");
        hook.enabled = false;
        assert!(!hook.wants(&record("token.revoke", "t1")));
        assert!(valid_pattern("token.*") && valid_pattern("*") && valid_pattern("tag.set"));
        assert!(!valid_pattern("registry.*") && !valid_pattern("tag.*.x*") && !valid_pattern("registry.create"));
    }

    #[test]
    fn signatures_verify_with_either_secret() {
        let body = br#"{"id":"e1"}"#;
        let header = signature(&["new", "old"], 1_700_000_000, body);
        assert!(verify_signature(&header, "new", body, 1_700_000_100, 300));
        assert!(verify_signature(&header, "old", body, 1_700_000_100, 300));
        assert!(!verify_signature(&header, "other", body, 1_700_000_100, 300));
        assert!(!verify_signature(&header, "new", b"tampered", 1_700_000_100, 300));
        assert!(!verify_signature(&header, "new", body, 1_700_001_000, 300), "too old");
        // Found by the webhook_signature fuzz target: the difference overflowed.
        let extreme = signature(&["new"], i64::MIN, body);
        assert!(!verify_signature(&extreme, "new", body, 0, 300));
        assert!(!verify_signature(&extreme, "new", body, i64::MAX, i64::MAX));
        assert!(verify_signature(&extreme, "new", body, i64::MIN + 5, 5));
    }
}
