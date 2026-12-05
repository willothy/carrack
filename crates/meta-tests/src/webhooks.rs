use std::collections::HashSet;

use carrack_core::{
    Digest,
    audit::{AuditExportCursor, AuditRecord},
    encryption::SealedKind,
    meta::MetaStore,
    model::{Org, new_id},
    webhook::{AttemptOutcome, DeliveryState, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, Duration, TimeDelta, Utc};
use serde_json::{Value, json};

use crate::support::{actions, audit, events, org, publish, setup};

fn hook(org: &Org, events: &[&str], filter: Option<&str>) -> Webhook {
    let now = Utc::now();
    Webhook {
        id: new_id(),
        org_id: org.id.clone(),
        url: "https://hooks.example/in".into(),
        description: Some("ci".into()),
        events: events.iter().map(|e| e.to_string()).collect(),
        filter: filter.map(str::to_owned),
        enabled: true,
        disabled_reason: None,
        secret: vec![7, 7],
        previous_secret: None,
        previous_secret_until: None,
        failures: 0,
        failing_since: None,
        created_at: now,
        updated_at: now,
        created_by: Some("tok".into()),
    }
}

fn event(org: &Org, action: &str, target: &str) -> AuditRecord {
    AuditRecord { target: target.into(), details: json!({ "n": 1 }), ..audit(Some(&org.id), action) }
}

fn outcome(delivery: &WebhookDelivery, claim: &str, success: bool, retry_at: Option<DateTime<Utc>>) -> AttemptOutcome {
    let at = Utc::now();
    AttemptOutcome {
        attempt: WebhookAttempt {
            id: new_id(),
            delivery_id: delivery.id.clone(),
            webhook_id: delivery.webhook_id.clone(),
            event_id: delivery.event_id.clone(),
            event_type: delivery.event_type.clone(),
            at,
            status: Some(if success { 200 } else { 500 }),
            latency_ms: 12,
            success,
            error: None,
            response: Some("ok".into()),
        },
        claim: claim.into(),
        retry_at,
        keep_attempts: 100,
        disable_after_failures: 1000,
        disable_after: TimeDelta::hours(24),
        disable_audit: audit(Some(&delivery.org_id), "webhook.disable"),
    }
}

/// Everything due a second from now, claimed for a minute.
async fn claim_all(meta: &dyn MetaStore) -> (String, Vec<WebhookDelivery>) {
    let claim = new_id();
    let claimed = meta
        .claim_webhook_deliveries(&claim, Utc::now() + Duration::seconds(1), TimeDelta::minutes(1), 100)
        .await
        .unwrap();
    (claim, claimed)
}

fn later() -> DateTime<Utc> {
    Utc::now() + Duration::hours(1)
}

/// Webhooks are scoped to their org, replace in place, and take their
/// deliveries and attempts with them; every change is audited.
pub async fn webhooks_round_trip_and_cascade(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let other = org(meta, "other").await;
    let mut first = hook(&acme, &["token.*"], None);
    meta.create_webhook(&first, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    // A second later: stores keep times to the millisecond, and ids made in the
    // same millisecond do not sort by creation.
    let second = Webhook {
        created_at: first.created_at + Duration::seconds(1),
        ..hook(&acme, &["version.publish"], Some("containers/*"))
    };
    meta.create_webhook(&second, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    assert!(meta.webhook(&other.id, &first.id).await.unwrap().is_none(), "scoped to its org");
    let listed = meta.list_webhooks(&acme.id).await.unwrap();
    assert_eq!(listed.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), [first.id.as_str(), second.id.as_str()]);
    let stored = meta.webhook(&acme.id, &first.id).await.unwrap().unwrap();
    assert_eq!(
        (stored.events.clone(), stored.secret.clone(), stored.enabled),
        (vec!["token.*".to_owned()], vec![7, 7], true)
    );
    assert_eq!(stored.created_by.as_deref(), Some("tok"));

    first.url = "https://hooks.example/v2".into();
    first.events = vec!["member.*".into(), "sso.update".into()];
    first.filter = Some("js/*".into());
    first.previous_secret = Some(vec![7, 7]);
    first.previous_secret_until = Some(later());
    first.secret = vec![8, 8];
    first.enabled = false;
    first.description = None;
    assert!(meta.update_webhook(&first, &audit(Some(&acme.id), "webhook.update")).await.unwrap());
    let stored = meta.webhook(&acme.id, &first.id).await.unwrap().unwrap();
    assert_eq!(stored.url, "https://hooks.example/v2");
    assert_eq!(stored.events, ["member.*", "sso.update"]);
    assert_eq!(stored.filter.as_deref(), Some("js/*"));
    assert_eq!((stored.secret, stored.previous_secret), (vec![8, 8], Some(vec![7, 7])));
    assert!(stored.previous_secret_until.is_some() && !stored.enabled && stored.description.is_none());
    let missing = Webhook { id: new_id(), ..first.clone() };
    assert!(!meta.update_webhook(&missing, &audit(Some(&acme.id), "webhook.update")).await.unwrap());

    meta.record_audit(&event(&acme, "version.publish", "acme/containers/app@sha256:aa")).await.unwrap();
    let (claim, claimed) = claim_all(meta).await;
    assert_eq!(claimed.len(), 1);
    meta.record_webhook_attempt(&outcome(&claimed[0], &claim, true, None)).await.unwrap();
    assert_eq!(meta.webhook_attempts(&second.id, 10).await.unwrap().len(), 1);
    assert!(meta.delete_webhook(&second.id, &audit(Some(&acme.id), "webhook.delete")).await.unwrap());
    assert!(!meta.delete_webhook(&second.id, &audit(Some(&acme.id), "webhook.delete")).await.unwrap());
    assert!(meta.webhook_delivery(&claimed[0].id).await.unwrap().is_none(), "deliveries go with the webhook");
    assert!(meta.webhook_attempts(&second.id, 10).await.unwrap().is_empty(), "and their attempts");
    assert_eq!(meta.list_webhooks(&acme.id).await.unwrap().len(), 1);
    let acme_events = events(meta, Some(&acme.id)).await;
    let changes: Vec<_> = actions(&acme_events).into_iter().filter(|a| a.starts_with("webhook.")).collect();
    assert_eq!(changes, ["webhook.create", "webhook.create", "webhook.update", "webhook.delete"]);
}

/// Appending an audit event enqueues it, in its transaction, for each
/// enabled webhook of the org whose events and filter want it, with the
/// event's id and a payload naming the org and package.
pub async fn audit_events_enqueue_webhook_deliveries(meta: &dyn MetaStore) {
    let (acme, registry) = setup(meta).await;
    let other = org(meta, "other").await;
    let all = hook(&acme, &["*"], None);
    let filtered = hook(&acme, &["version.*", "tag.set"], Some("containers/app*"));
    let mut disabled = hook(&acme, &["*"], None);
    disabled.enabled = false;
    let foreign = hook(&other, &["*"], None);
    for (org, webhook) in [(&acme, &all), (&acme, &filtered), (&acme, &disabled), (&other, &foreign)] {
        meta.create_webhook(webhook, &audit(Some(&org.id), "webhook.create")).await.unwrap();
    }
    let digest = Digest::sha256(b"manifest");
    let target = format!("acme/containers/app@{digest}");
    meta.publish(
        &publish(&registry, "app", &digest.to_string(), &digest, &["v1"]),
        &event(&acme, "version.publish", &target),
    )
    .await
    .unwrap();
    meta.record_audit(&event(&acme, "version.publish", "acme/containers/other@sha256:bb")).await.unwrap();
    meta.record_audit(&event(&acme, "token.create", "")).await.unwrap();
    meta.record_audit(&event(&acme, "registry.create", "acme/charts")).await.unwrap();
    let chain = events(meta, Some(&acme.id)).await;
    let published = chain.iter().find(|e| e.target == target).unwrap();

    let (_, claimed) = claim_all(meta).await;
    let mut seen: Vec<(String, String, String)> =
        claimed.iter().map(|d| (d.webhook_id.clone(), d.event_type.clone(), d.event_id.clone())).collect();
    seen.sort();
    let mut expected = vec![
        (all.id.clone(), "version.publish".to_owned(), published.id.clone()),
        (filtered.id.clone(), "version.publish".to_owned(), published.id.clone()),
        (
            all.id.clone(),
            "version.publish".to_owned(),
            chain.iter().find(|e| e.target.contains("other")).unwrap().id.clone(),
        ),
        (
            all.id.clone(),
            "token.create".to_owned(),
            chain.iter().find(|e| e.action == "token.create").unwrap().id.clone(),
        ),
    ];
    expected.sort();
    assert_eq!(seen, expected);
    let delivery = claimed.iter().find(|d| d.webhook_id == filtered.id).unwrap();
    assert_eq!(
        (delivery.state, delivery.attempts, delivery.org_id.as_str()),
        (DeliveryState::Pending, 0, acme.id.as_str())
    );
    assert_eq!(delivery.retry_from, delivery.created_at);
    let payload: Value = serde_json::from_str(&delivery.payload).unwrap();
    assert_eq!(payload["id"], json!(published.id));
    assert_eq!(payload["type"], "version.publish");
    assert_eq!(payload["org"], "acme");
    assert_eq!((payload["registry"].as_str(), payload["package"].as_str()), (Some("containers"), Some("app")));
    assert_eq!(payload["version"], json!(digest.to_string()));
    assert_eq!(payload["data"], json!({ "n": 1 }));
    assert_eq!(payload["created_at"], json!(published.at));
    let stored = meta.webhook_delivery(&delivery.id).await.unwrap().unwrap();
    assert_eq!(stored.payload, delivery.payload);
}

/// A claim holds deliveries until its lease runs out; an attempt is recorded
/// only under the claim that holds it, and moves the delivery on.
pub async fn webhook_claims_lease_and_record_attempts(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let webhook = hook(&acme, &["token.*"], None);
    meta.create_webhook(&webhook, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    meta.record_audit(&event(&acme, "token.create", "")).await.unwrap();
    meta.record_audit(&event(&acme, "token.revoke", "")).await.unwrap();

    let now = Utc::now() + Duration::seconds(1);
    let first = meta.claim_webhook_deliveries("c1", now, TimeDelta::minutes(1), 1).await.unwrap();
    assert_eq!(first.len(), 1, "the limit holds");
    assert_eq!(first[0].event_type, "token.create", "oldest due first");
    let second = meta.claim_webhook_deliveries("c2", now, TimeDelta::minutes(1), 10).await.unwrap();
    assert_eq!(second.iter().map(|d| d.event_type.as_str()).collect::<Vec<_>>(), ["token.revoke"]);
    assert!(meta.claim_webhook_deliveries("c3", now, TimeDelta::minutes(1), 10).await.unwrap().is_empty());
    let expired = now + Duration::minutes(2);
    let retaken = meta.claim_webhook_deliveries("c4", expired, TimeDelta::minutes(1), 10).await.unwrap();
    assert_eq!(retaken.len(), 2, "expired claims are taken again");

    let created = &retaken.iter().find(|d| d.event_type == "token.create").unwrap().clone();
    let stale = meta.record_webhook_attempt(&outcome(created, "c1", true, None)).await.unwrap();
    assert!(!stale.recorded, "c1's claim was taken over");
    assert!(meta.webhook_attempts(&webhook.id, 10).await.unwrap().is_empty());

    let retry_at = expired + Duration::seconds(30);
    let failed = meta.record_webhook_attempt(&outcome(created, "c4", false, Some(retry_at))).await.unwrap();
    assert!(failed.recorded && !failed.disabled);
    let stored = meta.webhook_delivery(&created.id).await.unwrap().unwrap();
    assert_eq!((stored.state, stored.attempts), (DeliveryState::Pending, 1));
    assert_eq!(stored.next_attempt_at.timestamp_millis(), retry_at.timestamp_millis());
    let again = meta.record_webhook_attempt(&outcome(created, "c4", true, None)).await.unwrap();
    assert!(!again.recorded, "recording releases the claim");
    let streak = meta.webhook(&acme.id, &webhook.id).await.unwrap().unwrap();
    assert_eq!(streak.failures, 1);
    assert!(streak.failing_since.is_some());

    assert!(
        meta.claim_webhook_deliveries("c5", retry_at - Duration::seconds(1), TimeDelta::minutes(1), 10)
            .await
            .unwrap()
            .is_empty()
    );
    let due = meta.claim_webhook_deliveries("c5", retry_at, TimeDelta::minutes(1), 10).await.unwrap();
    assert_eq!(due.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), [created.id.as_str()]);
    assert!(meta.record_webhook_attempt(&outcome(&due[0], "c5", true, None)).await.unwrap().recorded);
    let stored = meta.webhook_delivery(&created.id).await.unwrap().unwrap();
    assert_eq!((stored.state, stored.attempts), (DeliveryState::Succeeded, 2));
    let streak = meta.webhook(&acme.id, &webhook.id).await.unwrap().unwrap();
    assert_eq!((streak.failures, streak.failing_since), (0, None), "a success ends the streak");

    let revoked = retaken.iter().find(|d| d.event_type == "token.revoke").unwrap();
    assert!(meta.record_webhook_attempt(&outcome(revoked, "c4", false, None)).await.unwrap().recorded);
    assert_eq!(meta.webhook_delivery(&revoked.id).await.unwrap().unwrap().state, DeliveryState::Failed);
    let log = meta.webhook_attempts(&webhook.id, 10).await.unwrap();
    assert_eq!(
        log.iter().map(|a| (a.event_type.as_str(), a.success)).collect::<Vec<_>>(),
        [("token.revoke", false), ("token.create", true), ("token.create", false)]
    );
    assert_eq!((log[1].status, log[1].latency_ms, log[1].response.as_deref()), (Some(200), 12, Some("ok")));
    assert_eq!(meta.webhook_attempts(&webhook.id, 2).await.unwrap().len(), 2);

    assert!(meta.redeliver_webhook(&revoked.id, &audit(Some(&acme.id), "webhook.redeliver")).await.unwrap());
    assert!(!meta.redeliver_webhook("missing", &audit(Some(&acme.id), "webhook.redeliver")).await.unwrap());
    let redelivered = meta.webhook_delivery(&revoked.id).await.unwrap().unwrap();
    assert_eq!((redelivered.state, redelivered.attempts), (DeliveryState::Pending, 1));
    assert!(redelivered.retry_from > revoked.retry_from);
    let (_, claimed) = claim_all(meta).await;
    assert_eq!(claimed.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), [revoked.id.as_str()]);
    assert_eq!(claimed[0].event_id, revoked.event_id, "the same event, so receivers can drop it");
}

/// The log keeps the newest attempts of each webhook, and finished
/// deliveries leave with their last attempt; pings are deliveries too.
pub async fn webhook_logs_keep_the_newest_attempts(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let webhook = hook(&acme, &["token.*"], None);
    meta.create_webhook(&webhook, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    let now = Utc::now();
    let mut ids = Vec::new();
    for _ in 0..4 {
        let ping = WebhookDelivery {
            id: new_id(),
            webhook_id: webhook.id.clone(),
            org_id: acme.id.clone(),
            event_id: new_id(),
            event_type: "ping".into(),
            payload: "{}".into(),
            state: DeliveryState::Pending,
            attempts: 0,
            created_at: now,
            retry_from: now,
            next_attempt_at: now,
        };
        meta.enqueue_webhook_delivery(&ping).await.unwrap();
        let (claim, claimed) = claim_all(meta).await;
        assert_eq!(claimed.len(), 1);
        let mut outcome = outcome(&claimed[0], &claim, true, None);
        outcome.keep_attempts = 2;
        meta.record_webhook_attempt(&outcome).await.unwrap();
        ids.push(ping.id);
    }
    let log = meta.webhook_attempts(&webhook.id, 10).await.unwrap();
    assert_eq!(log.iter().map(|a| a.delivery_id.as_str()).collect::<Vec<_>>(), [ids[3].as_str(), ids[2].as_str()]);
    assert!(meta.webhook_delivery(&ids[0]).await.unwrap().is_none());
    assert!(meta.webhook_delivery(&ids[1]).await.unwrap().is_none());
    assert!(meta.webhook_delivery(&ids[3]).await.unwrap().is_some());
}

/// A streak of failures long enough in both count and time disables the
/// webhook once, with an audit event; it then gets no new deliveries and is
/// not claimed, until enabling it clears the streak.
pub async fn failing_webhooks_disable_once(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let mut webhook = hook(&acme, &["token.*"], None);
    meta.create_webhook(&webhook, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    for _ in 0..4 {
        meta.record_audit(&event(&acme, "token.create", "")).await.unwrap();
    }
    let (claim, claimed) = claim_all(meta).await;
    assert_eq!(claimed.len(), 4);
    let mut disabled = Vec::new();
    for (i, delivery) in claimed.iter().enumerate() {
        let mut outcome = outcome(delivery, &claim, false, Some(later()));
        outcome.disable_after_failures = 3;
        // The time condition holds from the second failure on.
        outcome.disable_after = if i == 0 { TimeDelta::hours(1) } else { TimeDelta::zero() };
        outcome.disable_audit.details = json!({ "reason": "failing" });
        disabled.push(meta.record_webhook_attempt(&outcome).await.unwrap().disabled);
    }
    assert_eq!(disabled, [false, false, true, false], "the third failure disables it, once");
    let stored = meta.webhook(&acme.id, &webhook.id).await.unwrap().unwrap();
    assert_eq!((stored.enabled, stored.disabled_reason.as_deref(), stored.failures), (false, Some("failing"), 4));
    let chain = events(meta, Some(&acme.id)).await;
    let disables: Vec<_> = chain.iter().filter(|e| e.action == "webhook.disable").collect();
    assert_eq!(disables.len(), 1);
    assert_eq!(disables[0].details["failures"], json!(3));
    assert_eq!(disables[0].details["reason"], "failing");

    meta.record_audit(&event(&acme, "token.revoke", "")).await.unwrap();
    let pending = meta
        .claim_webhook_deliveries(&new_id(), later() + Duration::minutes(1), TimeDelta::minutes(1), 10)
        .await
        .unwrap();
    assert!(pending.is_empty(), "a disabled webhook is neither claimed nor enqueued");

    webhook.enabled = true;
    assert!(meta.update_webhook(&webhook, &audit(Some(&acme.id), "webhook.update")).await.unwrap());
    let stored = meta.webhook(&acme.id, &webhook.id).await.unwrap().unwrap();
    assert_eq!((stored.enabled, stored.failures, stored.failing_since, stored.disabled_reason), (true, 0, None, None));
    let resumed = meta
        .claim_webhook_deliveries(&new_id(), later() + Duration::minutes(1), TimeDelta::minutes(1), 10)
        .await
        .unwrap();
    assert_eq!(resumed.len(), 4, "its pending deliveries resume; the event while disabled never queued");
}

/// Claimers running at once (replicas sharing a database) never claim the
/// same delivery.
pub async fn concurrent_webhook_claims_take_each_once(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let webhook = hook(&acme, &["token.*"], None);
    meta.create_webhook(&webhook, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    for _ in 0..40 {
        meta.record_audit(&event(&acme, "token.create", "")).await.unwrap();
    }
    let now = Utc::now() + Duration::seconds(1);
    let claims: Vec<String> = (0..8).map(|i| format!("claim-{i}")).collect();
    let rounds = futures::future::join_all(claims.iter().map(|claim| async move {
        let mut mine = Vec::new();
        // Bounded, so a store that hands out claimed deliveries fails rather than spins.
        for _ in 0..40 {
            let batch = meta.claim_webhook_deliveries(claim, now, TimeDelta::minutes(1), 3).await.unwrap();
            if batch.is_empty() {
                break;
            }
            mine.extend(batch.into_iter().map(|d| d.id));
        }
        mine
    }))
    .await;
    let total: usize = rounds.iter().map(Vec::len).sum();
    let unique: HashSet<&String> = rounds.iter().flatten().collect();
    assert_eq!((total, unique.len()), (40, 40));
}

/// Webhook secrets, and the secret a rotation replaced, are sealed values
/// that key rotation re-seals.
pub async fn webhook_secrets_reseal(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let mut webhook = hook(&acme, &["token.*"], None);
    webhook.previous_secret = Some(vec![6, 6]);
    webhook.previous_secret_until = Some(later());
    meta.create_webhook(&webhook, &audit(Some(&acme.id), "webhook.create")).await.unwrap();
    let sealed: Vec<_> = meta
        .sealed_secrets()
        .await
        .unwrap()
        .into_iter()
        .filter(|s| matches!(s.kind, SealedKind::WebhookSecret | SealedKind::WebhookPreviousSecret))
        .collect();
    assert_eq!(sealed.len(), 2);
    for secret in &sealed {
        assert_eq!((secret.id.as_str(), secret.org_id.as_deref()), (webhook.id.as_str(), Some(acme.id.as_str())));
        let value = if secret.kind == SealedKind::WebhookSecret { vec![7, 7] } else { vec![6, 6] };
        assert_eq!(secret.value, value);
        assert!(
            meta.reseal_secret(secret, &[9, secret.value[0]], &audit(Some(&acme.id), "secret.reseal")).await.unwrap()
        );
        assert!(!meta.reseal_secret(secret, &[1], &audit(Some(&acme.id), "secret.reseal")).await.unwrap());
    }
    let stored = meta.webhook(&acme.id, &webhook.id).await.unwrap().unwrap();
    assert_eq!((stored.secret, stored.previous_secret), (vec![9, 7], Some(vec![9, 6])));
}

/// Export cursors move only from where the caller read them.
pub async fn audit_export_cursors_compare_and_swap(meta: &dyn MetaStore) {
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    let cursor = |chain: &str, seq| AuditExportCursor {
        sink: "bucket".into(),
        chain: chain.into(),
        seq,
        hash: format!("h{seq}"),
        updated_at: at,
    };
    assert!(meta.audit_export_cursors("bucket").await.unwrap().is_empty());
    assert!(meta.advance_audit_export_cursor(None, &cursor("org", 3)).await.unwrap());
    assert!(!meta.advance_audit_export_cursor(None, &cursor("org", 4)).await.unwrap(), "already started");
    assert!(meta.advance_audit_export_cursor(None, &cursor("", 2)).await.unwrap());
    assert!(!meta.advance_audit_export_cursor(Some(2), &cursor("org", 9)).await.unwrap(), "not at 2");
    assert!(meta.advance_audit_export_cursor(Some(3), &cursor("org", 9)).await.unwrap());
    let other = AuditExportCursor { sink: "http".into(), ..cursor("org", 1) };
    assert!(meta.advance_audit_export_cursor(None, &other).await.unwrap(), "sinks are independent");
    assert_eq!(meta.audit_export_cursors("bucket").await.unwrap(), [cursor("", 2), cursor("org", 9)]);
    assert_eq!(meta.audit_export_cursors("http").await.unwrap(), [other]);
}
