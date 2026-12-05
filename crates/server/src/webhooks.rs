//! Sends webhook deliveries: claims due ones, signs and posts each through
//! `carrack_outbound`, and records the attempt with what to do next. Every
//! replica runs a worker; claims keep them from sending one delivery twice at
//! once. Delivery is at least once: a replica that dies after sending but
//! before recording lets its claim expire, and the delivery is sent again.

use std::{sync::Arc, time::Duration};

use carrack_core::{
    Carrack, Result,
    audit::{Actor, AuditRecord},
    encryption::EncryptionKey,
    model::new_id,
    outbound,
    webhook::{
        AttemptOutcome, AttemptRecorded, PING, RESPONSE_SNIPPET, Webhook, WebhookAttempt, WebhookDelivery, signature,
    },
};
use chrono::{DateTime, TimeDelta, Utc};
use rand::Rng;
use tracing::Instrument;

use crate::health::Draining;
use serde_json::json;

/// How deliveries are retried, and when a failing webhook is disabled.
#[derive(Clone, Debug)]
pub struct WebhookConfig {
    /// How long a delivery is retried, counted from when it was enqueued or
    /// last redelivered.
    pub retry_for: TimeDelta,
    /// The wait after the first failure; it doubles with each further one.
    pub first_retry: TimeDelta,
    /// The longest wait between attempts.
    pub max_retry: TimeDelta,
    /// A webhook is disabled once this many consecutive attempts failed...
    pub disable_after_failures: i64,
    /// ...over at least this long.
    pub disable_after: TimeDelta,
    /// How long one request may take.
    pub timeout: Duration,
    /// Attempts per webhook the delivery log keeps.
    pub keep_attempts: i64,
    /// How often an idle worker looks for due deliveries.
    pub poll: Duration,
    /// Deliveries claimed, and sent concurrently, at a time.
    pub batch: usize,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            retry_for: TimeDelta::hours(24),
            first_retry: TimeDelta::seconds(10),
            max_retry: TimeDelta::hours(1),
            disable_after_failures: 30,
            disable_after: TimeDelta::hours(24),
            timeout: Duration::from_secs(10),
            keep_attempts: 100,
            poll: Duration::from_secs(1),
            batch: 32,
        }
    }
}

pub struct Deliverer {
    carrack: Arc<Carrack>,
    key: Option<EncryptionKey>,
    client: outbound::Client,
    config: WebhookConfig,
}

impl Deliverer {
    pub fn new(carrack: Arc<Carrack>, key: Option<EncryptionKey>, config: WebhookConfig) -> Self {
        let builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .user_agent(concat!("Carrack-Webhooks/", env!("CARGO_PKG_VERSION")));
        let client = carrack.outbound.client(builder, false);
        Self { carrack, key, client, config }
    }

    pub fn config(&self) -> &WebhookConfig {
        &self.config
    }

    /// Delivers whatever is due until `draining` is set; a batch in flight
    /// then finishes and is recorded.
    pub async fn run(self: Arc<Self>, draining: Draining) {
        while !draining.is_draining() {
            match self.deliver_due().await {
                Ok(0) => tokio::time::sleep(self.config.poll).await,
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "delivering webhooks");
                    tokio::time::sleep(self.config.poll).await;
                }
            }
        }
    }

    /// Claims one batch of due deliveries and sends them; returns how many.
    pub async fn deliver_due(&self) -> Result<usize> {
        let claim = new_id();
        // Long enough that a claim outlives its requests and the recording.
        let lease = TimeDelta::from_std(self.config.timeout * 2).unwrap_or(TimeDelta::MAX) + TimeDelta::seconds(30);
        let due = self.carrack.meta.claim_webhook_deliveries(&claim, Utc::now(), lease, self.config.batch).await?;
        let sent = futures::future::join_all(due.iter().map(|delivery| self.attempt(&claim, delivery))).await;
        for (delivery, result) in due.iter().zip(sent) {
            if let Err(err) = result {
                tracing::warn!(delivery = delivery.id, error = %err, "recording a webhook attempt");
            }
        }
        Ok(due.len())
    }

    /// Sends one claimed delivery and records the attempt.
    pub async fn attempt(
        &self,
        claim: &str,
        delivery: &WebhookDelivery,
    ) -> Result<Option<(WebhookAttempt, AttemptRecorded)>> {
        // A deleted webhook takes its deliveries with it.
        let Some(webhook) = self.carrack.meta.webhook(&delivery.org_id, &delivery.webhook_id).await? else {
            return Ok(None);
        };
        let at = Utc::now();
        let started = std::time::Instant::now();
        let mut attempt = WebhookAttempt {
            id: new_id(),
            delivery_id: delivery.id.clone(),
            webhook_id: webhook.id.clone(),
            event_id: delivery.event_id.clone(),
            event_type: delivery.event_type.clone(),
            at,
            status: None,
            latency_ms: 0,
            success: false,
            error: None,
            response: None,
        };
        match self.send(&webhook, delivery, at).await {
            Ok((status, response)) => {
                attempt.status = Some(i64::from(status.as_u16()));
                attempt.success = status.is_success();
                attempt.response = Some(response);
            }
            Err(error) => attempt.error = Some(error),
        }
        attempt.latency_ms = started.elapsed().as_millis() as i64;
        let outcome = AttemptOutcome {
            retry_at: (!attempt.success && delivery.event_type != PING).then(|| self.retry_at(delivery, at)).flatten(),
            attempt,
            claim: claim.to_owned(),
            keep_attempts: self.config.keep_attempts,
            disable_after_failures: self.config.disable_after_failures,
            disable_after: self.config.disable_after,
            disable_audit: AuditRecord {
                org_id: Some(webhook.org_id.clone()),
                actor: Actor::system(),
                action: "webhook.disable".to_owned(),
                target: webhook.id.clone(),
                details: json!({
                    "reason": "failing",
                    "url": webhook.url,
                    "disable_after_failures": self.config.disable_after_failures,
                    "disable_after_seconds": self.config.disable_after.num_seconds(),
                }),
                ip: None,
                user_agent: None,
            },
        };
        let recorded = self.carrack.meta.record_webhook_attempt(&outcome).await?;
        if recorded.disabled {
            tracing::warn!(webhook = webhook.id, url = webhook.url, "disabled a failing webhook");
        }
        Ok(Some((outcome.attempt, recorded)))
    }

    /// When to try a delivery again after a failed attempt at `at`, or `None`
    /// once that would be past its retry window. The wait doubles from
    /// `first_retry` up to `max_retry`, give or take a tenth, so deliveries
    /// that failed together do not all come back together.
    fn retry_at(&self, delivery: &WebhookDelivery, at: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let doublings = u32::try_from(delivery.attempts).unwrap_or(u32::MAX).min(30);
        let wait =
            self.config.first_retry.checked_mul(1 << doublings).unwrap_or(TimeDelta::MAX).min(self.config.max_retry);
        let jitter = rand::rng().random_range(0.9..1.1);
        let wait = TimeDelta::milliseconds((wait.num_milliseconds() as f64 * jitter) as i64);
        let next = at + wait;
        (next < delivery.retry_from + self.config.retry_for).then_some(next)
    }

    /// Posts the payload; returns the status and the start of the body, or
    /// why there was no response.
    async fn send(
        &self,
        webhook: &Webhook,
        delivery: &WebhookDelivery,
        at: DateTime<Utc>,
    ) -> std::result::Result<(reqwest::StatusCode, String), String> {
        let secrets = self.secrets(webhook, at)?;
        let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let body = delivery.payload.clone().into_bytes();
        let request = self
            .client
            .post(&webhook.url)
            .map_err(|refused| refused.to_string())?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Carrack-Event", &delivery.event_type)
            .header("Carrack-Event-Id", &delivery.event_id)
            .header("Carrack-Delivery", &delivery.id)
            .header("Carrack-Signature", signature(&secrets, at.timestamp(), &body))
            .body(body);
        let span = tracing::debug_span!(
            "webhook",
            webhook = webhook.id,
            event = delivery.event_type,
            delivery = delivery.id,
            status = tracing::field::Empty,
        );
        let started = std::time::Instant::now();
        let sent = request.send().instrument(span.clone()).await;
        let outcome = match &sent {
            Ok(response) => {
                span.record("status", response.status().as_u16());
                match response.status().as_u16() / 100 {
                    1 | 2 => "2xx",
                    3 => "3xx",
                    4 => "4xx",
                    _ => "5xx",
                }
            }
            Err(_) => "error",
        };
        metrics::histogram!("carrack_webhook_request_duration_seconds", "outcome" => outcome)
            .record(started.elapsed().as_secs_f64());
        let mut response = sent.map_err(outbound::describe)?;
        let status = response.status();
        let mut snippet = Vec::new();
        while snippet.len() < RESPONSE_SNIPPET {
            match response.chunk().await {
                Ok(Some(chunk)) => snippet.extend_from_slice(&chunk),
                // The status is what counts; a body cut off is still a response.
                Ok(None) | Err(_) => break,
            }
        }
        snippet.truncate(RESPONSE_SNIPPET);
        Ok((status, String::from_utf8_lossy(&snippet).into_owned()))
    }

    /// The signing secrets: the current one, then the one a rotation
    /// replaced while it still signs.
    fn secrets(&self, webhook: &Webhook, at: DateTime<Utc>) -> std::result::Result<Vec<String>, String> {
        let key = self.key.as_ref().ok_or("no encryption keyring is configured to unseal the signing secret")?;
        let open = |sealed: &[u8]| {
            key.decrypt(&webhook.id, sealed)
                .ok()
                .and_then(|plain| String::from_utf8(plain).ok())
                .ok_or_else(|| "the signing secret cannot be decrypted with the keyring".to_owned())
        };
        let mut secrets = vec![open(&webhook.secret)?];
        if let (Some(previous), Some(until)) = (&webhook.previous_secret, webhook.previous_secret_until)
            && until > at
        {
            secrets.push(open(previous)?);
        }
        Ok(secrets)
    }
}
