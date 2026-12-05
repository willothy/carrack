//! Org webhooks (org administrators): subscriptions, signing secrets shown
//! once, the delivery log, redelivery, and test pings.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use carrack_core::{
    Ctx, Error,
    gc::Period,
    model::{Org, new_id},
    webhook::{self, DeliveryState, EVENT_TYPES, PING, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org};

/// How long the secret a rotation replaced keeps signing, unless asked.
const PREVIOUS_SECRET_TTL: Period = Period(chrono::TimeDelta::hours(24));

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/webhook-events", get(event_types))
        .route("/api/v1/orgs/{org}/webhooks", get(list).post(create))
        .route("/api/v1/orgs/{org}/webhooks/{webhook}", get(show).patch(update).delete(remove))
        .route("/api/v1/orgs/{org}/webhooks/{webhook}/secret", post(rotate))
        .route("/api/v1/orgs/{org}/webhooks/{webhook}/deliveries", get(deliveries))
        .route("/api/v1/orgs/{org}/webhooks/{webhook}/deliveries/{delivery}/redeliver", post(redeliver))
        .route("/api/v1/orgs/{org}/webhooks/{webhook}/ping", post(ping))
}

async fn event_types() -> Json<&'static [&'static str]> {
    Json(EVENT_TYPES)
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Webhook>>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(state.carrack.meta.list_webhooks(&org.id).await?))
}

async fn find(state: &ApiState, ctx: &Ctx, org: &str, id: &str) -> Result<(Org, Webhook), ApiError> {
    let org = member_org(state, ctx, org, true).await?;
    let webhook =
        state.carrack.meta.webhook(&org.id, id).await?.ok_or_else(|| Error::not_found(format!("webhook {id}")))?;
    Ok((org, webhook))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<Json<Webhook>, ApiError> {
    Ok(Json(find(&state, &ctx, &org, &id).await?.1))
}

#[derive(Deserialize)]
struct CreateWebhook {
    url: String,
    events: Vec<String>,
    filter: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
}

async fn validate_url(state: &ApiState, url: &str) -> Result<(), ApiError> {
    match url::Url::parse(url) {
        Ok(parsed) if matches!(parsed.scheme(), "https" | "http") => {
            state.carrack.outbound.check_url(url).await.map_err(Error::invalid)?;
            Ok(())
        }
        _ => Err(Error::invalid("url must be an http(s) URL").into()),
    }
}

/// Event types or patterns, each valid, without repeats, in the order given.
fn validate_events(events: Vec<String>) -> Result<Vec<String>, ApiError> {
    if events.is_empty() {
        return Err(Error::invalid("a webhook needs at least one event").into());
    }
    let mut unique: Vec<String> = Vec::with_capacity(events.len());
    for event in events {
        if !webhook::valid_pattern(&event) {
            return Err(Error::invalid(format!(
                "unknown event {event:?}; events are {} or a prefix ending in * (token.*)",
                EVENT_TYPES.join(", ")
            ))
            .into());
        }
        if !unique.contains(&event) {
            unique.push(event);
        }
    }
    Ok(unique)
}

/// `None` for a missing or blank value.
fn nonblank(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn seal(state: &ApiState, webhook_id: &str, secret: &str) -> Result<Vec<u8>, ApiError> {
    let key = state.settings.encryption_key.as_ref().ok_or_else(|| {
        Error::invalid("webhooks need an encryption keyring to keep their signing secrets (CARRACK_ENCRYPTION_KEYS)")
    })?;
    Ok(key.encrypt(webhook_id, secret.as_bytes())?)
}

fn details(webhook: &Webhook) -> Value {
    json!({ "url": webhook.url, "events": webhook.events, "filter": webhook.filter, "enabled": webhook.enabled })
}

/// The webhook with its signing secret, the only time it is shown.
fn with_secret(webhook: &Webhook, secret: &str) -> Value {
    let mut body = json!(webhook);
    body["secret"] = json!(secret);
    body
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateWebhook>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    validate_url(&state, &body.url).await?;
    let id = new_id();
    let secret = webhook::generate_secret();
    let now = Utc::now();
    let webhook = Webhook {
        secret: seal(&state, &id, &secret)?,
        id,
        org_id: org.id.clone(),
        url: body.url,
        description: nonblank(body.description),
        events: validate_events(body.events)?,
        filter: nonblank(body.filter),
        enabled: body.enabled.unwrap_or(true),
        disabled_reason: None,
        previous_secret: None,
        previous_secret_until: None,
        failures: 0,
        failing_since: None,
        created_at: now,
        updated_at: now,
        created_by: ctx.actor_id(),
    };
    let audit = ctx.audit(Some(&org.id), "webhook.create", &webhook.id, details(&webhook));
    state.carrack.meta.create_webhook(&webhook, &audit).await?;
    Ok((StatusCode::CREATED, Json(with_secret(&webhook, &secret))))
}

/// Fields to change; a blank `filter` or `description` clears it.
#[derive(Deserialize)]
struct UpdateWebhook {
    url: Option<String>,
    events: Option<Vec<String>>,
    filter: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
}

async fn update(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
    Json(body): Json<UpdateWebhook>,
) -> Result<Json<Webhook>, ApiError> {
    let (org, mut webhook) = find(&state, &ctx, &org, &id).await?;
    if let Some(url) = body.url {
        validate_url(&state, &url).await?;
        webhook.url = url;
    }
    if let Some(events) = body.events {
        webhook.events = validate_events(events)?;
    }
    if body.filter.is_some() {
        webhook.filter = nonblank(body.filter);
    }
    if body.description.is_some() {
        webhook.description = nonblank(body.description);
    }
    if let Some(enabled) = body.enabled
        && enabled != webhook.enabled
    {
        webhook.enabled = enabled;
        webhook.disabled_reason = None;
        if enabled {
            webhook.failures = 0;
            webhook.failing_since = None;
        }
    }
    webhook.updated_at = Utc::now();
    let audit = ctx.audit(Some(&org.id), "webhook.update", &webhook.id, details(&webhook));
    if !state.carrack.meta.update_webhook(&webhook, &audit).await? {
        return Err(Error::not_found(format!("webhook {id}")).into());
    }
    Ok(Json(webhook))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, webhook) = find(&state, &ctx, &org, &id).await?;
    let audit = ctx.audit(Some(&org.id), "webhook.delete", &webhook.id, json!({ "url": webhook.url }));
    state.carrack.meta.delete_webhook(&webhook.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct Rotate {
    /// How long the replaced secret keeps signing alongside the new one, so
    /// receivers can switch without dropping deliveries; `0s` stops it now.
    previous_valid_for: Option<Period>,
}

async fn rotate(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
    body: Option<Json<Rotate>>,
) -> Result<Json<Value>, ApiError> {
    let (org, mut webhook) = find(&state, &ctx, &org, &id).await?;
    let valid_for = body.and_then(|Json(b)| b.previous_valid_for).unwrap_or(PREVIOUS_SECRET_TTL).0;
    if valid_for < chrono::TimeDelta::zero() || valid_for > chrono::TimeDelta::days(7) {
        return Err(Error::invalid("previous_valid_for must be between 0s and 7d").into());
    }
    let secret = webhook::generate_secret();
    let now = Utc::now();
    let replaced = std::mem::replace(&mut webhook.secret, seal(&state, &webhook.id, &secret)?);
    (webhook.previous_secret, webhook.previous_secret_until) = match valid_for.is_zero() {
        true => (None, None),
        false => (Some(replaced), Some(now + valid_for)),
    };
    webhook.updated_at = now;
    let audit = ctx.audit(
        Some(&org.id),
        "webhook.secret.rotate",
        &webhook.id,
        json!({ "previous_secret_until": webhook.previous_secret_until }),
    );
    if !state.carrack.meta.update_webhook(&webhook, &audit).await? {
        return Err(Error::not_found(format!("webhook {id}")).into());
    }
    Ok(Json(with_secret(&webhook, &secret)))
}

#[derive(Deserialize)]
struct LogQuery {
    limit: Option<usize>,
}

async fn deliveries(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
    Query(query): Query<LogQuery>,
) -> Result<Json<Vec<WebhookAttempt>>, ApiError> {
    let (_, webhook) = find(&state, &ctx, &org, &id).await?;
    let keep = usize::try_from(state.webhooks.config().keep_attempts).unwrap_or(usize::MAX);
    let limit = query.limit.unwrap_or(50).clamp(1, keep.max(1));
    Ok(Json(state.carrack.meta.webhook_attempts(&webhook.id, limit).await?))
}

async fn redeliver(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id, delivery)): Path<(String, String, String)>,
) -> Result<(StatusCode, Json<WebhookDelivery>), ApiError> {
    let (org, webhook) = find(&state, &ctx, &org, &id).await?;
    let found = match state.carrack.meta.webhook_delivery(&delivery).await? {
        Some(found) if found.webhook_id == webhook.id => found,
        _ => return Err(Error::not_found(format!("delivery {delivery}")).into()),
    };
    let details = json!({ "delivery_id": found.id, "event_id": found.event_id, "event_type": found.event_type });
    let audit = ctx.audit(Some(&org.id), "webhook.redeliver", &webhook.id, details);
    if !state.carrack.meta.redeliver_webhook(&found.id, &audit).await? {
        return Err(Error::not_found(format!("delivery {delivery}")).into());
    }
    let found = state.carrack.meta.webhook_delivery(&found.id).await?.unwrap_or(found);
    Ok((StatusCode::ACCEPTED, Json(found)))
}

/// Sends a `ping` event now, even to a disabled webhook, and answers with
/// the attempt (200), or with the delivery if no worker has sent it within
/// the request timeout (202).
async fn ping(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (org, webhook) = find(&state, &ctx, &org, &id).await?;
    let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).expect("now is a valid timestamp");
    let event_id = new_id();
    let delivery = WebhookDelivery {
        id: new_id(),
        webhook_id: webhook.id.clone(),
        org_id: org.id.clone(),
        payload: webhook::ping_payload(&event_id, now, &org.slug, &webhook),
        event_id,
        event_type: PING.to_owned(),
        state: DeliveryState::Pending,
        attempts: 0,
        created_at: now,
        retry_from: now,
        next_attempt_at: now,
    };
    state.carrack.meta.enqueue_webhook_delivery(&delivery).await?;
    state.webhooks.deliver_due().await?;
    // Another replica's worker may have claimed it first.
    let deadline = tokio::time::Instant::now() + state.webhooks.config().timeout + Duration::from_secs(5);
    loop {
        let attempts = state.carrack.meta.webhook_attempts(&webhook.id, 20).await?;
        if let Some(attempt) = attempts.into_iter().find(|a| a.delivery_id == delivery.id) {
            return Ok((StatusCode::OK, Json(json!(attempt))));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok((StatusCode::ACCEPTED, Json(json!(delivery))));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
