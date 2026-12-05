//! Trusted publishing: `POST /auth/oidc/exchange` trades a CI provider's
//! OIDC token for a short-lived Carrack token with a trust policy's grants.

use std::collections::{BTreeMap, HashMap};

use axum::{Json, extract::State};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use carrack_core::{
    Error,
    audit::{Actor, ActorKind, AuditRecord},
    auth::{TokenKind, glob_match},
    service::NewToken,
};
use carrack_oidc::{Claims, Expected};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Client;
use crate::api::{ApiState, error::ApiError};

#[derive(Deserialize)]
pub struct ExchangeRequest {
    org: String,
    token: String,
}

/// The `iss` claim of a JWT, read before verification only to choose
/// which trust policies (and so which issuer's keys) apply.
fn unverified_issuer(token: &str) -> Option<String> {
    let payload = B64.decode(token.split('.').nth(1)?).ok()?;
    serde_json::from_slice::<Value>(&payload).ok()?.get("iss")?.as_str().map(str::to_owned)
}

/// A claim matches a glob as a string; numbers and booleans by their JSON text.
fn claim_matches(claims: &Claims, name: &str, pattern: &str) -> bool {
    match claims.get(name) {
        Some(Value::String(value)) => glob_match(pattern, value),
        Some(value @ (Value::Number(_) | Value::Bool(_))) => glob_match(pattern, &value.to_string()),
        _ => false,
    }
}

pub async fn exchange(
    State(state): State<ApiState>,
    Client(ctx): Client,
    Json(body): Json<ExchangeRequest>,
) -> Result<Json<Value>, ApiError> {
    let meta = &state.carrack.meta;
    let org = meta.org_by_slug(&body.org).await?.ok_or_else(|| Error::not_found(format!("org {}", body.org)))?;
    let issuer =
        unverified_issuer(&body.token).ok_or_else(|| Error::forbidden("the token is not a JWT with an issuer"))?;
    let policies: Vec<_> =
        meta.list_trust_policies(&org.id).await?.into_iter().filter(|p| p.issuer == issuer).collect();
    if policies.is_empty() {
        return Err(Error::forbidden(format!("no trust policy in {} accepts tokens from {issuer}", org.slug)).into());
    }

    let public_url = state.carrack.config.public_url.as_str().trim_end_matches('/').to_owned();
    let mut verified: HashMap<String, Result<Claims, String>> = HashMap::new();
    let mut matched = None;
    for policy in &policies {
        let audience = policy.audience.clone().unwrap_or_else(|| public_url.clone());
        if !verified.contains_key(&audience) {
            let expected = Expected { audience: &audience, nonce: None };
            let result = state.oidc.verify(&issuer, &body.token, &expected).await.map_err(|e| e.to_string());
            verified.insert(audience.clone(), result);
        }
        if let Ok(claims) = &verified[&audience]
            && policy.claims.iter().all(|(name, pattern)| claim_matches(claims, name, pattern))
        {
            matched = Some((policy, claims.clone()));
            break;
        }
    }
    let Some((policy, claims)) = matched else {
        let reason = match verified.values().find_map(|r| r.as_ref().err()) {
            Some(err) if verified.values().all(Result::is_err) => err.clone(),
            _ => "the token's claims match no trust policy".to_owned(),
        };
        tracing::warn!(org = org.slug, issuer, reason, "trusted publishing exchange refused");
        return Err(Error::forbidden(reason).into());
    };

    let subject = claims.get("sub").and_then(Value::as_str).unwrap_or_default().to_owned();
    let expires_at = Utc::now() + Duration::seconds(policy.ttl_seconds);
    let new = NewToken {
        kind: TokenKind::Exchange,
        org_id: Some(org.id.clone()),
        user_id: None,
        name: format!("trusted publishing: {}", policy.name),
        description: Some(format!("{issuer} {subject}")),
        grants: policy.grants.clone(),
        instance_admin: false,
        allowed_cidrs: Vec::new(),
        expires_at: Some(expires_at),
    };
    let matched_claims: BTreeMap<&String, &Value> =
        policy.claims.keys().filter_map(|name| claims.get(name).map(|value| (name, value))).collect();
    let details = json!({
        "policy_id": policy.id,
        "policy": policy.name,
        "subject": subject,
        "claims": matched_claims,
        "grants": policy.grants,
        "expires_at": expires_at,
    });
    let actor = Actor { kind: ActorKind::Workload, id: Some(subject), name: Some(issuer), token: None };
    let audit = AuditRecord { actor, ..ctx.audit(Some(&org.id), "token.exchange", "", details) };
    let (_, token) = state.carrack.mint_token(new, None, audit).await?;
    Ok(Json(json!({ "token": token, "expires_at": expires_at })))
}
