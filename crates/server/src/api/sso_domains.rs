//! Verified domains: email domains an org proves it controls with a DNS TXT
//! record at `_carrack-verification.<domain>`, which SSO enforcement applies
//! to. Several orgs may verify the same domain: verification only ever
//! restricts how people sign in to the org that holds it.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use carrack_core::{Error, identity::VerifiedDomain};
use carrack_oidc::random_secret;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, domains::valid_domain, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/sso/domains", get(list).post(add))
        .route("/api/v1/orgs/{org}/sso/domains/{domain}", delete(remove))
        .route("/api/v1/orgs/{org}/sso/domains/{domain}/verify", post(verify))
}

/// The record that proves `domain`: its name and the value it must hold.
fn txt_record(domain: &VerifiedDomain) -> (String, String) {
    (format!("_carrack-verification.{}", domain.domain), format!("carrack-verification={}", domain.token))
}

fn view(domain: &VerifiedDomain) -> Value {
    let (name, value) = txt_record(domain);
    json!({
        "domain": domain.domain,
        "verified": domain.verified_at.is_some(),
        "verified_at": domain.verified_at,
        "created_at": domain.created_at,
        "txt_record": { "name": name, "value": value },
    })
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let domains = state.carrack.meta.verified_domains(&org.id).await?;
    Ok(Json(json!({ "domains": domains.iter().map(view).collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
struct AddDomain {
    domain: String,
}

async fn add(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<AddDomain>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let domain = body.domain.trim().trim_start_matches('@').to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err(Error::invalid(format!("{:?} is not a domain name", body.domain)).into());
    }
    let meta = &state.carrack.meta;
    if meta.verified_domains(&org.id).await?.iter().any(|d| d.domain == domain) {
        return Err(Error::conflict(format!("{domain} is already listed")).into());
    }
    let record = VerifiedDomain {
        org_id: org.id.clone(),
        domain: domain.clone(),
        token: random_secret(),
        verified_at: None,
        created_at: Utc::now(),
    };
    let audit = ctx.audit(Some(&org.id), "sso.domain.add", &domain, json!({ "domain": domain }));
    meta.put_verified_domain(&record, &audit).await?;
    Ok((StatusCode::CREATED, Json(view(&record))))
}

/// Looks up the TXT record and marks the domain verified once it holds the
/// token. A 400 says what to publish while it does not.
async fn verify(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, domain)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    let record = meta
        .verified_domains(&org.id)
        .await?
        .into_iter()
        .find(|d| d.domain == domain)
        .ok_or_else(|| Error::not_found(format!("domain {domain}")))?;
    if record.verified_at.is_some() {
        return Ok(Json(view(&record)));
    }
    let (name, value) = txt_record(&record);
    let found = state.settings.dns.txt(&name).await.map_err(Error::upstream)?;
    if !found.iter().any(|txt| txt.trim() == value) {
        return Err(Error::invalid(format!("no TXT record at {name} holds {value} yet")).into());
    }
    let verified = VerifiedDomain { verified_at: Some(Utc::now()), ..record };
    let audit = ctx.audit(Some(&org.id), "sso.domain.verify", &domain, json!({ "domain": domain }));
    meta.put_verified_domain(&verified, &audit).await?;
    Ok(Json(view(&verified)))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, domain)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let audit = ctx.audit(Some(&org.id), "sso.domain.delete", &domain, json!({ "domain": domain }));
    if !state.carrack.meta.delete_verified_domain(&org.id, &domain, &audit).await? {
        return Err(Error::not_found(format!("domain {domain}")).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
