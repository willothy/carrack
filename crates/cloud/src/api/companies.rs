//! Companies and their single sign-on: a company connects its OIDC provider
//! and proves its email domains with a DNS TXT record. People at a verified
//! domain can then sign in through the company's IdP, and only addresses at
//! verified domains are accepted from it.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use carrack_core::{Error, model::new_id};
use carrack_oidc::random_secret;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

use crate::{Cloud, accounts::Caller, audit, db::db_err, error::ApiError};

/// Where a domain's verification record goes.
const TXT_LABEL: &str = "_carrack-verification";

/// Associated data for a company's sealed client secret.
pub fn secret_context(company_id: &str) -> String {
    format!("company-sso:{company_id}")
}

pub(super) async fn view(cloud: &Cloud, id: &str, name: &str, created_at: DateTime<Utc>) -> Result<Value, ApiError> {
    let sso: Option<(String, String)> =
        sqlx::query_as("SELECT issuer, client_id FROM company_sso WHERE company_id = $1")
            .bind(id)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    let domains: Vec<(String, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT domain, verification_token, verified_at FROM company_domains WHERE company_id = $1 ORDER BY domain",
    )
    .bind(id)
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    let domains: Vec<Value> = domains
        .into_iter()
        .map(|(domain, token, verified_at)| {
            json!({
                "domain": domain,
                "verified": verified_at.is_some(),
                "verified_at": verified_at,
                "txt_record": { "name": format!("{TXT_LABEL}.{domain}"), "value": format!("carrack-verification={token}") },
            })
        })
        .collect();
    let sso = match sso {
        Some((issuer, client_id)) => Some(json!({
            "protocol": "oidc",
            "issuer": issuer,
            "client_id": client_id,
            "redirect_uri": format!("{}/login/sso/callback", cloud.issuer),
        })),
        None => super::company_saml::view(cloud, id).await?,
    };
    let enforce_sso: bool = sqlx::query_scalar("SELECT enforce_sso FROM companies WHERE id = $1")
        .bind(id)
        .fetch_one(&cloud.db)
        .await
        .map_err(db_err)?;
    Ok(json!({
        "id": id,
        "name": name,
        "created_at": created_at,
        "sso": sso,
        "enforce_sso": enforce_sso,
        "domains": domains,
    }))
}

pub(super) async fn owned(cloud: &Cloud, caller: &Caller, id: &str) -> Result<(String, DateTime<Utc>), ApiError> {
    let row: Option<(String, DateTime<Utc>)> =
        sqlx::query_as("SELECT name, created_at FROM companies WHERE id = $1 AND owner_id = $2")
            .bind(id)
            .bind(&caller.user.id)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    row.ok_or_else(|| Error::not_found(format!("company {id}")).into())
}

pub async fn list(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Vec<Value>>, ApiError> {
    let rows: Vec<(String, String, DateTime<Utc>)> =
        sqlx::query_as("SELECT id, name, created_at FROM companies WHERE owner_id = $1 ORDER BY name, id")
            .bind(&caller.user.id)
            .fetch_all(&cloud.db)
            .await
            .map_err(db_err)?;
    let mut views = Vec::new();
    for (id, name, created_at) in rows {
        views.push(view(&cloud, &id, &name, created_at).await?);
    }
    Ok(Json(views))
}

pub async fn show(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(&cloud, &caller, &id).await?;
    Ok(Json(view(&cloud, &id, &name, created_at).await?))
}

#[derive(Deserialize)]
pub struct CreateCompany {
    name: String,
}

pub async fn create(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Json(body): Json<CreateCompany>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.len() > 200 {
        return Err(Error::invalid("name must be 1 to 200 characters").into());
    }
    let id = new_id();
    let now = Utc::now();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("INSERT INTO companies (id, name, owner_id, created_at) VALUES ($1, $2, $3, $4)")
        .bind(&id)
        .bind(&name)
        .bind(&caller.user.id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    audit::append(
        &mut tx,
        &audit::record(caller.actor(), &caller.origin, "company.create", &id, json!({ "name": name })),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(view(&cloud, &id, &name, now).await?)))
}

#[derive(Deserialize)]
struct PutOidc {
    issuer: String,
    client_id: String,
    /// Required unless the issuer and client are unchanged.
    client_secret: Option<String>,
    #[serde(default)]
    domains: Vec<String>,
}

pub(super) fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// `PUT /v1/companies/{id}/sso`: connects the company's IdP, OIDC or (with
/// `"protocol": "saml"`) SAML, replacing whichever it had, and sets its
/// domains. Domains kept from before keep their verification.
pub async fn put_sso(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    match body.get("protocol").and_then(Value::as_str).unwrap_or("oidc") {
        "oidc" => {
            let body = serde_json::from_value(body).map_err(|e| Error::invalid(e.to_string()))?;
            put_oidc(&cloud, &caller, &id, body).await
        }
        "saml" => {
            let body = serde_json::from_value(body).map_err(|e| Error::invalid(e.to_string()))?;
            super::company_saml::put(&cloud, &caller, &id, body).await
        }
        other => Err(Error::invalid(format!("unknown protocol {other:?}; use oidc or saml")).into()),
    }
}

/// The domains of a PUT, normalized, without duplicates.
pub(super) fn parse_domains(given: &[String]) -> Result<Vec<String>, ApiError> {
    let mut domains = Vec::new();
    for domain in given {
        let domain = domain.trim().trim_start_matches('@').to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(Error::invalid(format!("{domain:?} is not a domain name")).into());
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    Ok(domains)
}

/// Replaces the company's domains with `domains`, keeping the verification
/// of those it already had.
pub(super) async fn set_domains(tx: &mut PgConnection, id: &str, domains: &[String]) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM company_domains WHERE company_id = $1 AND NOT (domain = ANY($2))")
        .bind(id)
        .bind(domains)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for domain in domains {
        sqlx::query(
            "INSERT INTO company_domains (company_id, domain, verification_token) VALUES ($1, $2, $3) \
             ON CONFLICT (company_id, domain) DO NOTHING",
        )
        .bind(id)
        .bind(domain)
        .bind(random_secret())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Connects an OIDC provider; its discovery document is fetched now, so a
/// wrong issuer fails here.
async fn put_oidc(cloud: &Cloud, caller: &Caller, id: &str, body: PutOidc) -> Result<Json<Value>, ApiError> {
    let id = id.to_owned();
    let (name, created_at) = owned(cloud, caller, &id).await?;
    let issuer = body.issuer.trim().trim_end_matches('/').to_owned();
    if !url::Url::parse(&issuer).is_ok_and(|u| matches!(u.scheme(), "https" | "http")) {
        return Err(Error::invalid("issuer must be an http(s) URL").into());
    }
    cloud.config.outbound.check_url(&issuer).await.map_err(Error::invalid)?;
    let metadata = cloud.oidc.metadata(&issuer).await.map_err(Error::invalid)?;
    for url in [Some(&metadata.jwks_uri), metadata.token_endpoint.as_ref()].into_iter().flatten() {
        cloud.config.outbound.check_url(url).await.map_err(Error::invalid)?;
    }
    if body.client_id.trim().is_empty() {
        return Err(Error::invalid("client_id is required").into());
    }
    let domains = parse_domains(&body.domains)?;

    let existing: Option<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT issuer, client_id, client_secret FROM company_sso WHERE company_id = $1")
            .bind(&id)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    let secret_changed = body.client_secret.as_ref().is_some_and(|s| !s.is_empty());
    let sealed = match (body.client_secret, existing) {
        (Some(secret), _) if !secret.is_empty() => {
            cloud.config.encryption_key.encrypt(&secret_context(&id), secret.as_bytes())?
        }
        (_, Some((old_issuer, old_client, sealed))) if old_issuer == issuer && old_client == body.client_id => sealed,
        _ => return Err(Error::invalid("client_secret is required").into()),
    };
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO company_sso (company_id, issuer, client_id, client_secret, updated_at) VALUES ($1, $2, $3, $4, now()) \
         ON CONFLICT (company_id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id, \
         client_secret = excluded.client_secret, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&issuer)
    .bind(body.client_id.trim())
    .bind(&sealed)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query("DELETE FROM company_saml WHERE company_id = $1").bind(&id).execute(&mut *tx).await.map_err(db_err)?;
    set_domains(&mut tx, &id, &domains).await?;
    let details = json!({ "protocol": "oidc", "issuer": issuer, "client_id": body.client_id.trim(), "domains": domains, "secret_changed": secret_changed });
    audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "company.sso.update", &id, details)).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(view(cloud, &id, &name, created_at).await?))
}

/// `PUT /v1/companies/{id}/domains/{domain}`: adds a domain to verify,
/// keeping the company's SSO as it is.
pub async fn add_domain(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path((id, domain)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(&cloud, &caller, &id).await?;
    let domain = parse_domains(&[domain])?.remove(0);
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let added = sqlx::query(
        "INSERT INTO company_domains (company_id, domain, verification_token) VALUES ($1, $2, $3) \
         ON CONFLICT (company_id, domain) DO NOTHING",
    )
    .bind(&id)
    .bind(&domain)
    .bind(random_secret())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    if added > 0 {
        let record =
            audit::record(caller.actor(), &caller.origin, "company.domain.add", &id, json!({ "domain": domain }));
        audit::append(&mut tx, &record).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(Json(view(&cloud, &id, &name, created_at).await?))
}

/// `DELETE /v1/companies/{id}/domains/{domain}`: SSO enforcement and
/// company sign-in stop covering the domain.
pub async fn remove_domain(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path((id, domain)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(&cloud, &caller, &id).await?;
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let removed = sqlx::query("DELETE FROM company_domains WHERE company_id = $1 AND domain = $2")
        .bind(&id)
        .bind(&domain)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
    if removed == 0 {
        return Err(Error::not_found(format!("domain {domain}")).into());
    }
    let record =
        audit::record(caller.actor(), &caller.origin, "company.domain.remove", &id, json!({ "domain": domain }));
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(view(&cloud, &id, &name, created_at).await?))
}

/// `POST /v1/companies/{id}/domains/{domain}/verify`: checks the TXT record.
/// A domain can be verified by one company only.
pub async fn verify_domain(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path((id, domain)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(&cloud, &caller, &id).await?;
    let token: Option<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT verification_token, verified_at FROM company_domains WHERE company_id = $1 AND domain = $2",
    )
    .bind(&id)
    .bind(&domain)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    let (token, verified_at) = token.ok_or_else(|| Error::not_found(format!("domain {domain}")))?;
    if verified_at.is_none() {
        let name = format!("{TXT_LABEL}.{domain}");
        let expected = format!("carrack-verification={token}");
        if !cloud.config.dns.txt(&name).await.map_err(Error::upstream)?.iter().any(|value| value.trim() == expected) {
            return Err(Error::invalid(format!("no TXT record at {name} says {expected} yet")).into());
        }
        let mut tx = cloud.db.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE company_domains SET verified_at = now() WHERE company_id = $1 AND domain = $2")
            .bind(&id)
            .bind(&domain)
            .execute(&mut *tx)
            .await
            .map_err(|e| match db_err(e) {
                Error::Conflict(_) => Error::conflict(format!("another company has verified {domain}")),
                other => other,
            })?;
        let record =
            audit::record(caller.actor(), &caller.origin, "company.domain.verify", &id, json!({ "domain": domain }));
        audit::append(&mut tx, &record).await?;
        tx.commit().await.map_err(db_err)?;
    }
    Ok(Json(view(&cloud, &id, &name, created_at).await?))
}
