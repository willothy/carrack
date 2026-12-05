//! A company's SAML IdP (`PUT /v1/companies/{id}/sso` with
//! `"protocol": "saml"`), and SSO enforcement for its verified domains
//! (`PUT /v1/companies/{id}/enforcement`). Carrack Cloud is the service
//! provider: one per company, at `/login/saml/{company}/metadata`.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
};
use carrack_core::{Error, limits::cpu_bound};
use carrack_saml::{Certificate, IdpMetadata, fetch_metadata, parse_idp_metadata};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Json as Jsonb;

use super::companies::{owned, parse_domains, set_domains, view as company_view};
use crate::{
    Cloud,
    accounts::Caller,
    audit,
    config::is_localhost,
    db::db_err,
    error::ApiError,
    login::{saml_sp, test_url},
};

type SamlRow = (String, String, Jsonb<Vec<String>>, Option<String>, Option<String>, Option<String>, bool);

async fn row(cloud: &Cloud, id: &str) -> Result<Option<SamlRow>, ApiError> {
    Ok(sqlx::query_as(
        "SELECT idp_entity_id, sso_url, certificates, metadata_url, email_attribute, name_attribute, idp_initiated \
         FROM company_saml WHERE company_id = $1",
    )
    .bind(id)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?)
}

/// The company's `sso` when it is SAML.
pub(super) async fn view(cloud: &Cloud, id: &str) -> Result<Option<Value>, ApiError> {
    let Some((entity_id, sso_url, certificates, metadata_url, email_attribute, name_attribute, idp_initiated)) =
        row(cloud, id).await?
    else {
        return Ok(None);
    };
    let sp = saml_sp(cloud, id);
    let certificates: Vec<Value> = certificates
        .0
        .iter()
        .filter_map(|cert| Certificate::from_base64(cert).ok())
        .map(|cert| json!({ "sha256": cert.fingerprint(), "subject": cert.subject(), "not_after": cert.not_after() }))
        .collect();
    Ok(Some(json!({
        "protocol": "saml",
        "idp_entity_id": entity_id,
        "sso_url": sso_url,
        "metadata_url": metadata_url,
        "certificates": certificates,
        "email_attribute": email_attribute,
        "name_attribute": name_attribute,
        "idp_initiated": idp_initiated,
        "sp_entity_id": sp.entity_id,
        "sp_metadata_url": sp.entity_id,
        "acs_url": sp.acs_url,
    })))
}

#[derive(Deserialize)]
pub struct PutSaml {
    metadata_url: Option<String>,
    metadata_xml: Option<String>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    #[serde(default)]
    idp_initiated: bool,
    #[serde(default)]
    domains: Vec<String>,
}

fn attribute(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Connects a SAML IdP from its metadata (by URL, fetched now and on every
/// save, or uploaded). Without new metadata an existing SAML IdP is kept.
pub(super) async fn put(cloud: &Cloud, caller: &Caller, id: &str, body: PutSaml) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(cloud, caller, id).await?;
    let domains = parse_domains(&body.domains)?;
    let existing = row(cloud, id).await?;
    let (idp, metadata_url) = match (attribute(body.metadata_url), body.metadata_xml.filter(|x| !x.trim().is_empty())) {
        (Some(_), Some(_)) => return Err(Error::invalid("give metadata_url or metadata_xml, not both").into()),
        (Some(url), None) => {
            if !url::Url::parse(&url).is_ok_and(|u| matches!(u.scheme(), "https" | "http")) {
                return Err(Error::invalid("metadata_url must be an http(s) URL").into());
            }
            let xml = fetch_metadata(&cloud.http, &url).await.map_err(Error::invalid)?;
            (cpu_bound(move || parse_idp_metadata(&xml)).await?.map_err(Error::invalid)?, Some(url))
        }
        (None, Some(xml)) => (cpu_bound(move || parse_idp_metadata(&xml)).await?.map_err(Error::invalid)?, None),
        (None, None) => match existing {
            Some((entity_id, sso_url, certificates, metadata_url, ..)) => {
                let certificates = certificates
                    .0
                    .iter()
                    .map(|cert| Certificate::from_base64(cert))
                    .collect::<Result<_, _>>()
                    .map_err(Error::internal)?;
                (IdpMetadata { entity_id, sso_url, certificates }, metadata_url)
            }
            None => return Err(Error::invalid("metadata_url or metadata_xml is required").into()),
        },
    };
    let certificates: Vec<String> = idp.certificates.iter().map(Certificate::to_base64).collect();
    let (email_attribute, name_attribute) = (attribute(body.email_attribute), attribute(body.name_attribute));
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM company_sso WHERE company_id = $1").bind(id).execute(&mut *tx).await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO company_saml (company_id, idp_entity_id, sso_url, certificates, metadata_url, email_attribute, \
         name_attribute, idp_initiated, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now()) \
         ON CONFLICT (company_id) DO UPDATE SET idp_entity_id = excluded.idp_entity_id, sso_url = excluded.sso_url, \
         certificates = excluded.certificates, metadata_url = excluded.metadata_url, \
         email_attribute = excluded.email_attribute, name_attribute = excluded.name_attribute, \
         idp_initiated = excluded.idp_initiated, updated_at = excluded.updated_at",
    )
    .bind(id)
    .bind(&idp.entity_id)
    .bind(&idp.sso_url)
    .bind(Jsonb(&certificates))
    .bind(&metadata_url)
    .bind(&email_attribute)
    .bind(&name_attribute)
    .bind(body.idp_initiated)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    set_domains(&mut tx, id, &domains).await?;
    let details = json!({
        "protocol": "saml",
        "idp_entity_id": idp.entity_id,
        "sso_url": idp.sso_url,
        "metadata_url": metadata_url,
        "certificates": idp.certificates.iter().map(Certificate::fingerprint).collect::<Vec<_>>(),
        "email_attribute": email_attribute,
        "name_attribute": name_attribute,
        "idp_initiated": body.idp_initiated,
        "domains": domains,
    });
    audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "company.sso.update", id, details)).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(company_view(cloud, id, &name, created_at).await?))
}

#[derive(Deserialize)]
pub struct PutEnforcement {
    enforced: bool,
}

/// `PUT /v1/companies/{id}/enforcement`: with it on, addresses at the
/// company's verified domains sign in to Carrack Cloud only through its SSO.
/// It needs SSO and a verified domain, and is refused to an owner whose own
/// session or token it would shut out.
pub async fn put_enforcement(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
    Json(body): Json<PutEnforcement>,
) -> Result<Json<Value>, ApiError> {
    let (name, created_at) = owned(&cloud, &caller, &id).await?;
    let current = company_view(&cloud, &id, &name, created_at).await?;
    let verified: Vec<String> = current["domains"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["verified"] == true)
        .filter_map(|d| d["domain"].as_str().map(str::to_owned))
        .collect();
    if body.enforced {
        if current["sso"].is_null() {
            return Err(Error::invalid("enforcing SSO needs the company's SSO connected").into());
        }
        if verified.is_empty() {
            return Err(Error::invalid("enforcing SSO needs a verified domain").into());
        }
        let domain = caller.user.email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        if verified.iter().any(|d| d == domain) && !caller_signed_in_through(&cloud, &caller, &id).await? {
            return Err(Error::conflict(
                "you did not sign in through the company's SSO, so enforcing it would lock you out; sign in through it first",
            )
            .into());
        }
    }
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE companies SET enforce_sso = $2 WHERE id = $1")
        .bind(&id)
        .bind(body.enforced)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let details = json!({ "enforced": body.enforced, "domains": verified });
    let record = audit::record(caller.actor(), &caller.origin, "company.enforcement.update", &id, details);
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(company_view(&cloud, &id, &name, created_at).await?))
}

#[derive(Deserialize)]
pub struct TestSso {
    /// Where the result goes: a page of the Carrack dashboard.
    redirect_uri: String,
}

/// `POST /v1/companies/{id}/sso/test`: starts a test sign-in through the
/// company's SAML IdP and returns the URL to send the browser to. The
/// response is verified like a real sign-in's, then the browser returns to
/// `redirect_uri` with `sso_test=ok` and the mapped `email`, `name`, and
/// `name_id`, or `sso_test=error` and `error_description`. Nobody is
/// signed in.
pub async fn test(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
    Json(body): Json<TestSso>,
) -> Result<Json<Value>, ApiError> {
    owned(&cloud, &caller, &id).await?;
    let dashboard = |url: &url::Url| {
        cloud.config.dashboard_origins().iter().any(|allowed| allowed.origin() == url.origin())
            || (cloud.config.dev && is_localhost(url))
    };
    let redirect_uri = url::Url::parse(&body.redirect_uri)
        .ok()
        .filter(|url| url.fragment().is_none() && dashboard(url))
        .ok_or_else(|| Error::invalid("redirect_uri must be a page of the Carrack dashboard"))?;
    let url = test_url(&cloud, id, redirect_uri.to_string())
        .await?
        .ok_or_else(|| Error::invalid("testing needs the company's SAML IdP connected"))?;
    Ok(Json(json!({ "url": url })))
}

/// Whether the caller's session or token came through the company's SSO.
async fn caller_signed_in_through(cloud: &Cloud, caller: &Caller, company: &str) -> Result<bool, ApiError> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND company_id = $2) \
         OR EXISTS (SELECT 1 FROM api_tokens WHERE id = $1 AND companies ? $2)",
    )
    .bind(&caller.credential)
    .bind(company)
    .fetch_one(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(found)
}
