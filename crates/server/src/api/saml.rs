//! An org's SAML connection, saved through `PUT /api/v1/orgs/{org}/sso` with
//! `"protocol": "saml"`, and `POST /api/v1/orgs/{org}/sso/test`, which runs a
//! sign-in through it that shows what the IdP asserted without signing
//! anyone in.

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::post,
};
use carrack_core::{
    Error,
    identity::{Role, SamlConnection},
    limits::cpu_bound,
    model::Org,
};
use carrack_saml::{Certificate, IdpMetadata, fetch_metadata, parse_idp_metadata};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org, validate_issuer};
use crate::auth::{allowed_redirect, saml_sp, start_saml};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs/{org}/sso/test", post(test))
}

#[derive(Serialize)]
struct CertificateView {
    sha256: String,
    subject: String,
    not_after: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub(super) struct SamlView {
    protocol: &'static str,
    idp_entity_id: String,
    sso_url: String,
    metadata_url: Option<String>,
    certificates: Vec<CertificateView>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    groups_attribute: Option<String>,
    allowed_domains: Vec<String>,
    default_role: Role,
    idp_initiated: bool,
    idp_initiated_redirect_uri: Option<String>,
    /// What to configure at the IdP: Carrack's entity id, ACS URL, and the
    /// URL of its SP metadata.
    sp_entity_id: String,
    acs_url: String,
    sp_metadata_url: String,
}

pub(super) fn view(state: &ApiState, org: &Org, connection: SamlConnection) -> SamlView {
    let sp = saml_sp(&state.carrack, &org.slug);
    let certificates = connection
        .certificates
        .iter()
        .filter_map(|cert| Certificate::from_base64(cert).ok())
        .map(|cert| CertificateView {
            sha256: cert.fingerprint(),
            subject: cert.subject().to_owned(),
            not_after: cert.not_after(),
        })
        .collect();
    SamlView {
        protocol: "saml",
        idp_entity_id: connection.idp_entity_id,
        sso_url: connection.sso_url,
        metadata_url: connection.metadata_url,
        certificates,
        email_attribute: connection.email_attribute,
        name_attribute: connection.name_attribute,
        groups_attribute: connection.groups_attribute,
        allowed_domains: connection.allowed_domains,
        default_role: connection.default_role,
        idp_initiated: connection.idp_initiated,
        idp_initiated_redirect_uri: connection.idp_initiated_redirect_uri,
        sp_metadata_url: sp.entity_id.clone(),
        sp_entity_id: sp.entity_id,
        acs_url: sp.acs_url,
    }
}

#[derive(Deserialize)]
pub(super) struct PutSaml {
    /// Where to fetch the IdP's metadata (fetched again on every save, which
    /// picks up rolled-over certificates).
    metadata_url: Option<String>,
    /// The IdP's metadata document, uploaded.
    metadata_xml: Option<String>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    groups_attribute: Option<String>,
    #[serde(default)]
    allowed_domains: Vec<String>,
    default_role: Option<Role>,
    #[serde(default)]
    idp_initiated: bool,
    idp_initiated_redirect_uri: Option<String>,
}

fn attribute(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Creates or replaces the org's SSO connection with a SAML one. Without new
/// metadata, an existing SAML connection keeps its IdP and only its mapping
/// and options change.
pub(super) async fn put(
    state: &ApiState,
    ctx: &carrack_core::Ctx,
    org: Org,
    body: PutSaml,
) -> Result<SamlView, ApiError> {
    let meta = &state.carrack.meta;
    let existing = meta.saml_connection(&org.id).await?;
    let metadata_url = attribute(body.metadata_url);
    let metadata_xml = body.metadata_xml.filter(|xml| !xml.trim().is_empty());
    let (idp, metadata_url) = match (metadata_url, metadata_xml, &existing) {
        (Some(_), Some(_), _) => {
            return Err(Error::invalid("give metadata_url or metadata_xml, not both").into());
        }
        (Some(url), None, _) => {
            validate_issuer(state, &url)
                .await
                .map_err(|_| Error::invalid("metadata_url must be an http(s) URL Carrack may reach"))?;
            let http = state.carrack.outbound.client(reqwest::Client::builder(), false);
            let xml = fetch_metadata(&http, &url).await.map_err(Error::invalid)?;
            (cpu_bound(move || parse_idp_metadata(&xml)).await?.map_err(Error::invalid)?, Some(url))
        }
        (None, Some(xml), _) => (cpu_bound(move || parse_idp_metadata(&xml)).await?.map_err(Error::invalid)?, None),
        (None, None, Some(existing)) => {
            let certificates = existing
                .certificates
                .iter()
                .map(|cert| Certificate::from_base64(cert))
                .collect::<Result<_, _>>()
                .map_err(Error::internal)?;
            let idp = IdpMetadata {
                entity_id: existing.idp_entity_id.clone(),
                sso_url: existing.sso_url.clone(),
                certificates,
            };
            (idp, existing.metadata_url.clone())
        }
        (None, None, None) => return Err(Error::invalid("metadata_url or metadata_xml is required").into()),
    };
    let redirect = attribute(body.idp_initiated_redirect_uri);
    if let Some(uri) = &redirect {
        allowed_redirect(state, uri)?;
    }
    if body.idp_initiated && redirect.is_none() {
        return Err(
            Error::invalid("IdP-initiated sign-in needs idp_initiated_redirect_uri, the dashboard callback").into()
        );
    }

    let now = Utc::now();
    let connection = SamlConnection {
        org_id: org.id.clone(),
        idp_entity_id: idp.entity_id,
        sso_url: idp.sso_url,
        certificates: idp.certificates.iter().map(Certificate::to_base64).collect(),
        metadata_url,
        email_attribute: attribute(body.email_attribute),
        name_attribute: attribute(body.name_attribute),
        groups_attribute: attribute(body.groups_attribute),
        allowed_domains: body
            .allowed_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
        default_role: body.default_role.unwrap_or(Role::Member),
        idp_initiated: body.idp_initiated,
        idp_initiated_redirect_uri: redirect,
        created_at: existing.as_ref().map_or(now, |e| e.created_at),
        updated_at: now,
    };
    let details = json!({
        "protocol": "saml",
        "idp_entity_id": connection.idp_entity_id,
        "sso_url": connection.sso_url,
        "metadata_url": connection.metadata_url,
        "certificates": idp.certificates.iter().map(Certificate::fingerprint).collect::<Vec<_>>(),
        "email_attribute": connection.email_attribute,
        "name_attribute": connection.name_attribute,
        "groups_attribute": connection.groups_attribute,
        "allowed_domains": connection.allowed_domains,
        "default_role": connection.default_role,
        "idp_initiated": connection.idp_initiated,
    });
    let audit = ctx.audit(Some(&org.id), "sso.update", &org.slug, details);
    meta.put_saml_connection(&connection, &audit).await?;
    Ok(view(state, &org, connection))
}

#[derive(Deserialize)]
struct TestBody {
    /// Where the result goes: a dashboard page on an allowed origin.
    redirect_uri: String,
}

/// Starts a test sign-in: the IdP's response is verified exactly like a real
/// sign-in's (and its assertion consumed), then the browser returns to
/// `redirect_uri` with `sso_test=ok` and the mapped `email`, `name`,
/// `name_id`, and `groups`, or `sso_test=error` and `error_description`.
/// Nobody is signed in or provisioned.
async fn test(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<TestBody>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let redirect_uri = allowed_redirect(&state, &body.redirect_uri)?;
    let connection = state
        .carrack
        .meta
        .saml_connection(&org.id)
        .await?
        .ok_or_else(|| Error::invalid("testing needs a saved SAML connection"))?;
    let url = start_saml(&state, &org, &connection, &redirect_uri, "test".into(), String::new(), None).await?;
    Ok(Json(json!({ "url": url.as_str() })))
}
