//! SCIM 2.0 provisioning (RFC 7643, RFC 7644) for each org, under
//! `/scim/v2/{org}`: Users are org members, Groups are teams. An org
//! administrator creates the org's bearer token (`api::scim`); it is a
//! `TokenKind::Scim` row in `tokens` that works here and nowhere else.
//!
//! In cloud mode the IdP talks to Carrack Cloud, which relays each request to
//! this server unchanged; the token is still checked here, and resource
//! locations name the cloud's URL. See docs/architecture.md ("SCIM").

mod error;
mod filter;
mod groups;
mod patch;
mod schemas;
mod users;

use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    body::Bytes,
    extract::{FromRequestParts, Path, RawPathParams, State},
    http::{HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use carrack_core::{
    Ctx,
    auth::{Credential, Principal, TokenKind, parse_token, secret_matches},
    model::Org,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

pub(crate) use self::error::ScimError;
use crate::api::ApiState;

pub(crate) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/scim/v2/{org}/ServiceProviderConfig", get(service_provider_config))
        .route("/scim/v2/{org}/ResourceTypes", get(resource_types))
        .route("/scim/v2/{org}/ResourceTypes/{id}", get(resource_type))
        .route("/scim/v2/{org}/Schemas", get(list_schemas))
        .route("/scim/v2/{org}/Schemas/{id}", get(schema))
        .route("/scim/v2/{org}/Users", get(users::list).post(users::create))
        .route("/scim/v2/{org}/.search", post(search))
        .route("/scim/v2/{org}/Users/.search", post(users::search))
        .route("/scim/v2/{org}/Groups/.search", post(groups::search))
        .route(
            "/scim/v2/{org}/Users/{id}",
            get(users::show).put(users::replace).patch(users::update).delete(users::remove),
        )
        .route("/scim/v2/{org}/Groups", get(groups::list).post(groups::create))
        .route(
            "/scim/v2/{org}/Groups/{id}",
            get(groups::show).put(groups::replace).patch(groups::update).delete(groups::remove),
        )
        .route("/scim/v2/{org}/{*rest}", any(unknown))
        .with_state(state)
}

/// A SCIM response: JSON as `application/scim+json`.
pub(crate) struct Scim(pub StatusCode, pub Value);

impl IntoResponse for Scim {
    fn into_response(self) -> Response {
        let mut response = (self.0, self.1.to_string()).into_response();
        response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
        response
    }
}

/// The base URL clients use for the org's SCIM endpoint: on Carrack Cloud in
/// cloud mode (once registered), else on this server.
pub(crate) fn base_url(state: &ApiState, org: &str) -> String {
    if let Some(cloud) = &state.settings.cloud
        && let Some(client) = cloud.client()
    {
        return format!("{}/scim/v2/{}/{org}", cloud.config.url.as_str().trim_end_matches('/'), client.client_id);
    }
    format!("{}/scim/v2/{org}", state.carrack.config.public_url.as_str().trim_end_matches('/'))
}

/// The issuers whose identities are trusted to assert an email for the org,
/// so that SCIM may add an existing user with that email instead of
/// provisioning a new one: Carrack Cloud in cloud mode, else the org's own SSO
/// connection (an OIDC issuer, or a SAML IdP's entity ID).
pub(crate) async fn trusted_issuers(state: &ApiState, org: &Org) -> Result<Vec<String>, ScimError> {
    if let Some(cloud) = &state.settings.cloud {
        let issuer = cloud.client().map_or_else(|| crate::cloud::issuer(&cloud.config.url), |c| c.issuer);
        return Ok(vec![issuer]);
    }
    let meta = &state.carrack.meta;
    let oidc = meta.sso_connection(&org.id).await?.map(|c| c.issuer);
    let saml = meta.saml_connection(&org.id).await?.map(|c| crate::auth::identity_issuer(org, &c));
    Ok(oidc.into_iter().chain(saml).collect())
}

/// A request authenticated with the org's SCIM token.
pub(crate) struct ScimAuth {
    pub org: Org,
    pub ctx: Ctx,
    pub base: String,
}

impl FromRequestParts<ApiState> for ScimAuth {
    type Rejection = ScimError;

    async fn from_request_parts(parts: &mut Parts, state: &ApiState) -> Result<Self, Self::Rejection> {
        let params = RawPathParams::from_request_parts(parts, state).await.map_err(|_| ScimError::unauthorized())?;
        let slug = params.iter().find(|(name, _)| *name == "org").map(|(_, v)| v.to_owned()).unwrap_or_default();
        let header = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().trim();
        let credential = match header.split_once(' ') {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
            _ => header,
        };
        let (id, secret) = parse_token(credential).ok_or_else(ScimError::unauthorized)?;
        let meta = &state.carrack.meta;
        let (token, hash) = meta.token(id).await?.ok_or_else(ScimError::unauthorized)?;
        let ip = state.carrack.client_ip(&parts.headers, &parts.extensions);
        let now = Utc::now();
        if token.kind != TokenKind::Scim || !secret_matches(secret, &hash) || !token.is_usable(now, ip) {
            return Err(ScimError::unauthorized());
        }
        let org = match meta.org_by_slug(&slug).await? {
            Some(org) if token.org_id.as_deref() == Some(org.id.as_str()) => org,
            _ => return Err(ScimError::unauthorized()),
        };
        if token.last_used_at.is_none_or(|at| now - at > chrono::Duration::minutes(1))
            && let Err(err) = meta.touch_token(&token.id, now).await
        {
            tracing::warn!(token = token.id, error = %err, "failed to record SCIM token use");
        }
        let user_agent = parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let credential = Credential { token, user: None, orgs: HashMap::new() };
        let ctx = Ctx { principal: Principal::Token(Arc::new(credential)), ip, user_agent };
        Ok(Self { base: base_url(state, &org.slug), org, ctx })
    }
}

/// Reads a JSON body, whatever its content type (`application/scim+json` or
/// `application/json`).
fn body(bytes: &Bytes) -> Result<Value, ScimError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| ScimError::invalid_syntax(format!("the body is not JSON: {e}")))?;
    if !value.is_object() {
        return Err(ScimError::invalid_syntax("the body is not a JSON object"));
    }
    Ok(value)
}

/// Requires `schema` among a resource body's `schemas`.
fn require_schema(body: &Value, schema: &str) -> Result<(), ScimError> {
    let schemas = body.get("schemas").and_then(Value::as_array);
    if schemas.is_some_and(|s| s.iter().any(|s| s.as_str().is_some_and(|s| s.eq_ignore_ascii_case(schema)))) {
        Ok(())
    } else {
        Err(ScimError::invalid_syntax(format!("schemas must include {schema}")))
    }
}

/// Query parameters of list requests (RFC 7644 section 3.4.2).
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListParams {
    filter: Option<String>,
    start_index: Option<String>,
    count: Option<String>,
    #[serde(flatten)]
    projection: Projection,
}

/// `attributes` and `excludedAttributes`, for any request returning resources.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Projection {
    attributes: Option<String>,
    excluded_attributes: Option<String>,
}

fn names(list: &Option<String>) -> Vec<String> {
    list.iter().flat_map(|l| l.split(',')).map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()).collect()
}

/// The top-level attribute a requested name stands for, and the
/// sub-attribute inside it it names, if any: `(name, givenName)` for
/// `name.givenName`, `(<extension urn>, department)` for one of an extension's attributes.
fn split(name: &str) -> (String, Option<String>) {
    let name = name.to_ascii_lowercase();
    let dotted = |rest: &str| match rest.split_once('.') {
        Some((top, sub)) => (top.to_owned(), Some(sub.to_owned())),
        None => (rest.to_owned(), None),
    };
    if name.starts_with("urn:") && schemas::extension(&name).is_none() {
        return match name.rsplit_once(':') {
            Some((urn, rest)) if schemas::is_core(urn) => dotted(rest),
            Some((urn, rest)) => (urn.to_owned(), Some(rest.split('.').next().unwrap_or_default().to_owned())),
            None => (name, None),
        };
    }
    if name.starts_with("urn:") { (name, None) } else { dotted(&name) }
}

impl Projection {
    /// Whether the response will carry `attr` (so it is worth loading).
    fn wants(&self, attr: &str) -> bool {
        let attr = attr.to_ascii_lowercase();
        let included: Vec<_> = names(&self.attributes).iter().map(|n| split(n)).collect();
        (included.is_empty() || included.iter().any(|(top, _)| *top == attr))
            && !names(&self.excluded_attributes).iter().map(|n| split(n)).any(|(top, sub)| top == attr && sub.is_none())
    }

    fn apply(&self, resource: &mut Value) {
        let Some(object) = resource.as_object_mut() else { return };
        let keep = |key: &str| matches!(key, "id" | "schemas");
        let included: Vec<_> = names(&self.attributes).iter().map(|n| split(n)).collect();
        if !included.is_empty() {
            object.retain(|key, value| {
                let key = key.to_ascii_lowercase();
                if keep(&key) || included.iter().any(|(top, sub)| *top == key && sub.is_none()) {
                    return true;
                }
                let subs: Vec<&String> =
                    included.iter().filter(|(top, _)| *top == key).filter_map(|(_, s)| s.as_ref()).collect();
                if let (false, Value::Object(inner)) = (subs.is_empty(), &mut *value) {
                    inner.retain(|k, _| subs.iter().any(|s| s.eq_ignore_ascii_case(k)));
                    return true;
                }
                false
            });
        }
        for (top, sub) in names(&self.excluded_attributes).iter().map(|n| split(n)) {
            match sub {
                None => object.retain(|key, _| keep(key) || !key.eq_ignore_ascii_case(&top)),
                Some(sub) => {
                    for (key, value) in object.iter_mut() {
                        if key.eq_ignore_ascii_case(&top)
                            && let Value::Object(inner) = value
                        {
                            inner.retain(|k, _| !k.eq_ignore_ascii_case(&sub));
                        }
                    }
                }
            }
        }
    }
}

impl ListParams {
    /// The parameters of a `POST /.search` body (RFC 7644 section 3.4.3).
    fn from_search(bytes: &Bytes) -> Result<Self, ScimError> {
        let body = body(bytes)?;
        require_schema(&body, "urn:ietf:params:scim:api:messages:2.0:SearchRequest")?;
        let text = |name: &str| match body.get(name) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::Array(items)) => Some(items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(",")),
            _ => None,
        };
        Ok(Self {
            filter: text("filter"),
            start_index: text("startIndex"),
            count: text("count"),
            projection: Projection { attributes: text("attributes"), excluded_attributes: text("excludedAttributes") },
        })
    }

    fn filter(&self) -> Result<Option<filter::Filter>, ScimError> {
        self.filter.as_deref().filter(|f| !f.trim().is_empty()).map(filter::Filter::parse).transpose()
    }

    /// Pages `resources` into a ListResponse.
    fn respond(&self, resources: Vec<Value>) -> Result<Scim, ScimError> {
        let number = |value: &Option<String>, default: i64| -> Result<i64, ScimError> {
            value.as_deref().map_or(Ok(default), |v| {
                v.trim().parse().map_err(|_| ScimError::invalid_value(format!("{v:?} is not an integer")))
            })
        };
        let start = number(&self.start_index, 1)?.max(1) as usize;
        let count = (number(&self.count, 100)?.max(0) as usize).min(schemas::MAX_RESULTS);
        let total = resources.len();
        let mut page: Vec<Value> = resources.into_iter().skip(start - 1).take(count).collect();
        for resource in &mut page {
            self.projection.apply(resource);
        }
        Ok(Scim(
            StatusCode::OK,
            json!({
                "schemas": [schemas::LIST_RESPONSE],
                "totalResults": total,
                "startIndex": start,
                "itemsPerPage": page.len(),
                "Resources": page,
            }),
        ))
    }
}

/// The `$ref` and meta location of a resource.
fn location(base: &str, kind: &str, id: &str) -> String {
    format!("{base}/{kind}/{id}")
}

/// A `member` or `groups` entry.
fn reference(base: &str, kind: &str, id: &str, display: &str) -> Value {
    json!({ "value": id, "display": display, "$ref": location(base, &format!("{kind}s"), id), "type": kind })
}

async fn service_provider_config(State(state): State<ApiState>, Path(org): Path<String>) -> Scim {
    Scim(StatusCode::OK, schemas::service_provider_config(&base_url(&state, &org)))
}

async fn resource_types(State(state): State<ApiState>, Path(org): Path<String>) -> Result<Scim, ScimError> {
    ListParams::default().respond(schemas::resource_types(&base_url(&state, &org)))
}

async fn resource_type(
    State(state): State<ApiState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Scim, ScimError> {
    schemas::resource_types(&base_url(&state, &org))
        .into_iter()
        .find(|t| t["id"] == id.as_str())
        .map(|t| Scim(StatusCode::OK, t))
        .ok_or_else(|| ScimError::not_found(format!("resource type {id} not found")))
}

async fn list_schemas(State(state): State<ApiState>, Path(org): Path<String>) -> Result<Scim, ScimError> {
    ListParams::default().respond(schemas::schemas(&base_url(&state, &org)))
}

async fn schema(State(state): State<ApiState>, Path((org, id)): Path<(String, String)>) -> Result<Scim, ScimError> {
    schemas::schemas(&base_url(&state, &org))
        .into_iter()
        .find(|s| s["id"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&id)))
        .map(|s| Scim(StatusCode::OK, s))
        .ok_or_else(|| ScimError::not_found(format!("schema {id} not found")))
}

/// `POST /.search`: users and groups together (RFC 7644 section 3.4.3).
async fn search(State(state): State<ApiState>, auth: ScimAuth, bytes: Bytes) -> Result<Scim, ScimError> {
    let params = ListParams::from_search(&bytes)?;
    let mut resources = users::resources(&state, &auth, &params).await?;
    resources.extend(groups::resources(&state, &auth, &params).await?);
    params.respond(resources)
}

async fn unknown() -> ScimError {
    ScimError::not_found("no such SCIM endpoint (Bulk and /Me are not supported)")
}
