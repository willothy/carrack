//! The SCIM endpoint IdPs use for orgs on cloud-mode servers:
//! `/scim/v2/{client}/{org}/…`, where `client` is the server's OIDC client id.
//! Each request is relayed unchanged to `{server}/scim/v2/{org}/…`, which checks
//! the org's SCIM token and applies the change, so a deactivation takes
//! effect on the server before the IdP gets its answer. Authorization (who
//! is a member, which teams they are in) stays on the server; the cloud keeps
//! no SCIM state and creates no accounts. A person a SCIM client provisions
//! gets a cloud account the usual way, at their own first sign-in, which
//! claims the pending user on the server (docs/architecture.md, "SCIM").
//!
//! Tenant servers are reached through the outbound policy, as the
//! registration callback is.

use std::{sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use serde_json::json;

use crate::{Cloud, db::db_err};

/// The longest the cloud waits for a server's answer.
const TIMEOUT: Duration = Duration::from_secs(30);

pub fn router() -> axum::Router<Arc<Cloud>> {
    axum::Router::new()
        .route("/scim/v2/{client}/{org}", any(relay_root))
        .route("/scim/v2/{client}/{org}/{*rest}", any(relay))
}

/// An error in SCIM's shape, for failures before the server answers.
fn error(status: StatusCode, detail: &str) -> Response {
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
        "status": status.as_u16().to_string(),
        "detail": detail,
    });
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    response
}

/// The registered server behind a client id: the hosted server, or a linked
/// tenant's.
async fn server_url(cloud: &Cloud, client: &str) -> Result<Option<String>, carrack_core::Error> {
    if let Some(primary) = cloud.config.primary_server.as_ref().filter(|p| p.client_id == client) {
        return Ok(Some(primary.api_url.as_str().trim_end_matches('/').to_owned()));
    }
    let url: Option<Option<String>> = sqlx::query_scalar(
        "SELECT t.server_url FROM oauth_clients c JOIN tenants t ON t.id = c.tenant_id \
         WHERE c.id = $1 AND c.kind = 'tenant'",
    )
    .bind(client)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(url.flatten().map(|u| u.trim_end_matches('/').to_owned()))
}

async fn relay_root(
    State(cloud): State<Arc<Cloud>>,
    Path((client, org)): Path<(String, String)>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward(&cloud, &client, &org, "", method, query, &headers, body).await
}

async fn relay(
    State(cloud): State<Arc<Cloud>>,
    Path((client, org, rest)): Path<(String, String, String)>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward(&cloud, &client, &org, &rest, method, query, &headers, body).await
}

#[allow(clippy::too_many_arguments)]
async fn forward(
    cloud: &Cloud,
    client: &str,
    org: &str,
    rest: &str,
    method: Method,
    query: Option<String>,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    let base = match server_url(cloud, client).await {
        Ok(Some(base)) => base,
        Ok(None) => return error(StatusCode::NOT_FOUND, "no registered server has this SCIM endpoint"),
        Err(err) => {
            tracing::error!(error = %err, "looking up a SCIM relay target failed");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let segment = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20");
    let path: Vec<String> = rest.split('/').filter(|s| !s.is_empty()).map(segment).collect();
    let mut url = format!("{base}/scim/v2/{}", segment(org));
    if !path.is_empty() {
        url.push('/');
        url.push_str(&path.join("/"));
    }
    if let Some(query) = query {
        url.push('?');
        url.push_str(&query);
    }
    let request = match cloud.http.request(method, &url) {
        Ok(request) => request,
        Err(refused) => {
            tracing::warn!(client, reason = %refused, "refused to relay SCIM");
            return error(StatusCode::BAD_GATEWAY, "the server's address is not one the cloud may reach");
        }
    };
    let mut request = request.timeout(TIMEOUT).body(body);
    for name in [header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT, header::USER_AGENT] {
        if let Some(value) = headers.get(&name) {
            request = request.header(name, value.clone());
        }
    }
    let answer = match request.send().await {
        Ok(answer) => answer,
        Err(err) => {
            tracing::warn!(client, error = carrack_outbound::describe(err), "relaying SCIM failed");
            return error(StatusCode::BAD_GATEWAY, "the server did not answer");
        }
    };
    let status = answer.status();
    let mut kept = HeaderMap::new();
    for name in [header::CONTENT_TYPE, header::LOCATION, header::WWW_AUTHENTICATE, header::ETAG] {
        if let Some(value) = answer.headers().get(&name) {
            kept.insert(name, value.clone());
        }
    }
    match answer.bytes().await {
        Ok(bytes) => (status, kept, bytes).into_response(),
        Err(err) => {
            tracing::warn!(client, error = carrack_outbound::describe(err), "reading a relayed SCIM answer failed");
            error(StatusCode::BAD_GATEWAY, "the server's answer was cut off")
        }
    }
}
