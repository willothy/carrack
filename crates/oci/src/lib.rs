//! OCI Distribution v1.1 on Carrack's package model.
//!
//! A repository `<org>/<registry>/<name>` maps to package `<name>` in an
//! OCI registry; each manifest is a version keyed by its digest, tags are
//! tags, and layers are blobs linked to the package. Pushes authenticate
//! through the standard bearer-token handshake at `/v2/token` or with Basic
//! credentials carrying a Carrack token.

mod auth;
mod blobs;
pub mod contents;
mod error;
mod manifests;
mod names;
mod referrers;
mod signatures;
mod tags;
mod uploads;
mod upstream;

use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    extract::{FromRef, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use carrack_core::{
    Carrack, Ctx,
    audit::AuditRecord,
    auth::Action,
    format::{Format, MatchedRoute},
    model::{Package, RegistryFormat},
};
use serde_json::Value;

pub use error::OciError;
use names::{Reference, Route};
pub use signatures::Signatures;

use crate::auth::Repo;

const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

type Result<T, E = OciError> = std::result::Result<T, E>;

#[derive(Default)]
pub struct Oci {
    signatures: Arc<Signatures>,
}

impl Oci {
    /// The OCI format, checking signature policies with `signatures`.
    pub fn new(signatures: Arc<Signatures>) -> Self {
        Self { signatures }
    }
}

impl Format for Oci {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Oci
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        Router::new()
            .route("/v2/token", get(auth::token))
            .route("/v2/", any(auth::base))
            .route("/v2", any(auth::base))
            .route("/v2/{*path}", any(dispatch))
            .with_state(OciState { carrack, signatures: self.signatures.clone() })
    }
}

#[derive(Clone)]
struct OciState {
    carrack: Arc<Carrack>,
    signatures: Arc<Signatures>,
}

impl FromRef<OciState> for Arc<Carrack> {
    fn from_ref(state: &OciState) -> Self {
        state.carrack.clone()
    }
}

/// Adds the headers every `/v2` response carries, and the auth challenge on 401s.
fn finish(carrack: &Carrack, scope: Option<&str>, result: Result<Response>) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    response.headers_mut().insert("docker-distribution-api-version", HeaderValue::from_static("registry/2.0"));
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, auth::challenge(carrack, scope));
    }
    response
}

async fn dispatch(State(OciState { carrack, signatures }): State<OciState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().strip_prefix("/v2/").unwrap_or_default();
    let route = match names::route(path) {
        Ok(route) => route,
        Err(err) => return finish(&carrack, None, Err(err)),
    };
    let query: HashMap<String, String> =
        parts.uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()).unwrap_or_default();
    let template = route.template();
    let pushing = !matches!(parts.method, Method::GET | Method::HEAD);
    let scope = format!("repository:{}:{}", route.name(), if pushing { "pull,push" } else { "pull" });
    let result = async {
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let action = match (&parts.method, &route) {
            (&Method::GET | &Method::HEAD, _) => Action::Read,
            (&Method::DELETE, Route::Manifest(..) | Route::Blob(..)) => Action::Delete,
            _ => Action::Write,
        };
        let repo = auth::authorize(&carrack, &ctx, route.name(), action).await?;
        if let Some(upstream) = repo.registry.upstream.as_ref().filter(|_| action != Action::Read) {
            return Err(OciError::new(
                StatusCode::FORBIDDEN,
                "DENIED",
                format!(
                    "{} is a read-only pull-through cache of {}; push to a hosted registry",
                    repo.name.full, upstream.url
                ),
            ));
        }
        let _slot = match (&parts.method, &route) {
            (&Method::POST, Route::StartUpload(_)) | (&Method::PATCH | &Method::PUT, Route::Upload(..)) => {
                Some(carrack.uploads.try_acquire(RegistryFormat::Oci).ok_or_else(OciError::uploads_busy)?)
            }
            _ => None,
        };
        let h = Handler {
            carrack: &carrack,
            signatures: &signatures,
            ctx: &ctx,
            repo: &repo,
            headers: &parts.headers,
            query: &query,
        };
        match (&parts.method, route) {
            (&Method::GET, Route::Manifest(_, reference)) => h.get_manifest(reference, false).await,
            (&Method::HEAD, Route::Manifest(_, reference)) => h.get_manifest(reference, true).await,
            (&Method::PUT, Route::Manifest(_, reference)) => h.put_manifest(reference, body).await,
            (&Method::DELETE, Route::Manifest(_, reference)) => h.delete_manifest(reference).await,
            (&Method::GET, Route::Blob(_, digest)) => h.get_blob(&digest, false).await,
            (&Method::HEAD, Route::Blob(_, digest)) => h.get_blob(&digest, true).await,
            (&Method::DELETE, Route::Blob(_, digest)) => h.delete_blob(&digest).await,
            (&Method::POST, Route::StartUpload(_)) => h.start_upload(body).await,
            (&Method::GET, Route::Upload(_, id)) => h.upload_status(id).await,
            (&Method::PATCH, Route::Upload(_, id)) => h.patch_upload(id, body).await,
            (&Method::PUT, Route::Upload(_, id)) => h.finish_upload(id, body).await,
            (&Method::DELETE, Route::Upload(_, id)) => h.cancel_upload(id).await,
            (&Method::GET, Route::Tags(_)) => h.list_tags().await,
            (&Method::GET, Route::Referrers(_, digest)) => h.referrers(&digest).await,
            _ => Err(OciError::unsupported()),
        }
    }
    .await;
    let mut response = finish(&carrack, Some(&scope), result);
    response.extensions_mut().insert(MatchedRoute(template));
    response
}

/// An authorized request against one repository. Each route module adds its
/// handlers to this type.
struct Handler<'a> {
    carrack: &'a Arc<Carrack>,
    signatures: &'a Signatures,
    ctx: &'a Ctx,
    repo: &'a Repo<'a>,
    headers: &'a HeaderMap,
    query: &'a HashMap<String, String>,
}

impl Handler<'_> {
    fn location(&self, suffix: &str) -> HeaderValue {
        HeaderValue::from_str(&format!("/v2/{}{suffix}", self.repo.name.full)).expect("location is a valid header")
    }

    fn audit(&self, action: &str, suffix: &str, details: Value) -> AuditRecord {
        let target = format!("{}{suffix}", self.repo.name.full);
        self.ctx.audit(Some(&self.repo.registry.org_id), action, target, details)
    }

    async fn package(&self) -> Result<Option<Package>> {
        Ok(self.carrack.meta.package(&self.repo.registry.id, self.repo.name.package).await?)
    }
}
