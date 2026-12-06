//! The Maven 2 repository layout on Carrack's package model, for Maven,
//! Gradle, sbt, and coursier.
//!
//! Registry `<org>/<registry>` is served at `/maven/<org>/<registry>/`. A
//! package is `groupId:artifactId`, and a version is a release (`1.0`), one
//! timestamped build of a snapshot (`1.0-20261205.123456-1`, tagged with its
//! snapshot `1.0-SNAPSHOT` while it is the newest), or a non-unique
//! snapshot (`1.0-SNAPSHOT`, as sbt deploys them). Each `PUT` stores one
//! file as a blob referenced by its version, whose metadata lists the files
//! with their checksums; `maven-metadata.xml` and checksum files are
//! generated on read. Releases are immutable and deleted releases leave
//! tombstones; snapshot files may be replaced.

mod access;
mod deploy;
mod download;
mod error;
mod files;
mod listing;
mod metadata;
mod path;
mod record;
mod upstream;
mod version;

use std::sync::Arc;

use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use carrack_core::{
    Carrack,
    format::{Format, MatchedRoute},
    model::RegistryFormat,
};

pub use error::MavenError;
pub use version::MavenVersion;

use crate::{access::Access, path::Route};

type Result<T, E = MavenError> = std::result::Result<T, E>;

pub struct Maven;

impl Format for Maven {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Maven
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        Router::new()
            .route("/maven/{org}/{registry}", any(dispatch))
            .route("/maven/{org}/{registry}/", any(dispatch))
            .route("/maven/{org}/{registry}/{*path}", any(dispatch))
            .with_state(carrack)
    }
}

async fn dispatch(State(carrack): State<Arc<Carrack>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let mut path = parts.uri.path().strip_prefix("/maven/").unwrap_or_default().splitn(3, '/');
    let (org, registry, rest) =
        (path.next().unwrap_or_default(), path.next().unwrap_or_default(), path.next().unwrap_or_default());
    let route = path::route(rest);
    let template = route.as_ref().ok().map(Route::template);
    let result = async {
        let route = route?;
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let access = Access::resolve(carrack.clone(), ctx, org, registry).await?;
        match (&parts.method, route) {
            (&Method::GET | &Method::HEAD, Route::Listing(segments)) => listing::list(&access, &segments).await,
            (&Method::GET | &Method::HEAD, Route::File(target, checksum)) => {
                download::get(&access, target, checksum).await
            }
            (&Method::PUT, Route::File(target, checksum)) => {
                deploy::put(&access, target, checksum, &parts.headers, body).await
            }
            _ => Err(MavenError::new(StatusCode::METHOD_NOT_ALLOWED, "unsupported method for this path")),
        }
    }
    .await;
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    if let Some(template) = template {
        response.extensions_mut().insert(MatchedRoute(template));
    }
    response
}
