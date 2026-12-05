//! The Go module proxy protocol (`GOPROXY`) on Carrack's package model.
//!
//! Registry `<org>/<registry>` is served at `/go/<org>/<registry>/`, which
//! is what goes in `GOPROXY`. A module is a package and each version a
//! version whose digest is the module zip and whose metadata holds the
//! `.info` document, the go.mod blob, and the go.sum hashes. Go has no
//! publish command: `PUT <module>/@v/<version>.zip` takes a module zip,
//! which is checked by the module zip rules before `.info` and `.mod` are
//! derived from it. The go command sends credentials from `.netrc` or
//! `GOAUTH` as Basic auth, where the token is the password.

mod access;
mod checksum;
mod download;
mod error;
pub mod gomod;
mod list;
mod metadata;
pub mod modzip;
pub mod path;
mod publish;
pub mod sumdb;
mod upstream;
pub mod version;
pub mod zip;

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

pub use checksum::SumDb;
use download::File;
pub use error::GoError;

type Result<T, E = GoError> = std::result::Result<T, E>;

/// How pull-through caches verify what they fetch.
#[derive(Clone, Debug, Default)]
pub struct GoConfig {
    /// The checksum database go.mod files and zips are checked against, and
    /// that caches pass through at `sumdb/<name>/`; `None` checks nothing.
    pub sumdb: Option<SumDb>,
    /// Module path prefixes the database does not know (GONOSUMDB syntax).
    pub nosumdb: Vec<String>,
}

pub struct Go {
    config: Arc<GoConfig>,
}

impl Go {
    pub fn new(config: GoConfig) -> Self {
        Self { config: Arc::new(config) }
    }
}

impl Format for Go {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Go
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        Router::new().route("/go/{org}/{registry}/{*path}", any(dispatch)).with_state((carrack, self.config.clone()))
    }
}

/// What a path below a registry asks for.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    SumDb { name: String, rest: String },
    List(String),
    Latest(String),
    File(String, String, File),
}

impl Route {
    /// Parses `<module>/@v/list`, `<module>/@v/<version>.<info|mod|zip>`,
    /// `<module>/@latest`, and `sumdb/<name>/<rest>`, decoding the
    /// case-encoded module path and version.
    fn parse(path: &str) -> Result<Self> {
        let not_found = |message: String| GoError::not_found(format!("not found: {message}"));
        if let Some(rest) = path.strip_prefix("sumdb/") {
            let (name, rest) = rest.split_once('/').unwrap_or((rest, ""));
            return Ok(Self::SumDb { name: name.to_owned(), rest: rest.to_owned() });
        }
        if let Some(module) = path.strip_suffix("/@latest") {
            return Ok(Self::Latest(path::unescape_module(module).map_err(|e| not_found(e.0))?));
        }
        let (module, rest) = path.split_once("/@v/").ok_or_else(|| not_found(format!("unknown endpoint {path:?}")))?;
        let module = path::unescape_module(module).map_err(|e| not_found(e.0))?;
        if rest == "list" {
            return Ok(Self::List(module));
        }
        let (version, file) = match rest.rsplit_once('.') {
            Some((version, "info")) => (version, File::Info),
            Some((version, "mod")) => (version, File::Mod),
            Some((version, "zip")) => (version, File::Zip),
            _ => return Err(not_found(format!("unknown endpoint {path:?}"))),
        };
        let version = path::unescape_version(version).map_err(|e| not_found(e.0))?;
        Ok(Self::File(module, version, file))
    }

    fn template(&self) -> &'static str {
        match self {
            Self::SumDb { .. } => "/go/{org}/{registry}/sumdb/{name}/{*path}",
            Self::List(_) => "/go/{org}/{registry}/{module}/@v/list",
            Self::Latest(_) => "/go/{org}/{registry}/{module}/@latest",
            Self::File(_, _, File::Info) => "/go/{org}/{registry}/{module}/@v/{version}.info",
            Self::File(_, _, File::Mod) => "/go/{org}/{registry}/{module}/@v/{version}.mod",
            Self::File(_, _, File::Zip) => "/go/{org}/{registry}/{module}/@v/{version}.zip",
        }
    }
}

async fn dispatch(State((carrack, config)): State<(Arc<Carrack>, Arc<GoConfig>)>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let mut segments = parts.uri.path().strip_prefix("/go/").unwrap_or_default().splitn(3, '/');
    let (org, registry, rest) =
        (segments.next().unwrap_or_default(), segments.next().unwrap_or_default(), segments.next().unwrap_or_default());
    let route = Route::parse(rest).map_err(|err| match parts.method {
        Method::PUT => GoError::invalid(err.message.trim_start_matches("not found: ").to_owned()),
        _ => err,
    });
    let template = route.as_ref().ok().map(Route::template);
    let result = async {
        let route = route?;
        // Hosted registries answer without looking anything up, so a go
        // client without credentials for them still finds the database.
        if let Route::SumDb { name, rest } = &route
            && rest == "supported"
            && carrack.resolve(org, registry).await.map_or(true, |(_, r)| r.upstream.is_none())
        {
            return Err(GoError::not_found(format!(
                "not found: this registry does not proxy checksum database {name}"
            )));
        }
        let access = access::Access::new(&carrack, &config, &parts, org, registry).await?;
        match (&parts.method, route) {
            (&Method::GET | &Method::HEAD, Route::SumDb { name, rest }) => checksum::proxy(&access, &name, &rest).await,
            (&Method::GET | &Method::HEAD, Route::List(module)) => list::list(&access, &module).await,
            (&Method::GET | &Method::HEAD, Route::Latest(module)) => list::latest_info(&access, &module).await,
            (&Method::GET | &Method::HEAD, Route::File(module, version, file)) => {
                download::get(&access, &module, &version, file).await
            }
            (&Method::PUT, Route::File(module, version, File::Zip)) => {
                publish::publish(&access, &module, &version, body).await
            }
            _ => Err(GoError::new(StatusCode::METHOD_NOT_ALLOWED, "unsupported method for this endpoint")),
        }
    }
    .await;
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    if let Some(template) = template {
        response.extensions_mut().insert(MatchedRoute(template));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(Route::parse("github.com/!azure/x/@v/list").unwrap(), Route::List("github.com/Azure/x".into()));
        assert_eq!(Route::parse("example.com/m/@latest").unwrap(), Route::Latest("example.com/m".into()));
        assert_eq!(
            Route::parse("example.com/m/v2/@v/v2.0.0-!r!c1.info").unwrap(),
            Route::File("example.com/m/v2".into(), "v2.0.0-RC1".into(), File::Info)
        );
        assert_eq!(
            Route::parse("example.com/m/@v/v1.0.0+incompatible.zip").unwrap(),
            Route::File("example.com/m".into(), "v1.0.0+incompatible".into(), File::Zip)
        );
        assert_eq!(
            Route::parse("sumdb/sum.golang.org/lookup/rsc.io/quote@v1.5.2").unwrap(),
            Route::SumDb { name: "sum.golang.org".into(), rest: "lookup/rsc.io/quote@v1.5.2".into() }
        );
        for bad in ["example.com/m/@v/v1.0.0.tar", "example.com/m", "Example.com/m/@v/list", "example/m/@v/list"] {
            assert_eq!(Route::parse(bad).unwrap_err().status, StatusCode::NOT_FOUND, "{bad}");
        }
    }
}
