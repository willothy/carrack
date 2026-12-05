//! The Python package index protocols on Carrack's package model.
//!
//! Registry `<org>/<registry>` is served under `/pypi/<org>/<registry>/`: the
//! Simple Repository API at `simple/` (PEP 503 HTML and PEP 691 JSON), files
//! at `files/`, and the legacy upload API at `legacy/`. A project is a
//! package named by its PEP 503 normalized name, and each uploaded file is a
//! version keyed by its filename, whose digest is the file and whose metadata
//! names the release it belongs to (see [`dist::Dist`]). Clients send HTTP
//! basic auth with the username `__token__` and a Carrack token, or a bearer
//! token.

mod dist;
mod error;
mod files;
mod names;
mod pep440;
mod provenance;
mod registry;
mod release;
mod simple;
mod upload;
mod upstream;
mod wheel;

use std::sync::Arc;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, post},
};
use carrack_core::{Carrack, format::Format, model::RegistryFormat};

pub use error::PypiError;

type Result<T, E = PypiError> = std::result::Result<T, E>;

pub struct Pypi;

impl Format for Pypi {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Pypi
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        let base = "/pypi/{org}/{registry}";
        let upload = post(upload::upload).layer(DefaultBodyLimit::disable());
        Router::new()
            .route(&format!("{base}/simple"), get(simple::index_slash))
            .route(&format!("{base}/simple/"), get(simple::index))
            .route(&format!("{base}/simple/{{project}}"), get(simple::project_slash))
            .route(&format!("{base}/simple/{{project}}/"), get(simple::project))
            .route(&format!("{base}/files/{{project}}/{{filename}}"), get(files::download))
            .route(&format!("{base}/legacy"), upload.clone())
            .route(&format!("{base}/legacy/"), upload)
            .route(&format!("{base}/projects/{{project}}/{{version}}"), delete(release::delete))
            .route(&format!("{base}/projects/{{project}}/{{version}}/yank"), post(release::yank))
            .route(&format!("{base}/projects/{{project}}/{{version}}/unyank"), post(release::unyank))
            .with_state(carrack)
    }
}
