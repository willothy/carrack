//! Cargo's sparse registry protocol on Carrack's package model.
//!
//! Registry `<org>/<registry>` is served under `/cargo/<org>/<registry>/`: the
//! sparse index at `index/` and the web API cargo calls (publish, download,
//! yank, search, owners) at `api/v1/crates`. A crate is a package, and each
//! published version is a version whose digest is the `.crate` blob and whose
//! metadata is its index line. Cargo sends the token as the whole
//! `Authorization` header, which Carrack accepts as is.

mod download;
mod error;
mod index;
mod names;
mod owners;
mod publish;
mod registry;
mod search;
mod upstream;
mod yank;

use std::sync::Arc;

use axum::{
    Router,
    routing::{any, delete, get, put},
};
use carrack_core::{Carrack, format::Format, model::RegistryFormat};

pub use error::CargoError;

type Result<T, E = CargoError> = std::result::Result<T, E>;

pub struct Cargo;

impl Format for Cargo {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Cargo
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        let api = "/cargo/{org}/{registry}/api/v1/crates";
        Router::new()
            .route("/cargo/{org}/{registry}/index/config.json", get(index::config))
            .route("/cargo/{org}/{registry}/index/{*path}", get(index::file))
            .route(api, get(search::search))
            .route(&format!("{api}/new"), put(publish::publish))
            .route(&format!("{api}/{{name}}/{{version}}/download"), get(download::download))
            .route(&format!("{api}/{{name}}/{{version}}/yank"), delete(yank::yank))
            .route(&format!("{api}/{{name}}/{{version}}/unyank"), put(yank::unyank))
            .route(&format!("{api}/{{name}}/owners"), any(owners::owners))
            .with_state(carrack)
    }
}
