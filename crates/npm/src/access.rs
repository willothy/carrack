//! `npm owner`, `npm access`, and `npm star`. Who may read, publish, or
//! unpublish a package is decided by Gantry grants and a registry's
//! visibility, not by per-package owners and collaborators, and there are no
//! stars; these commands get errors that say so, except `npm access get
//! status`, which the registry's visibility answers.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use gantry_core::model::Visibility;
use serde_json::json;

use crate::{Handler, NpmError, Result};

fn grants(handler: &Handler<'_>) -> String {
    format!("{}/api/v1/orgs/{}/tokens", handler.gantry.config.public_url.as_str().trim_end_matches('/'), handler.org)
}

pub fn owners(handler: &Handler<'_>) -> NpmError {
    NpmError::new(
        StatusCode::NOT_IMPLEMENTED,
        format!(
            "Gantry does not track npm package owners: publish rights come from Gantry token grants, managed at {}",
            grants(handler)
        ),
    )
}

pub fn access(handler: &Handler<'_>) -> NpmError {
    NpmError::new(
        StatusCode::NOT_IMPLEMENTED,
        format!(
            "Gantry does not manage npm access, teams, or collaborators: access comes from Gantry token grants, \
             managed at {}, and the registry's visibility",
            grants(handler)
        ),
    )
}

pub fn stars() -> NpmError {
    NpmError::new(StatusCode::NOT_IMPLEMENTED, "Gantry does not support stars")
}

impl Handler<'_> {
    /// Packages are as visible as their registry.
    pub(crate) async fn visibility(&self, name: &str) -> Result<Response> {
        self.package(name).await?;
        Ok(Json(json!({ "public": self.registry.visibility == Visibility::Public })).into_response())
    }
}
