use std::sync::Arc;

use crate::{Carrack, model::RegistryFormat};

/// A registry protocol. Each format owns its wire protocol and maps it onto
/// the shared package model; storage, auth, and audit come from [`Carrack`].
pub trait Format: Send + Sync + 'static {
    fn format(&self) -> RegistryFormat;
    fn router(&self, carrack: Arc<Carrack>) -> axum::Router;
}

/// The route a format matched below a catch-all path, set as a response
/// extension so metrics and traces name the route rather than the path:
/// `/v2/{name}/manifests/{reference}`.
#[derive(Clone, Copy, Debug)]
pub struct MatchedRoute(pub &'static str);
