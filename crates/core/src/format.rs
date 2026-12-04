use std::sync::Arc;

use crate::{Gantry, model::RegistryFormat};

/// A registry protocol. Each format owns its wire protocol and maps it onto
/// the shared package model; storage, auth, and audit come from [`Gantry`].
pub trait Format: Send + Sync + 'static {
    fn format(&self) -> RegistryFormat;
    fn router(&self, gantry: Arc<Gantry>) -> axum::Router;
}
