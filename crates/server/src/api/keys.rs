//! Rotating the encryption keyring on a running server.

use axum::{Json, Router, extract::State, routing::post};
use carrack_core::Error;

use super::{ApiState, auth::Auth, error::ApiError};
use crate::keys::{self, Rotation};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/keys/rotate", post(rotate))
}

/// Re-encrypts every stored secret under the active key (instance
/// administrators).
async fn rotate(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Rotation>, ApiError> {
    if !ctx.principal.is_instance_admin() {
        return Err(Error::forbidden("rotating keys needs an instance administrator token").into());
    }
    let key =
        state.settings.encryption_key.as_ref().ok_or_else(|| Error::invalid("no encryption keyring is configured"))?;
    Ok(Json(keys::rotate(state.carrack.meta.as_ref(), key, &ctx.principal.actor()).await?))
}
