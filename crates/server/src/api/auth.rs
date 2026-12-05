use axum::{extract::FromRequestParts, http::request::Parts};
use carrack_core::{Ctx, Error};

use super::{ApiState, error::ApiError};

/// An authenticated caller. Anonymous callers are rejected: the management
/// API never serves public content without credentials.
pub(crate) struct Auth(pub Ctx);

impl FromRequestParts<ApiState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &ApiState) -> Result<Self, Self::Rejection> {
        let ctx = state.carrack.context(&parts.headers, &parts.extensions).await?;
        if ctx.principal.token().is_none() {
            return Err(Error::Unauthenticated.into());
        }
        Ok(Self(ctx))
    }
}
