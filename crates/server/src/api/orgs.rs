use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use gantry_core::{Error, model::Org};
use serde::Deserialize;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs", get(list).post(create)).route("/api/v1/orgs/{org}", get(show))
}

async fn list(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<Org>>, ApiError> {
    let token = ctx.principal.token().expect("authenticated");
    if token.instance_admin {
        return Ok(Json(state.gantry.meta.list_orgs().await?));
    }
    let org = match &token.org_id {
        Some(id) if ctx.principal.is_member(id) => state.gantry.meta.org_by_id(id).await?,
        _ => None,
    };
    Ok(Json(org.into_iter().collect()))
}

#[derive(Deserialize)]
struct CreateOrg {
    slug: String,
    name: Option<String>,
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Json(body): Json<CreateOrg>,
) -> Result<(StatusCode, Json<Org>), ApiError> {
    if !ctx.principal.is_instance_admin() {
        return Err(Error::forbidden("creating orgs needs an instance administrator token").into());
    }
    let org = state.gantry.create_org(&ctx, &body.slug, body.name).await?;
    Ok((StatusCode::CREATED, Json(org)))
}

async fn show(State(state): State<ApiState>, Auth(ctx): Auth, Path(org): Path<String>) -> Result<Json<Org>, ApiError> {
    Ok(Json(member_org(&state, &ctx, &org, false).await?))
}
