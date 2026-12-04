use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use gantry_core::{Error, identity::Role, model::Org};
use serde::Deserialize;
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs", get(list).post(create)).route("/api/v1/orgs/{org}", get(show))
}

/// Instance administrators see every org; a server-wide session (cloud
/// mode) its user's orgs; other credentials the org they act in.
async fn list(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<Org>>, ApiError> {
    let credential = ctx.principal.credential().expect("authenticated");
    let meta = &state.gantry.meta;
    if credential.token.instance_admin {
        return Ok(Json(meta.list_orgs().await?));
    }
    if credential.is_server_wide() {
        let mut orgs = Vec::new();
        for org_id in credential.orgs.keys() {
            orgs.extend(meta.org_by_id(org_id).await?);
        }
        orgs.sort_by(|a, b| a.slug.cmp(&b.slug));
        return Ok(Json(orgs));
    }
    let org = match &credential.token.org_id {
        Some(id) if ctx.principal.is_member(id) => meta.org_by_id(id).await?,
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
    if ctx.principal.is_instance_admin() {
        let org = state.gantry.create_org(&ctx, &body.slug, body.name).await?;
        return Ok((StatusCode::CREATED, Json(org)));
    }
    // On the hosted server, anyone signed in through Gantry Cloud may create
    // an org, and administers it.
    let hosted = state.settings.cloud.as_ref().is_some_and(|cloud| cloud.is_primary());
    let creator = ctx.principal.credential().filter(|c| hosted && c.is_server_wide()).and_then(|c| c.user.as_ref());
    let Some(creator) = creator else {
        return Err(Error::forbidden("creating orgs needs an instance administrator token").into());
    };
    let user = creator.user.clone();
    let org = state.gantry.create_org(&ctx, &body.slug, body.name).await?;
    let details = json!({ "email": user.email, "role": Role::Admin, "source": "org.create" });
    let audit = ctx.audit(Some(&org.id), "member.add", &user.id, details);
    state.gantry.meta.set_membership(&org.id, &user.id, Role::Admin, &audit).await?;
    Ok((StatusCode::CREATED, Json(org)))
}

async fn show(State(state): State<ApiState>, Auth(ctx): Auth, Path(org): Path<String>) -> Result<Json<Org>, ApiError> {
    Ok(Json(member_org(&state, &ctx, &org, false).await?))
}
