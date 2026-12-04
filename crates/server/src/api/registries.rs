use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use chrono::Utc;
use gantry_core::{
    Error,
    auth::Action,
    model::{Registry, RegistryFormat, Visibility, new_id, validate_slug},
};
use serde::Deserialize;
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org, readable_registry};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/registries", get(list).post(create))
        .route("/api/v1/orgs/{org}/registries/{registry}", get(show).delete(delete))
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Registry>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let registries = state.gantry.meta.list_registries(&org.id).await?;
    Ok(Json(registries.into_iter().filter(|r| ctx.principal.can(r, None, Action::Read)).collect()))
}

#[derive(Deserialize)]
struct CreateRegistry {
    slug: String,
    format: RegistryFormat,
    #[serde(default)]
    visibility: Visibility,
    description: Option<String>,
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateRegistry>,
) -> Result<(StatusCode, Json<Registry>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    validate_slug("registry", &body.slug)?;
    if !state.formats.contains(&body.format) {
        return Err(Error::invalid(format!("this server does not serve {} registries yet", body.format)).into());
    }
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: body.slug,
        format: body.format,
        visibility: body.visibility,
        description: body.description,
        created_at: Utc::now(),
    };
    let audit = ctx.audit(
        Some(&org.id),
        "registry.create",
        format!("{}/{}", org.slug, registry.slug),
        json!({ "format": registry.format, "visibility": registry.visibility }),
    );
    state.gantry.meta.create_registry(&registry, &audit).await?;
    Ok((StatusCode::CREATED, Json(registry)))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<Json<Registry>, ApiError> {
    Ok(Json(readable_registry(&state, &ctx, &org, &registry).await?.1))
}

async fn delete(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry) = readable_registry(&state, &ctx, &org, &registry).await?;
    if !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("deleting a registry needs an org administrator token").into());
    }
    let audit = ctx.audit(Some(&org.id), "registry.delete", format!("{}/{}", org.slug, registry.slug), json!({}));
    state.gantry.meta.delete_registry(&registry.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
