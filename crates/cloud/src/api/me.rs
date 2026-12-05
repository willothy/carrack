use std::sync::Arc;

use axum::{Json, extract::State};
use serde_json::{Value, json};

use crate::{Cloud, accounts::Caller, db::db_err, error::ApiError};

/// `GET /v1/me`: the caller and the tenants they own.
pub async fn me(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Value>, ApiError> {
    let tenants: Vec<(String, String, Option<String>)> =
        sqlx::query_as("SELECT slug, display_name, server_url FROM tenants WHERE owner_id = $1 ORDER BY slug")
            .bind(&caller.user.id)
            .fetch_all(&cloud.db)
            .await
            .map_err(db_err)?;
    let user = &caller.user;
    Ok(Json(json!({
        "user": { "id": user.id, "email": user.email, "name": user.name, "picture": user.picture },
        "tenants": tenants.into_iter().map(|(slug, display_name, server_url)| json!({
            "slug": slug,
            "role": "owner",
            "display_name": display_name,
            "state": if server_url.is_some() { "active" } else { "pending" },
        })).collect::<Vec<_>>(),
    })))
}
