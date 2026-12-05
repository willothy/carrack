//! The caller's cloud API tokens.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use carrack_core::Error;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;

use crate::{Cloud, accounts::Caller, audit, db::db_err, error::ApiError};

#[derive(Serialize, sqlx::FromRow)]
pub struct TokenView {
    id: String,
    client_id: Option<String>,
    scope: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

/// Unrevoked, unexpired tokens, newest first.
pub async fn list(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Vec<TokenView>>, ApiError> {
    let tokens = sqlx::query_as(
        "SELECT id, client_id, scope, created_at, expires_at, last_used_at FROM api_tokens \
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC",
    )
    .bind(&caller.user.id)
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(Json(tokens))
}

pub async fn revoke(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let revoked =
        sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
            .bind(&id)
            .bind(&caller.user.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
    if revoked == 0 {
        return Err(Error::not_found(format!("token {id}")).into());
    }
    audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "token.revoke", &id, json!({}))).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}
