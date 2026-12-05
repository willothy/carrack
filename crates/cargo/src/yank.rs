use axum::{Json, extract::Path};
use carrack_core::auth::Action;
use serde_json::{Value, json};

use crate::{
    Result,
    registry::{Access, CrateVersion},
};

pub async fn yank(access: Access, Path(path): Path<CrateVersion>) -> Result<Json<Value>> {
    set_yanked(access, path, true).await
}

pub async fn unyank(access: Access, Path(path): Path<CrateVersion>) -> Result<Json<Value>> {
    set_yanked(access, path, false).await
}

async fn set_yanked(access: Access, path: CrateVersion, yanked: bool) -> Result<Json<Value>> {
    let (package, version) = access.find_version(&path, Action::Write).await?;
    let action = if yanked { "version.yank" } else { "version.unyank" };
    let audit = access.audit(action, &package.name, &version.version, json!({}));
    access.carrack.meta.set_yanked(&version.id, yanked, &audit).await?;
    Ok(Json(json!({ "ok": true })))
}
