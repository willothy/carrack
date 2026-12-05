//! Yanking, unyanking, and deleting a release: every file of one version.
//! No Python client does these, so they are Carrack's own routes below the
//! registry, called with a token like the upload API.

use axum::{Json, body::Bytes, extract::Path};
use carrack_core::{auth::Action, model::Package};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    PypiError, Result,
    dist::{Dist, release_files},
    pep440,
    registry::Access,
};

#[derive(Deserialize)]
pub struct ReleasePath {
    project: String,
    version: String,
}

/// The largest yank request body, and the longest reason, in characters.
const MAX_YANK_BODY: usize = 4096;
const MAX_REASON: usize = 1000;

#[derive(Default, Deserialize)]
struct YankRequest {
    reason: Option<String>,
}

async fn files(
    access: &Access,
    path: &ReleasePath,
    action: Action,
) -> Result<(Package, Vec<(carrack_core::model::Version, Dist)>)> {
    let package = access.find_project(&path.project, action).await?;
    let release = pep440::Version::parse(&path.version)
        .ok_or_else(|| PypiError::invalid(format!("invalid version {:?}", path.version)))?;
    let files = release_files(access.carrack.meta.as_ref(), &package, &release).await?;
    if files.is_empty() {
        return Err(PypiError::not_found(format!("release {} of project {}", path.version, package.name)));
    }
    Ok((package, files))
}

/// `POST /projects/{project}/{version}/yank`, with an optional JSON body
/// `{"reason": "..."}` that clients show when they install it anyway.
pub async fn yank(access: Access, Path(path): Path<ReleasePath>, body: Bytes) -> Result<Json<Value>> {
    if body.len() > MAX_YANK_BODY {
        return Err(PypiError::invalid(format!("a yank request is at most {MAX_YANK_BODY} bytes")));
    }
    let request: YankRequest = match body.is_empty() {
        true => YankRequest::default(),
        false => serde_json::from_slice(&body)
            .map_err(|err| PypiError::invalid(format!("expected {{\"reason\": \"...\"}}: {err}")))?,
    };
    let reason = request.reason.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    if reason.as_ref().is_some_and(|r| r.chars().count() > MAX_REASON) {
        return Err(PypiError::invalid(format!("a yank reason is at most {MAX_REASON} characters")));
    }
    set_yanked(&access, &path, reason, true).await
}

pub async fn unyank(access: Access, Path(path): Path<ReleasePath>) -> Result<Json<Value>> {
    set_yanked(&access, &path, None, false).await
}

async fn set_yanked(access: &Access, path: &ReleasePath, reason: Option<String>, yanked: bool) -> Result<Json<Value>> {
    let (package, files) = files(access, path, Action::Write).await?;
    let meta = &access.carrack.meta;
    let mut filenames = Vec::new();
    for (version, mut dist) in files {
        if dist.yanked_reason != reason {
            dist.yanked_reason = reason.clone();
            let audit =
                access.audit("version.metadata", &package.name, &version.version, json!({ "yanked_reason": reason }));
            meta.set_version_metadata(&version.id, &json!(dist), &audit).await?;
        }
        if version.yanked != yanked {
            let action = if yanked { "version.yank" } else { "version.unyank" };
            let details = json!({ "version": dist.version, "reason": reason });
            meta.set_yanked(&version.id, yanked, &access.audit(action, &package.name, &version.version, details))
                .await?;
        }
        filenames.push(version.version);
    }
    Ok(Json(json!({ "project": package.name, "version": path.version, "yanked": yanked, "files": filenames })))
}

/// `DELETE /projects/{project}/{version}`: deletes every file of the
/// release. Their names can never be uploaded again.
pub async fn delete(access: Access, Path(path): Path<ReleasePath>) -> Result<Json<Value>> {
    let (package, files) = files(&access, &path, Action::Delete).await?;
    let mut filenames = Vec::new();
    for (version, dist) in files.into_iter().rev() {
        let audit = access.audit("version.delete", &package.name, &version.version, json!({ "version": dist.version }));
        access.carrack.meta.delete_version(&version.id, &audit).await?;
        filenames.push(version.version);
    }
    Ok(Json(json!({ "project": package.name, "version": path.version, "deleted": filenames })))
}
