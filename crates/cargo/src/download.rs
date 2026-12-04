use axum::{
    body::Body,
    extract::Path,
    http::{StatusCode, header},
    response::Response,
};
use gantry_core::auth::Action;

use crate::{
    CargoError, Result,
    registry::{Access, CrateVersion},
    upstream,
};

/// Serves the `.crate` file. Yanked versions stay downloadable so existing
/// lockfiles keep building.
pub async fn download(access: Access, Path(path): Path<CrateVersion>) -> Result<Response> {
    let (package, version) = match access.find_version(&path, Action::Read).await {
        Err(err) if err.status == StatusCode::NOT_FOUND && access.registry.upstream.is_some() => {
            return upstream::download(&access, &path.name, &path.version).await;
        }
        found => found?,
    };
    let digest = version
        .digest
        .ok_or_else(|| CargoError::not_found(format!("the .crate file of `{}@{}`", package.name, version.version)))?;
    let read = access.gantry.blobs.get(&digest, None).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(header::CONTENT_LENGTH, read.size)
        .body(Body::from_stream(read.stream))
        .expect("valid response"))
}
