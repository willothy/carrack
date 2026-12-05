//! Publishing: `PUT <module>/@v/<version>.zip` with a module zip. Go has no
//! publish command, so `carrack go publish` (or curl) sends the zip the go
//! command would download; `.info` and `.mod` are derived from it.

use axum::{
    Json,
    body::{Body, to_bytes},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use carrack_core::{
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, RegistryFormat, VersionRef},
};
use chrono::{SecondsFormat, Utc};
use serde_json::json;

use crate::{GoError, Result, access::Access, gomod, metadata::Metadata, modzip, version};

pub async fn publish(access: &Access, module: &str, number: &str, body: Body) -> Result<Response> {
    version::check(module, number).map_err(GoError::invalid)?;
    access.authorize(Some(module), Action::Write)?;
    let meta = &access.carrack.meta;
    let tombstones = meta.version_tombstones(&access.registry.id, module).await?;
    if let Some(deleted) = tombstones.iter().find(|t| t.version == number) {
        return Err(GoError::conflict(format!(
            "{module}@{number} was deleted on {}; a deleted version cannot be published again",
            deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
        )));
    }
    let _slot = access.carrack.uploads.try_acquire(RegistryFormat::Go).ok_or_else(GoError::uploads_busy)?;
    let zip = to_bytes(body, modzip::MAX_ZIP).await.map_err(|_| {
        GoError::new(StatusCode::PAYLOAD_TOO_LARGE, format!("module zips are limited to {} MiB", modzip::MAX_ZIP >> 20))
    })?;
    let (m, n, data) = (module.to_owned(), number.to_owned(), zip.clone());
    let checked = tokio::task::spawn_blocking(move || modzip::check(&m, &n, &data))
        .await
        .map_err(|err| GoError::from(carrack_core::Error::internal(format!("checking a module zip failed: {err}"))))?
        .map_err(|err| GoError::invalid(format!("{module}@{number}: {err}")))?;
    let go_mod = match &checked.go_mod {
        Some(go_mod) => {
            let declared = gomod::parse(&String::from_utf8_lossy(go_mod)).module;
            if declared.as_deref() != Some(module) {
                return Err(GoError::invalid(format!(
                    "{module}@{number}: go.mod declares module {}, not {module}",
                    declared.as_deref().map_or("nothing".to_owned(), |d| format!("{d:?}"))
                )));
            }
            if number.ends_with("+incompatible") {
                return Err(GoError::invalid(format!(
                    "{module}@{number}: +incompatible versions have no go.mod; this zip has one, so publish it as a \
                     module path ending in /v{}",
                    version::parse(number).map_or(2, |v| v.major)
                )));
            }
            Bytes::from(go_mod.clone())
        }
        // As proxy.golang.org does for modules without a go.mod.
        None => Bytes::from(format!("module {module}\n")),
    };

    let stored = access.version(module, number).await?;
    let digest = carrack_core::Digest::sha256(&zip);
    if let Some(stored) = &stored {
        if stored.digest.as_ref() != Some(&digest) {
            return Err(GoError::conflict(format!(
                "{module}@{number} already exists with different content; published versions cannot be replaced"
            )));
        }
        return Ok((StatusCode::OK, Json(response(module, number, &Metadata::of(stored)))).into_response());
    }

    let time = version::pseudo_time(number).unwrap_or_else(Utc::now);
    let info = json!({ "Version": number, "Time": time.to_rfc3339_opts(SecondsFormat::Secs, true) });
    let size = zip.len() as i64;
    let go_mod_size = go_mod.len() as i64;
    let digest = access.carrack.blobs.put_bytes(zip, Algorithm::Sha256).await?;
    let go_mod_digest = access.carrack.blobs.put_bytes(go_mod.clone(), Algorithm::Sha256).await?;
    for (digest, size, media_type) in
        [(&digest, size, "application/zip"), (&go_mod_digest, go_mod_size, "text/plain; charset=utf-8")]
    {
        let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type.to_owned()) };
        access.carrack.link_blob(&access.registry, module, &link).await?;
    }
    let metadata = Metadata::new(info, &go_mod, go_mod_digest.clone(), checked.hash.clone());
    let details = json!({ "size": size, "files": checked.files, "h1": checked.hash });
    let audit = access.audit("version.publish", module, number, details);
    let publish = Publish {
        registry_id: access.registry.id.clone(),
        package_name: module.to_owned(),
        version: number.to_owned(),
        digest: Some(digest.clone()),
        size,
        metadata: json!(metadata),
        refs: vec![
            VersionRef { kind: RefKind::Blob, digest },
            VersionRef { kind: RefKind::Blob, digest: go_mod_digest },
        ],
        tags: Vec::new(),
        created_by: access.ctx.actor_id(),
    };
    let published = meta.publish(&publish, &audit).await?;
    let status = if published.created { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(response(module, number, &Some(metadata)))).into_response())
}

/// The version's `.info` and the go.sum lines a consumer will record.
fn response(module: &str, number: &str, metadata: &Option<Metadata>) -> serde_json::Value {
    match metadata {
        Some(m) => json!({
            "info": m.info,
            "go.sum": [format!("{module} {number} {}", m.hash), format!("{module} {number}/go.mod {}", m.go_mod_hash)],
        }),
        None => json!({ "Version": number }),
    }
}
