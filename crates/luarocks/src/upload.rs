//! Uploads, from the luarocks.org API or a plain `PUT` of a file.

use axum::{
    body::{Body, to_bytes},
    http::StatusCode,
};
use bytes::Bytes;
use carrack_core::{
    Digest,
    auth::Action,
    limits::{UploadSlot, cpu_bound},
    model::{RegistryFormat, Version},
};
use serde_json::Value;

use crate::{
    LuaRocksError, Result,
    lua::MAX_SOURCE,
    names::{File, RockFile},
    publish::{self, MAX_ROCK, MAX_SIGNATURE, Writer},
    registry::Access,
    rock,
    rockspec::Rockspec,
};

fn writer<'a>(
    access: &'a Access,
    audit: &'a (dyn Fn(&RockFile, Value) -> carrack_core::audit::AuditRecord + Send + Sync),
) -> Writer<'a> {
    Writer { audit, created_by: access.ctx.actor_id() }
}

async fn refresh(access: &Access) {
    let manifests = &access.server.manifests;
    if let Err(err) = manifests.refresh(access.carrack(), &access.org, &access.registry).await {
        tracing::warn!(registry = %access.registry.id, error = %err.message, "could not update the LuaRocks manifest");
    }
}

/// One of the server's upload slots (`CARRACK_UPLOAD_CONCURRENCY`), taken
/// before an upload's body is read.
pub fn slot(access: &Access) -> Result<UploadSlot> {
    access.carrack().uploads.try_acquire(RegistryFormat::LuaRocks).ok_or_else(LuaRocksError::uploads_busy)
}

/// Publishes a rockspec as a new version (or finds the same one).
pub async fn rockspec(access: &Access, text: Bytes, spec: &Rockspec) -> Result<Version> {
    access.authorize(Some(&spec.name()), Action::Write)?;
    let audit = |file: &RockFile, details: Value| access.audit("version.publish", file, details);
    let (version, _) =
        publish::rockspec(access.carrack(), &access.registry, text, spec, &writer(access, &audit)).await?;
    refresh(access).await;
    Ok(version)
}

/// Adds a rock to its version, publishing the rockspec packed in it first
/// when the version does not exist yet. A rock for a published version must
/// hold that version's rockspec, byte for byte.
pub async fn rock(access: &Access, file: &RockFile, content: Bytes) -> Result<bool> {
    access.authorize(Some(&file.name), Action::Write)?;
    let (rock, name, number) = (content.clone(), file.name.clone(), file.version.clone());
    let (text, spec) =
        cpu_bound(move || rock::rockspec(&rock, &name, &number)).await?.map_err(LuaRocksError::invalid)?;
    let version = match access.version(&file.name, &file.version).await? {
        Some((_, version)) if version.digest != Some(Digest::sha256(&text)) => {
            return Err(LuaRocksError::conflict(format!(
                "{} holds a different rockspec than the published {} {}; build the rock from that rockspec",
                file.file_name(),
                file.name,
                file.version
            )));
        }
        Some((_, version)) => version,
        None => rockspec(access, text, &spec).await?,
    };
    let audit = |file: &RockFile, details: Value| access.audit("version.publish", file, details);
    let added =
        publish::add_file(access.carrack(), &access.registry, &version, file, content, &writer(access, &audit)).await?;
    refresh(access).await;
    Ok(added)
}

/// Adds the signature of a file the version has.
pub async fn signature(access: &Access, file: &RockFile, content: Bytes) -> Result<bool> {
    access.authorize(Some(&file.name), Action::Write)?;
    let signed = file.key.trim_end_matches(".asc");
    let version = access
        .version(&file.name, &file.version)
        .await?
        .map(|(_, v)| v)
        .filter(|v| publish::VersionMeta::of(v).is_some_and(|m| m.files.contains_key(signed)))
        .ok_or_else(|| {
            LuaRocksError::not_found(format!(
                "{}, which this signs,",
                crate::names::file_name(&file.name, &file.version, signed)
            ))
        })?;
    let audit = |file: &RockFile, details: Value| access.audit("version.publish", file, details);
    publish::add_file(access.carrack(), &access.registry, &version, file, content, &writer(access, &audit)).await
}

/// `PUT <registry>/<file>`: a rockspec, a rock, or a signature.
pub async fn put(access: &Access, file: File, body: Body) -> Result<StatusCode> {
    let File::Rock(file) = file else {
        return Err(LuaRocksError::new(StatusCode::METHOD_NOT_ALLOWED, "manifests are generated from uploads"));
    };
    access.authorize(Some(&file.name), Action::Write)?;
    let _slot = slot(access)?;
    let limit = match file.key.as_str() {
        "rockspec" => MAX_SOURCE,
        key if key.ends_with(".asc") => MAX_SIGNATURE,
        _ => MAX_ROCK,
    };
    let content = to_bytes(body, limit).await.map_err(|_| {
        LuaRocksError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("{} is larger than {} KiB", file.file_name(), limit >> 10),
        )
    })?;
    let created = if file.key == "rockspec" {
        let source = content.clone();
        let spec = cpu_bound(move || Rockspec::parse(&source)).await?.map_err(LuaRocksError::invalid)?;
        if spec.name() != file.name || spec.version() != file.version {
            return Err(LuaRocksError::invalid(format!(
                "the rockspec is for {} {}, not {} {}",
                spec.name(),
                spec.version(),
                file.name,
                file.version
            )));
        }
        let existed = access.version(&file.name, &file.version).await?.is_some();
        rockspec(access, content, &spec).await?;
        !existed
    } else if file.is_signature() {
        signature(access, &file, content).await?
    } else {
        rock(access, &file, content).await?
    };
    Ok(if created { StatusCode::CREATED } else { StatusCode::OK })
}
