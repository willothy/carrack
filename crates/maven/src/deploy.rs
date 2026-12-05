//! `mvn deploy`, `gradle publish`, and sbt: one `PUT` per file, with
//! checksum files after each and the client's own `maven-metadata.xml`,
//! which Carrack ignores in favor of the metadata it generates.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use carrack_core::{
    Digest, Error,
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, RegistryFormat, is_maven_snapshot},
};
use futures::StreamExt;

use crate::{
    MavenError, Result,
    access::Access,
    files::{FileName, Files, Hashes, content_type, parse_checksum},
    path::{Checksum, Coordinates, Target},
    record::{NewFile, Recorded, record},
};

/// Checksum files and client metadata are small; more is not one of them.
const SMALL_FILE: usize = 64 * 1024;

pub async fn put(
    access: &Access,
    target: Target,
    checksum: Option<Checksum>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response> {
    match target {
        Target::ArtifactMetadata(coordinates) | Target::SnapshotMetadata(coordinates, _) => {
            access.authorize(Some(&coordinates.package()), Action::Write)?;
            small(body).await?;
            Ok(StatusCode::CREATED.into_response())
        }
        Target::File { coordinates, dir, file } => {
            access.authorize(Some(&coordinates.package()), Action::Write)?;
            let name = FileName::parse(&coordinates.artifact, &dir, &file)?;
            match checksum {
                Some(checksum) => verify(access, &coordinates, &file, &name, checksum, body).await,
                None => upload(access, &coordinates, &file, &name, headers, body).await,
            }
        }
    }
}

async fn small(body: Body) -> Result<bytes::Bytes> {
    to_bytes(body, SMALL_FILE).await.map_err(|_| {
        MavenError::new(StatusCode::PAYLOAD_TOO_LARGE, "checksum and metadata files are limited to 64 KiB")
    })
}

/// A checksum file the client uploads after a file: checked against the
/// file's, never stored (Carrack serves its own).
async fn verify(
    access: &Access,
    coordinates: &Coordinates,
    file: &str,
    name: &FileName,
    checksum: Checksum,
    body: Body,
) -> Result<Response> {
    let body = small(body).await?;
    let extension = checksum.extension();
    let sent = parse_checksum(&body, checksum)
        .ok_or_else(|| MavenError::invalid(format!("{file}.{extension} is not a {extension} checksum")))?;
    let meta = &access.carrack.meta;
    let stored = match meta.package(&access.registry.id, &coordinates.package()).await? {
        Some(package) => {
            meta.version(&package.id, &name.version).await?.and_then(|v| Files::of(&v.metadata).files.remove(file))
        }
        None => None,
    };
    let stored = stored.ok_or_else(|| MavenError::invalid(format!("upload {file} before its checksum")))?;
    if stored.checksum(checksum) != sent {
        return Err(MavenError::invalid(format!(
            "{file}.{extension} says {sent}, but the uploaded {file} has {}",
            stored.checksum(checksum)
        )));
    }
    Ok(StatusCode::CREATED.into_response())
}

/// Checksums a client sent as headers (`X-Checksum-Sha1` and the like, as
/// Artifactory and Nexus accept them), checked before the file is visible.
fn header_checksums(headers: &HeaderMap) -> Vec<(Checksum, String)> {
    Checksum::ALL
        .into_iter()
        .filter_map(|checksum| {
            let value = headers.get(format!("x-checksum-{}", checksum.extension()))?.to_str().ok()?;
            Some((checksum, value.trim().to_ascii_lowercase()))
        })
        .collect()
}

async fn upload(
    access: &Access,
    coordinates: &Coordinates,
    file: &str,
    name: &FileName,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response> {
    let package = coordinates.package();
    let meta = &access.carrack.meta;
    if !is_maven_snapshot(&name.version) {
        let tombstones = meta.version_tombstones(&access.registry.id, &package).await?;
        if let Some(deleted) = tombstones.iter().find(|t| t.version == name.version) {
            return Err(MavenError::conflict(format!(
                "{package}:{} was deleted on {}; a deleted release cannot be deployed again",
                name.version,
                deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
            )));
        }
    }
    let _slot = access.carrack.uploads.try_acquire(RegistryFormat::Maven).ok_or_else(MavenError::uploads_busy)?;
    let hashes: Arc<Mutex<Hashes>> = Arc::default();
    let limit = access.carrack.body_limits.maven_file;
    let too_large = Arc::new(AtomicBool::new(false));
    let (hashing, over) = (hashes.clone(), too_large.clone());
    let mut read = 0u64;
    let stream = body
        .into_data_stream()
        .map(move |chunk| {
            let chunk = chunk.map_err(|err| err.to_string())?;
            read += chunk.len() as u64;
            if read > limit {
                over.store(true, Ordering::SeqCst);
                return Err(format!("the file is larger than {limit} bytes"));
            }
            hashing.lock().expect("hashes poisoned").update(&chunk);
            Ok(chunk)
        })
        .boxed();
    let (sent, checked) = (header_checksums(headers), hashes.clone());
    let check = move |digest: &Digest, size: u64| {
        let file = checked.lock().expect("hashes poisoned").clone().finish(digest, size);
        match sent.iter().find(|(checksum, value)| file.checksum(*checksum) != value) {
            Some((checksum, value)) => Err(Error::invalid(format!(
                "the X-Checksum-{} header says {value}, but the content has {}",
                checksum.extension(),
                file.checksum(*checksum)
            ))),
            None => Ok(()),
        }
    };
    let (digest, size) = match access.carrack.blobs.write_checked(Algorithm::Sha256, stream, check).await {
        Err(_) if too_large.load(Ordering::SeqCst) => {
            return Err(MavenError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{file} is larger than this server's {limit}-byte limit (CARRACK_MAVEN_FILE_LIMIT)"),
            ));
        }
        written => written?,
    };
    let stored = hashes.lock().expect("hashes poisoned").clone().finish(&digest, size);
    let link = BlobLink { digest, size: size as i64, media_type: Some(content_type(file).to_owned()) };
    access.carrack.link_blob(&access.registry, &package, &link).await?;
    let target = format!("{package}@{}", name.version);
    let audit = |action: &str, details: serde_json::Value| access.audit(action, &target, details);
    let new = NewFile {
        registry: &access.registry,
        package: &package,
        version: &name.version,
        name: file,
        file: stored,
        created_by: access.ctx.actor_id(),
        audit: &audit,
        verb: "publish",
    };
    Ok(match record(&access.carrack, new).await? {
        Recorded::Unchanged => StatusCode::OK,
        Recorded::Published | Recorded::Added | Recorded::Replaced => StatusCode::CREATED,
    }
    .into_response())
}
