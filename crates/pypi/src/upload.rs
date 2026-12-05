//! The legacy upload API (`POST /legacy/`, multipart) that twine, uv
//! publish, and poetry use: one file per request.

use std::collections::HashMap;

use axum::{
    extract::{
        Multipart,
        multipart::{Field, MultipartRejection},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
};
use bytes::{Bytes, BytesMut};
use carrack_core::{
    Digest, Error,
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Package, Publish, RefKind, RegistryFormat, VersionRef},
};
use serde_json::json;

use crate::{
    PypiError, Result,
    dist::{Dist, release_root},
    names::{self, Filename, Kind},
    pep440, provenance,
    registry::Access,
    wheel,
};

/// The largest file Carrack takes. PyPI's default is 100 MB, raised per
/// project for large wheels.
pub(crate) const MAX_FILE: u64 = 1 << 30;
/// The largest form field other than the file.
const MAX_FIELD: usize = 1 << 20;
/// The most form fields other than the file, and their largest total size.
/// twine sends about twenty, plus one per classifier and dependency.
const MAX_FIELDS: usize = 256;
const MAX_FIELDS_SIZE: usize = 2 << 20;

/// Reads a form field into memory, refusing one larger than `limit`.
async fn read_field(field: &mut Field<'_>, limit: usize) -> Result<Bytes> {
    let mut value = BytesMut::new();
    while let Some(chunk) = field.chunk().await.map_err(|err| PypiError::invalid(err.body_text()))? {
        if value.len() + chunk.len() > limit {
            let name = field.name().unwrap_or_default().to_owned();
            return Err(PypiError::invalid(format!("the {name} field is larger than {} KiB", limit >> 10)));
        }
        value.extend_from_slice(&chunk);
    }
    Ok(value.freeze())
}

/// What the form says about the file, checked before its bytes are read.
struct Upload {
    project: String,
    name: String,
    version: pep440::Version,
    version_text: String,
    filename: String,
    kind: Kind,
    dist_info: Option<String>,
    package: Option<Package>,
}

impl Upload {
    /// Checks the fields sent ahead of the file (clients send it last), the
    /// caller's permission, and that the filename is new to the project.
    async fn check(access: &Access, form: &HashMap<String, String>, filename: &str) -> Result<Self> {
        if let Some(action) = form.get(":action").filter(|a| a.as_str() != "file_upload") {
            return Err(PypiError::invalid(format!("unsupported :action {action:?}; only file_upload is")));
        }
        if let Some(protocol) = form.get("protocol_version").filter(|p| p.as_str() != "1") {
            return Err(PypiError::invalid(format!("unsupported protocol_version {protocol:?}")));
        }
        let (name, version_text) = {
            let field = |key: &str| {
                form.get(key)
                    .filter(|v| !v.trim().is_empty())
                    .map(|v| v.trim().to_owned())
                    .ok_or_else(|| PypiError::invalid(format!("the upload has no {key} field before its content")))
            };
            (field("name")?, field("version")?)
        };
        names::validate(&name)?;
        let project = names::normalize(&name);
        let version = pep440::Version::parse(&version_text)
            .ok_or_else(|| PypiError::invalid(format!("invalid version {version_text:?}: see PEP 440")))?;
        access.authorize(Some(&project), Action::Write)?;

        let parsed = Filename::parse(filename, &project).map_err(PypiError::invalid)?;
        if parsed.kind == Kind::Sdist && filename != names::sdist_filename(&project, &parsed.version) {
            return Err(PypiError::invalid(format!(
                "sdists must be named {} (PEP 625: the normalized name and version, and .tar.gz), not {filename}",
                names::sdist_filename(&project, &version)
            )));
        }
        if parsed.version != version {
            return Err(PypiError::invalid(format!(
                "the version in {filename} ({}) is not the upload's version {version_text}",
                parsed.raw_version()
            )));
        }
        if let Some(filetype) = form.get("filetype").filter(|t| t.as_str() != parsed.kind.filetype()) {
            return Err(PypiError::invalid(format!("{filename} is a {}, not a {filetype}", parsed.kind.filetype())));
        }
        let meta = &access.carrack.meta;
        let package = meta.package(&access.registry.id, &project).await?;
        if let Some(package) = &package
            && meta.version(&package.id, filename).await?.is_some()
        {
            return Err(already_exists(filename));
        }
        // As on PyPI, a deleted file's name is never used again.
        let tombstones = meta.version_tombstones(&access.registry.id, &project).await?;
        if let Some(deleted) = tombstones.iter().find(|t| t.version == filename) {
            return Err(PypiError::invalid(format!(
                "{filename} was deleted on {}; this filename has already been used, use a different version",
                deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
            )));
        }
        Ok(Self {
            project,
            name,
            version,
            version_text,
            filename: filename.to_owned(),
            kind: parsed.kind,
            dist_info: parsed.dist_info,
            package,
        })
    }
}

fn already_exists(filename: &str) -> PypiError {
    PypiError::invalid(format!("File already exists: {filename}; published files cannot be replaced"))
}

/// Streams the file into the blob store, checking its size as it arrives
/// and its SHA-256 against `sha256_digest` before it becomes visible.
async fn store(access: &Access, field: &mut Field<'_>, sha256: Option<&str>) -> Result<(Digest, u64)> {
    let body = futures::stream::unfold((field, 0u64), |(field, total)| async move {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let total = total + chunk.len() as u64;
                let item = match total > MAX_FILE {
                    true => Err(format!("files are limited to {} MiB", MAX_FILE >> 20)),
                    false => Ok(chunk),
                };
                Some((item, (field, total)))
            }
            Ok(None) => None,
            Err(err) => Some((Err(err.body_text()), (field, total))),
        }
    });
    let expected = sha256.map(str::to_ascii_lowercase);
    let check = move |digest: &Digest, _: u64| match expected {
        Some(expected) if expected != digest.hex() => Err(Error::invalid(format!(
            "the file's sha256 is {}, not the sha256_digest {expected} the upload sent",
            digest.hex()
        ))),
        _ => Ok(()),
    };
    Ok(access.carrack.blobs.write_checked(Algorithm::Sha256, Box::pin(body), check).await?)
}

pub async fn upload(access: Access, multipart: std::result::Result<Multipart, MultipartRejection>) -> Result<Response> {
    // Refuses before reading the upload or taking a slot: anonymous callers
    // and pull-through caches upload nothing.
    if access.ctx.principal.token().is_none() {
        return Err(PypiError::unauthorized());
    }
    if access.registry.upstream.is_some() {
        access.authorize(None, Action::Write)?;
    }
    let mut multipart = multipart.map_err(|err| PypiError::invalid(err.body_text()))?;
    let _slot = access.carrack.uploads.try_acquire(RegistryFormat::Pypi).ok_or_else(PypiError::uploads_busy)?;
    let mut form: HashMap<String, String> = HashMap::new();
    let (mut fields, mut fields_size) = (0, 0);
    let mut stored: Option<(Upload, Digest, u64)> = None;
    while let Some(mut field) = multipart.next_field().await.map_err(|err| PypiError::invalid(err.body_text()))? {
        let key = field.name().unwrap_or_default().to_owned();
        if key == "content" {
            if stored.is_some() {
                return Err(PypiError::invalid("upload one file per request"));
            }
            let filename = field
                .file_name()
                .map(str::to_owned)
                .ok_or_else(|| PypiError::invalid("the content field has no filename"))?;
            let upload = Upload::check(&access, &form, &filename).await?;
            let (digest, size) = store(&access, &mut field, form.get("sha256_digest").map(String::as_str)).await?;
            stored = Some((upload, digest, size));
            continue;
        }
        fields += 1;
        if fields > MAX_FIELDS {
            return Err(PypiError::invalid(format!("an upload has at most {MAX_FIELDS} form fields besides the file")));
        }
        let value =
            read_field(&mut field, MAX_FIELD.min(MAX_FIELDS_SIZE - fields_size)).await.map_err(
                |err| match fields_size + MAX_FIELD > MAX_FIELDS_SIZE {
                    true => PypiError::invalid(format!(
                        "an upload's form fields besides the file are limited to {} MiB in all",
                        MAX_FIELDS_SIZE >> 20
                    )),
                    false => err,
                },
            )?;
        fields_size += value.len();
        let value = String::from_utf8(value.to_vec())
            .map_err(|_| PypiError::invalid(format!("the {key} field is not UTF-8")))?;
        if key == "name" && !form.contains_key("name") {
            // Checks the grant as soon as the project is known, before any
            // other field or the file is read.
            names::validate(value.trim())?;
            access.authorize(Some(&names::normalize(value.trim())), Action::Write)?;
        }
        form.entry(key).or_insert(value);
    }
    let (upload, digest, size) = stored.ok_or_else(|| PypiError::invalid("the upload has no content field"))?;
    // A digest sent after the file is checked now; the unlinked blob is collected.
    if let Some(expected) = form.get("sha256_digest").filter(|e| !e.eq_ignore_ascii_case(digest.hex())) {
        return Err(PypiError::invalid(format!(
            "the file's sha256 is {}, not the sha256_digest {expected} the upload sent",
            digest.hex()
        )));
    }
    provenance::accept(form.get("attestations").map(String::as_str))?;
    publish(&access, &form, upload, digest, size).await
}

/// Records an uploaded file: its METADATA for a wheel, then the version.
async fn publish(
    access: &Access,
    form: &HashMap<String, String>,
    upload: Upload,
    digest: Digest,
    size: u64,
) -> Result<Response> {
    let filename = &upload.filename;
    let invalid = |why: String| PypiError::invalid(format!("{filename} is not a valid wheel: {why}"));
    let mut requires_python = form.get("requires_python").map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    let mut refs = vec![VersionRef { kind: RefKind::Blob, digest: digest.clone() }];
    let mut core_metadata = None;
    if let Some(dist_info) = &upload.dist_info {
        let metadata = wheel::metadata(&access.carrack.blobs, &digest, size, dist_info).await.map_err(invalid)?;
        let fields = wheel::parse(&metadata).map_err(invalid)?;
        if fields.name.as_deref().map(names::normalize).as_deref() != Some(upload.project.as_str()) {
            return Err(invalid(format!("its METADATA names {:?}, not {}", fields.name, upload.name)));
        }
        if fields.version.as_deref().and_then(pep440::Version::parse).as_ref() != Some(&upload.version) {
            return Err(invalid(format!("its METADATA has version {:?}, not {}", fields.version, upload.version_text)));
        }
        requires_python = requires_python.or(fields.requires_python);
        let metadata_size = metadata.len() as i64;
        let metadata = access.carrack.blobs.put_bytes(metadata, Algorithm::Sha256).await?;
        let link = BlobLink { digest: metadata.clone(), size: metadata_size, media_type: Some("text/plain".into()) };
        access.carrack.link_blob(&access.registry, &upload.project, &link).await?;
        core_metadata = Some(metadata.hex().to_owned());
        refs.push(VersionRef { kind: RefKind::Blob, digest: metadata });
    }
    let media_type = match upload.kind {
        Kind::Wheel => "application/zip",
        Kind::Sdist => "application/octet-stream",
    };
    let link = BlobLink { digest: digest.clone(), size: size as i64, media_type: Some(media_type.into()) };
    access.carrack.link_blob(&access.registry, &upload.project, &link).await?;
    let meta = &access.carrack.meta;
    if let Some(root) = release_root(meta.as_ref(), upload.package.as_ref(), &upload.version).await? {
        refs.push(VersionRef { kind: RefKind::Subject, digest: root });
    }
    let dist = Dist {
        name: upload.name.clone(),
        version: upload.version_text.clone(),
        filename: filename.clone(),
        packagetype: upload.kind.filetype().to_owned(),
        requires_python,
        sha256: digest.hex().to_owned(),
        core_metadata,
        summary: form.get("summary").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
        yanked_reason: None,
    };
    let details = json!({
        "filename": filename,
        "version": upload.version_text,
        "packagetype": dist.packagetype,
        "size": size,
        "sha256": dist.sha256,
    });
    let audit = access.audit("version.publish", &upload.project, filename, details);
    let publish = Publish {
        registry_id: access.registry.id.clone(),
        package_name: upload.project.clone(),
        version: filename.clone(),
        digest: Some(digest),
        size: size as i64,
        metadata: json!(dist),
        refs,
        tags: Vec::new(),
        created_by: access.ctx.actor_id(),
    };
    let published = meta.publish(&publish, &audit).await?;
    if !published.created {
        return Err(already_exists(filename));
    }
    Ok((StatusCode::OK, "OK\n").into_response())
}
