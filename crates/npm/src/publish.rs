//! `npm publish`: a package document with one new version and its tarball
//! as a base64 attachment.

use std::collections::BTreeMap;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use gantry_core::{
    Error,
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, VersionRef},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::{Handler, NpmError, Result, names};

#[derive(Deserialize)]
struct Attachment {
    data: String,
    length: Option<usize>,
}

/// Checks the tarball against every hash the client declared in `dist`
/// (`shasum` and each `integrity` entry); at least one must be present.
fn verify(dist: &Map<String, Value>, tarball: &[u8]) -> Result<()> {
    let mismatch = |expected: &str, actual: String| -> NpmError {
        Error::DigestMismatch { expected: expected.to_owned(), actual }.into()
    };
    let mut checked = false;
    if let Some(shasum) = dist.get("shasum").and_then(Value::as_str) {
        let actual = hex::encode(Sha1::digest(tarball));
        if !shasum.eq_ignore_ascii_case(&actual) {
            return Err(mismatch(shasum, actual));
        }
        checked = true;
    }
    for entry in dist.get("integrity").and_then(Value::as_str).unwrap_or_default().split_whitespace() {
        let (algorithm, expected) =
            entry.split_once('-').ok_or_else(|| NpmError::invalid(format!("invalid integrity {entry:?}")))?;
        let expected = expected.split('?').next().unwrap_or_default();
        let actual = match algorithm {
            "sha512" => B64.encode(Sha512::digest(tarball)),
            "sha384" => B64.encode(Sha384::digest(tarball)),
            "sha256" => B64.encode(Sha256::digest(tarball)),
            "sha1" => B64.encode(Sha1::digest(tarball)),
            _ => continue,
        };
        if actual != expected {
            return Err(mismatch(entry, format!("{algorithm}-{actual}")));
        }
        checked = true;
    }
    if !checked {
        return Err(NpmError::invalid("the version's dist has no shasum or integrity to verify the tarball against"));
    }
    Ok(())
}

impl Handler<'_> {
    pub(crate) async fn publish(&self, name: &str, mut doc: Value) -> Result<Response> {
        self.require(name, Action::Write)?;
        if !names::valid_name(name) {
            return Err(NpmError::invalid(format!("invalid package name {name:?}")));
        }
        if let Some(named) = doc.get("name").and_then(Value::as_str).filter(|n| *n != name) {
            return Err(NpmError::invalid(format!("the document is for {named}, not {name}")));
        }
        let (version, mut manifest) = match doc["versions"].take() {
            Value::Object(versions) if versions.len() == 1 => versions.into_iter().next().expect("one version"),
            _ => return Err(NpmError::invalid("a publish must contain exactly one version")),
        };
        if manifest.get("name").and_then(Value::as_str) != Some(name)
            || manifest.get("version").and_then(Value::as_str) != Some(version.as_str())
        {
            return Err(NpmError::invalid(format!("the manifest for {version} does not name {name}@{version}")));
        }
        let attachments: BTreeMap<String, Attachment> = serde_json::from_value(doc["_attachments"].take())
            .map_err(|err| NpmError::invalid(format!("invalid _attachments: {err}")))?;
        let attachment = match attachments.len() {
            1 => attachments.into_values().next().expect("one attachment"),
            _ => return Err(NpmError::invalid("a publish must attach exactly one tarball")),
        };
        let tarball = B64
            .decode(attachment.data.as_bytes())
            .map_err(|err| NpmError::invalid(format!("the tarball is not base64: {err}")))?;
        if attachment.length.is_some_and(|length| length != tarball.len()) {
            return Err(NpmError::invalid("the tarball's length does not match the attachment's"));
        }
        let dist = manifest
            .get_mut("dist")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| NpmError::invalid(format!("{name}@{version} has no dist")))?;
        verify(dist, &tarball)?;

        let package = self.gantry.meta.package(&self.registry.id, name).await?;
        let mut has_latest = false;
        if let Some(package) = &package {
            if self.gantry.meta.version(&package.id, &version).await?.is_some() {
                return Err(NpmError::forbidden(format!(
                    "cannot publish over the previously published version {name}@{version}"
                )));
            }
            has_latest = self.gantry.meta.tag(&package.id, "latest").await?.is_some();
        }
        let mut tags = Vec::new();
        for (tag, target) in doc.get("dist-tags").and_then(Value::as_object).into_iter().flatten() {
            if target.as_str() != Some(version.as_str()) {
                continue;
            }
            if !names::valid_tag(tag) {
                return Err(NpmError::invalid(format!("invalid dist-tag {tag:?}")));
            }
            tags.push(tag.clone());
        }
        if !has_latest && !tags.iter().any(|t| t == "latest") {
            tags.push("latest".to_owned());
        }

        dist.entry("integrity").or_insert_with(|| json!(format!("sha512-{}", B64.encode(Sha512::digest(&tarball)))));
        dist.entry("shasum").or_insert_with(|| json!(hex::encode(Sha1::digest(&tarball))));
        dist.remove("tarball");
        let size = tarball.len() as i64;
        let digest = self.gantry.blobs.put_bytes(Bytes::from(tarball), Algorithm::Sha512).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some("application/octet-stream".to_owned()) };
        self.gantry.meta.link_blob(&self.registry.id, name, &link).await?;

        let audit = self.audit("version.publish", &format!("{name}@{version}"), json!({ "tags": tags, "size": size }));
        let publish = Publish {
            registry_id: self.registry.id.clone(),
            package_name: name.to_owned(),
            version: version.clone(),
            digest: Some(digest.clone()),
            size,
            metadata: manifest,
            refs: vec![VersionRef { kind: RefKind::Blob, digest }],
            tags,
            created_by: self.ctx.actor_id(),
        };
        if !self.gantry.meta.publish(&publish, &audit).await?.created {
            return Err(NpmError::forbidden(format!(
                "cannot publish over the previously published version {name}@{version}"
            )));
        }
        Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": name }))).into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_declared_hashes() {
        let tarball = b"tarball bytes";
        let sha512 = format!("sha512-{}", B64.encode(Sha512::digest(tarball)));
        let shasum = hex::encode(Sha1::digest(tarball));
        let dist = |value: Value| value.as_object().unwrap().clone();
        assert!(verify(&dist(json!({ "integrity": sha512, "shasum": shasum })), tarball).is_ok());
        assert!(verify(&dist(json!({ "integrity": format!("sha1-abc {sha512}") })), tarball).is_err());
        assert!(verify(&dist(json!({ "integrity": "md5-xyz" })), tarball).is_err(), "nothing verifiable");
        assert!(verify(&dist(json!({ "shasum": "00" })), tarball).is_err());
        assert!(verify(&dist(json!({ "integrity": sha512 })), b"other bytes").is_err());
    }
}
