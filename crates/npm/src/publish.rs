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
use carrack_core::{
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, VersionRef},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha512};

use crate::{Handler, NpmError, Result, integrity::Integrity, names};

#[derive(Deserialize)]
struct Attachment {
    data: String,
    length: Option<usize>,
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
        // As npmjs requires; the version also becomes the tarball's file name.
        if let Err(err) = semver::Version::parse(&version) {
            return Err(NpmError::invalid(format!("invalid version {version:?}: {err}")));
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
        let mut integrity = Integrity::new(dist)?;
        integrity.update(&tarball);
        integrity.verify()?;

        let package = self.carrack.meta.package(&self.registry.id, name).await?;
        let mut has_latest = false;
        if let Some(package) = &package {
            if self.carrack.meta.version(&package.id, &version).await?.is_some() {
                return Err(NpmError::forbidden(format!(
                    "cannot publish over the previously published version {name}@{version}"
                )));
            }
            has_latest = self.carrack.meta.tag(&package.id, "latest").await?.is_some();
        }
        let tombstones = self.carrack.meta.version_tombstones(&self.registry.id, name).await?;
        if let Some(tombstone) = tombstones.iter().find(|t| t.version == version) {
            return Err(NpmError::forbidden(format!(
                "Cannot publish over previously published version \"{version}\": {name}@{version} was unpublished on {}, \
                 and unpublished version numbers cannot be reused",
                tombstone.deleted_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )));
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
        // As npmjs does, record who published the version.
        match (self.ctx.principal.actor().name, manifest.as_object_mut()) {
            (Some(publisher), Some(fields)) => fields.insert("_npmUser".into(), json!({ "name": publisher })),
            (None, Some(fields)) => fields.remove("_npmUser"),
            (_, None) => None,
        };
        let size = tarball.len() as i64;
        let digest = self.carrack.blobs.put_bytes(Bytes::from(tarball), Algorithm::Sha512).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some("application/octet-stream".to_owned()) };
        self.carrack.link_blob(self.registry, name, &link).await?;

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
        if !self.carrack.meta.publish(&publish, &audit).await?.created {
            return Err(NpmError::forbidden(format!(
                "cannot publish over the previously published version {name}@{version}"
            )));
        }
        Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": name }))).into_response())
    }
}
