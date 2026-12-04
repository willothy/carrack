//! Package documents: reading them in full or abbreviated form, and the
//! edits npm makes by sending a modified document back (deprecate, unpublish
//! of one version, dist-tag changes), plus unpublishing a whole package.

use std::collections::HashMap;

use axum::{
    Json,
    body::{Body, to_bytes},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::SecondsFormat;
use gantry_core::{
    auth::Action,
    model::{Package, Tag, Version},
};
use serde_json::{Map, Value, json};

use crate::{Handler, NpmError, Result, TAG_LIMIT, names};

pub(crate) const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

/// Version fields the abbreviated (install) document keeps, per npm's
/// registry API.
const ABBREVIATED_FIELDS: &[&str] = &[
    "name",
    "version",
    "deprecated",
    "dependencies",
    "optionalDependencies",
    "devDependencies",
    "bundleDependencies",
    "bundledDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "acceptDependencies",
    "bin",
    "directories",
    "dist",
    "engines",
    "os",
    "cpu",
    "libc",
    "funding",
    "_hasShrinkwrap",
    "hasInstallScript",
];

/// Publishes carry base64 tarballs, so documents may be large.
const BODY_LIMIT: usize = 256 * 1024 * 1024;

impl Handler<'_> {
    /// Installs ask for the abbreviated document; edits (`?write=true`) and
    /// everything else get the full one.
    pub(crate) fn wants_abbreviated(&self) -> bool {
        let accept = self.headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or_default();
        accept.contains(ABBREVIATED) && self.query.get("write").is_none_or(|w| w != "true")
    }

    pub(crate) async fn get_packument(&self, name: &str) -> Result<Response> {
        let package = self.package(name).await?;
        let versions = self.gantry.meta.list_versions(&package.id).await?;
        if versions.is_empty() {
            return Err(NpmError::not_found(name));
        }
        let tags = self.gantry.meta.list_tags(&package.id, None, TAG_LIMIT).await?;
        let abbreviated = self.wants_abbreviated();
        let modified = versions
            .iter()
            .map(|v| v.created_at)
            .chain(tags.iter().map(|t| t.updated_at))
            .chain([package.updated_at])
            .max()
            .unwrap_or(package.updated_at);
        let modified = modified.to_rfc3339_opts(SecondsFormat::Millis, true);
        let dist_tags: Map<String, Value> = tags.iter().map(|t| (t.name.clone(), json!(t.version))).collect();

        let mut documents = Map::new();
        let mut time = Map::new();
        time.insert("created".into(), json!(package.created_at.to_rfc3339_opts(SecondsFormat::Millis, true)));
        time.insert("modified".into(), json!(modified));
        for version in &versions {
            let mut manifest = version.metadata.clone();
            manifest["dist"]["tarball"] = json!(self.tarball_url(name, &version.version));
            if abbreviated && let Value::Object(fields) = &mut manifest {
                fields.retain(|key, _| ABBREVIATED_FIELDS.contains(&key.as_str()));
            }
            time.insert(
                version.version.clone(),
                json!(version.created_at.to_rfc3339_opts(SecondsFormat::Millis, true)),
            );
            documents.insert(version.version.clone(), manifest);
        }

        if abbreviated {
            let body = json!({ "name": name, "modified": modified, "dist-tags": dist_tags, "versions": documents });
            return Ok(([(header::CONTENT_TYPE, ABBREVIATED)], Json(body)).into_response());
        }
        let latest = dist_tags.get("latest").and_then(Value::as_str).and_then(|v| documents.get(v));
        let description = latest.and_then(|m| m.get("description")).cloned().unwrap_or(Value::Null);
        Ok(Json(json!({
            "_id": name,
            "_rev": format!("{}-{}", versions.len(), modified),
            "name": name,
            "description": description,
            "dist-tags": dist_tags,
            "versions": documents,
            "time": time,
        }))
        .into_response())
    }

    /// `npm publish` sends a document with tarball attachments; deprecate and
    /// unpublish send back the document they read, edited.
    pub(crate) async fn put_packument(&self, name: &str, body: Body) -> Result<Response> {
        let bytes = to_bytes(body, BODY_LIMIT)
            .await
            .map_err(|_| NpmError::new(StatusCode::PAYLOAD_TOO_LARGE, "package document exceeds 256 MiB"))?;
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|err| NpmError::invalid(format!("package document is not JSON: {err}")))?;
        if doc.get("_attachments").and_then(Value::as_object).is_some_and(|a| !a.is_empty()) {
            return self.publish(name, doc).await;
        }
        self.update_packument(name, &doc).await
    }

    /// Applies the differences between the stored package and the document:
    /// versions missing from it are unpublished, changed `deprecated` messages
    /// are recorded, and dist-tags are moved or removed. Everything else in a
    /// version is immutable and ignored.
    async fn update_packument(&self, name: &str, doc: &Value) -> Result<Response> {
        let package = self.package(name).await?;
        let stored = self.gantry.meta.list_versions(&package.id).await?;
        let tags = self.gantry.meta.list_tags(&package.id, None, TAG_LIMIT).await?;

        let mut removed: Vec<&Version> = Vec::new();
        let mut deprecations: Vec<(&Version, Option<&str>)> = Vec::new();
        if let Some(sent) = doc.get("versions").and_then(Value::as_object) {
            if let Some(new) = sent.keys().find(|v| !stored.iter().any(|s| &s.version == *v)) {
                return Err(NpmError::invalid(format!("{name}@{new} has no tarball; publish it with npm publish")));
            }
            for version in &stored {
                let Some(manifest) = sent.get(&version.version) else {
                    removed.push(version);
                    continue;
                };
                let message = manifest.get("deprecated").and_then(Value::as_str).filter(|m| !m.is_empty());
                if message != version.metadata.get("deprecated").and_then(Value::as_str) {
                    deprecations.push((version, message));
                }
            }
        }
        let remaining: HashMap<&str, &Version> =
            stored.iter().filter(|v| !removed.iter().any(|r| r.id == v.id)).map(|v| (v.version.as_str(), v)).collect();

        let mut moved: Vec<(&str, &Version)> = Vec::new();
        let mut dropped: Vec<&Tag> = Vec::new();
        if let Some(sent) = doc.get("dist-tags").and_then(Value::as_object) {
            for (tag, version) in sent {
                let version =
                    version.as_str().ok_or_else(|| NpmError::invalid(format!("dist-tag {tag} is not a version")))?;
                if tags.iter().any(|t| &t.name == tag && t.version == version) {
                    continue;
                }
                if !names::valid_tag(tag) {
                    return Err(NpmError::invalid(format!("invalid dist-tag {tag:?}")));
                }
                let version = remaining
                    .get(version)
                    .ok_or_else(|| NpmError::invalid(format!("dist-tag {tag} points at unknown version {version}")))?;
                moved.push((tag, version));
            }
            dropped = tags
                .iter()
                .filter(|t| !sent.contains_key(&t.name) && remaining.contains_key(t.version.as_str()))
                .collect();
        }

        if !removed.is_empty() {
            self.require(name, Action::Delete)?;
        }
        if !deprecations.is_empty() || !moved.is_empty() || !dropped.is_empty() {
            self.require(name, Action::Write)?;
        }
        for version in removed {
            self.unpublish_version(name, &package, version).await?;
        }
        for (version, message) in deprecations {
            let mut metadata = version.metadata.clone();
            match (message, metadata.as_object_mut()) {
                (Some(message), Some(fields)) => fields.insert("deprecated".into(), json!(message)),
                (None, Some(fields)) => fields.remove("deprecated"),
                (_, None) => return Err(NpmError::invalid(format!("{name}@{} has no manifest", version.version))),
            };
            let audit =
                self.audit("version.deprecate", &format!("{name}@{}", version.version), json!({ "message": message }));
            self.gantry.meta.set_version_metadata(&version.id, &metadata, &audit).await?;
        }
        for (tag, version) in moved {
            self.set_tag(name, tag, version).await?;
        }
        for tag in dropped {
            let audit = self.audit("tag.delete", &format!("{name}:{}", tag.name), json!({ "version": tag.version }));
            self.gantry.meta.delete_tag(&package.id, &tag.name, &audit).await?;
        }
        Ok(Json(json!({ "ok": true })).into_response())
    }

    /// `npm unpublish name --force`, or unpublishing a package's only version.
    pub(crate) async fn delete_package(&self, name: &str) -> Result<Response> {
        self.require(name, Action::Delete)?;
        let package = self.package(name).await?;
        let audit = self.audit("package.delete", name, json!({}));
        self.gantry.meta.delete_package(&package.id, &audit).await?;
        Ok(Json(json!({ "ok": true })).into_response())
    }

    /// Deletes a version and stops serving its tarball.
    pub(crate) async fn unpublish_version(&self, name: &str, package: &Package, version: &Version) -> Result<()> {
        let audit = self.audit("version.delete", &format!("{name}@{}", version.version), json!({}));
        self.gantry.meta.delete_version(&version.id, &audit).await?;
        if let Some(digest) = &version.digest {
            let audit = self.audit("blob.delete", &format!("{name}@{digest}"), json!({ "version": version.version }));
            self.gantry.meta.unlink_blob(&package.id, digest, &audit).await?;
        }
        Ok(())
    }
}
