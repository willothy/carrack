//! `cargo publish`: `PUT /api/v1/crates/new` with cargo's binary framing.

use std::{cmp::Ordering, collections::BTreeMap};

use axum::{
    Json,
    body::{Body, to_bytes},
    http::StatusCode,
};
use bytes::{Buf, Bytes};
use carrack_core::{
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, RegistryFormat, VersionRef},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{CargoError, Result, names, registry::Access};

const MAX_PUBLISH: usize = 64 * 1024 * 1024;

/// The JSON cargo sends ahead of the `.crate` file. Fields Carrack does not
/// serve (description, authors, readme, ...) are ignored.
#[derive(Deserialize)]
struct NewCrate {
    name: String,
    vers: String,
    #[serde(default)]
    deps: Vec<NewDependency>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    links: Option<String>,
    rust_version: Option<String>,
}

#[derive(Deserialize)]
struct NewDependency {
    name: String,
    version_req: String,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "default_features")]
    default_features: bool,
    target: Option<String>,
    kind: Option<String>,
    registry: Option<String>,
    explicit_name_in_toml: Option<String>,
}

fn default_features() -> bool {
    true
}

/// One line of the sparse index, minus `yanked`, which the index adds from
/// the version's current state.
#[derive(Serialize)]
struct IndexEntry {
    name: String,
    vers: String,
    deps: Vec<IndexDependency>,
    cksum: String,
    features: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    features2: Option<BTreeMap<String, Vec<String>>>,
    links: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rust_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    v: Option<u32>,
}

#[derive(Serialize)]
struct IndexDependency {
    name: String,
    req: String,
    features: Vec<String>,
    optional: bool,
    default_features: bool,
    target: Option<String>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
}

impl IndexEntry {
    /// Renamed dependencies are listed under the name used in Cargo.toml with
    /// `package` naming the real crate. Features using `dep:` or `?/` syntax
    /// move to `features2` with `v: 2`, as crates.io does, so older cargo
    /// versions skip entries they cannot parse.
    fn new(new: NewCrate, cksum: String) -> Self {
        let deps = new
            .deps
            .into_iter()
            .map(|dep| {
                let (name, package) = match dep.explicit_name_in_toml {
                    Some(alias) => (alias, Some(dep.name)),
                    None => (dep.name, None),
                };
                IndexDependency {
                    name,
                    req: dep.version_req,
                    features: dep.features,
                    optional: dep.optional,
                    default_features: dep.default_features,
                    target: dep.target,
                    kind: dep.kind.unwrap_or_else(|| "normal".to_owned()),
                    registry: dep.registry,
                    package,
                }
            })
            .collect();
        let (features, features2): (BTreeMap<_, _>, BTreeMap<_, _>) = new
            .features
            .into_iter()
            .partition(|(_, values)| !values.iter().any(|v| v.starts_with("dep:") || v.contains("?/")));
        let v2 = !features2.is_empty();
        Self {
            name: new.name,
            vers: new.vers,
            deps,
            cksum,
            features,
            features2: v2.then_some(features2),
            links: new.links,
            rust_version: new.rust_version,
            v: v2.then_some(2),
        }
    }
}

/// Splits one `u32` little-endian length-prefixed frame off the body.
fn take_frame(body: &mut Bytes, what: &str) -> Result<Bytes> {
    let truncated = || CargoError::invalid(format!("publish request is truncated in the {what}"));
    if body.len() < 4 {
        return Err(truncated());
    }
    let len = body.get_u32_le() as usize;
    if body.len() < len {
        return Err(truncated());
    }
    Ok(body.split_to(len))
}

pub async fn publish(access: Access, body: Body) -> Result<Json<Value>> {
    if access.registry.upstream.is_some() {
        // Refuses before reading the upload: pull-through caches take no publishes.
        access.authorize(None, Action::Write)?;
    }
    let _slot = access.carrack.uploads.try_acquire(RegistryFormat::Cargo).ok_or_else(CargoError::uploads_busy)?;
    let mut body = to_bytes(body, MAX_PUBLISH).await.map_err(|_| {
        CargoError::new(StatusCode::PAYLOAD_TOO_LARGE, format!("crates are limited to {} MiB", MAX_PUBLISH >> 20))
    })?;
    let metadata = take_frame(&mut body, "metadata")?;
    let crate_file = take_frame(&mut body, ".crate file")?;
    let new: NewCrate = serde_json::from_slice(&metadata)
        .map_err(|err| CargoError::invalid(format!("invalid publish metadata: {err}")))?;
    names::validate(&new.name)?;
    let version = semver::Version::parse(&new.vers)
        .map_err(|err| CargoError::invalid(format!("invalid version {:?}: {err}", new.vers)))?;

    let meta = &access.carrack.meta;
    let existing = meta.package_by_folded_name(&access.registry.id, &new.name).await?;
    access.authorize(Some(existing.as_ref().map_or(new.name.as_str(), |p| p.name.as_str())), Action::Write)?;
    if let Some(package) = &existing {
        if package.name != new.name {
            return Err(CargoError::conflict(format!(
                "crate `{}` is already published as `{}`; publish under that name",
                new.name, package.name
            )));
        }
        let versions = meta.list_versions(&package.id).await?;
        let duplicate = versions
            .iter()
            .find(|v| semver::Version::parse(&v.version).is_ok_and(|v| v.cmp_precedence(&version) == Ordering::Equal));
        if let Some(duplicate) = duplicate {
            return Err(CargoError::conflict(format!(
                "crate `{}@{}` already exists; published versions cannot be replaced",
                package.name, duplicate.version
            )));
        }
    }

    // As on crates.io, a deleted version's number is never reused.
    let tombstones = meta.version_tombstones(&access.registry.id, &new.name).await?;
    let deleted = tombstones
        .iter()
        .find(|t| semver::Version::parse(&t.version).is_ok_and(|v| v.cmp_precedence(&version) == Ordering::Equal));
    if let Some(deleted) = deleted {
        return Err(CargoError::conflict(format!(
            "crate `{}@{}` was deleted on {}; a deleted version cannot be published again",
            new.name,
            deleted.version,
            deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
        )));
    }

    let size = crate_file.len() as i64;
    let digest = access.carrack.blobs.put_bytes(crate_file, Algorithm::Sha256).await?;
    let link = BlobLink { digest: digest.clone(), size, media_type: Some("application/gzip".to_owned()) };
    access.carrack.link_blob(&access.registry, &new.name, &link).await?;
    let cksum = digest.hex().to_owned();
    let audit = access.audit("version.publish", &new.name, &new.vers, json!({ "size": size, "cksum": cksum }));
    let publish = Publish {
        registry_id: access.registry.id.clone(),
        package_name: new.name.clone(),
        version: new.vers.clone(),
        digest: Some(digest.clone()),
        size,
        metadata: json!(IndexEntry::new(new, cksum)),
        refs: vec![VersionRef { kind: RefKind::Blob, digest }],
        tags: Vec::new(),
        created_by: access.ctx.actor_id(),
    };
    let published = meta.publish(&publish, &audit).await?;
    if !published.created {
        return Err(CargoError::conflict(format!(
            "crate `{}@{}` already exists; published versions cannot be replaced",
            publish.package_name, publish.version
        )));
    }
    Ok(Json(json!({ "warnings": { "invalid_categories": [], "invalid_badges": [], "other": [] } })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_publish_metadata() {
        let new: NewCrate = serde_json::from_value(json!({
            "name": "app",
            "vers": "1.0.0",
            "deps": [
                { "name": "base", "version_req": "^0.1", "features": ["x"], "optional": true,
                  "default_features": false, "target": "cfg(unix)", "kind": "normal",
                  "registry": null, "explicit_name_in_toml": "core_lib" },
                { "name": "serde", "version_req": "^1", "kind": "dev",
                  "registry": "https://github.com/rust-lang/crates.io-index" }
            ],
            "features": { "default": ["std"], "std": [], "lib": ["dep:core_lib"], "weak": ["core_lib?/x"] },
            "links": "z",
            "rust_version": "1.80",
            "description": "ignored"
        }))
        .unwrap();
        let entry = json!(IndexEntry::new(new, "abc".to_owned()));
        assert_eq!(
            entry,
            json!({
                "name": "app",
                "vers": "1.0.0",
                "deps": [
                    { "name": "core_lib", "package": "base", "req": "^0.1", "features": ["x"], "optional": true,
                      "default_features": false, "target": "cfg(unix)", "kind": "normal" },
                    { "name": "serde", "req": "^1", "features": [], "optional": false, "default_features": true,
                      "target": null, "kind": "dev", "registry": "https://github.com/rust-lang/crates.io-index" }
                ],
                "cksum": "abc",
                "features": { "default": ["std"], "std": [] },
                "features2": { "lib": ["dep:core_lib"], "weak": ["core_lib?/x"] },
                "links": "z",
                "rust_version": "1.80",
                "v": 2
            })
        );
    }

    #[test]
    fn frames() {
        let mut body = Bytes::from_static(&[2, 0, 0, 0, b'{', b'}', 3, 0, 0, 0, 1, 2, 3]);
        assert_eq!(take_frame(&mut body, "a").unwrap(), Bytes::from_static(b"{}"));
        assert_eq!(take_frame(&mut body, "b").unwrap(), Bytes::from_static(&[1, 2, 3]));
        assert!(take_frame(&mut body, "c").is_err());
        assert!(take_frame(&mut Bytes::from_static(&[9, 0, 0, 0, 1]), "d").is_err());
    }
}
