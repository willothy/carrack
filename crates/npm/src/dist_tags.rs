//! `npm dist-tag ls|add|rm`.

use axum::{
    Json,
    body::{Body, to_bytes},
    response::{IntoResponse, Response},
};
use carrack_core::{
    auth::Action,
    model::{Publish, Version},
};
use serde_json::{Map, Value, json};

use crate::{Handler, NpmError, Result, TAG_LIMIT, names};

impl Handler<'_> {
    pub(crate) async fn list_dist_tags(&self, name: &str) -> Result<Response> {
        let package = self.package(name).await?;
        let tags = self.carrack.meta.list_tags(&package.id, None, TAG_LIMIT).await?;
        let tags: Map<String, Value> = tags.into_iter().map(|t| (t.name, json!(t.version))).collect();
        Ok(Json(tags).into_response())
    }

    /// The body is the version as a JSON string.
    pub(crate) async fn put_dist_tag(&self, name: &str, tag: &str, body: Body) -> Result<Response> {
        self.require(name, Action::Write)?;
        if !names::valid_tag(tag) {
            return Err(NpmError::invalid(format!("invalid dist-tag {tag:?}")));
        }
        let bytes = to_bytes(body, 1024).await.map_err(|_| NpmError::invalid("the body must be a version string"))?;
        let version: String =
            serde_json::from_slice(&bytes).map_err(|_| NpmError::invalid("the body must be a JSON version string"))?;
        let package = self.package(name).await?;
        let version = self
            .carrack
            .meta
            .version(&package.id, &version)
            .await?
            .ok_or_else(|| NpmError::not_found(format!("{name}@{version}")))?;
        self.set_tag(name, tag, &version).await?;
        self.list_dist_tags(name).await
    }

    pub(crate) async fn delete_dist_tag(&self, name: &str, tag: &str) -> Result<Response> {
        self.require(name, Action::Write)?;
        if tag == "latest" {
            return Err(NpmError::invalid("the latest dist-tag cannot be removed; point it at another version"));
        }
        let package = self.package(name).await?;
        let audit = self.audit("tag.delete", &format!("{name}:{tag}"), json!({}));
        if !self.carrack.meta.delete_tag(&package.id, tag, &audit).await? {
            return Err(NpmError::not_found(format!("dist-tag {tag} on {name}")));
        }
        self.list_dist_tags(name).await
    }

    /// Points a tag at an existing version. Republishing a version with its
    /// own digest only moves tags, so this goes through `MetaStore::publish`.
    pub(crate) async fn set_tag(&self, name: &str, tag: &str, version: &Version) -> Result<()> {
        let audit = self.audit("tag.set", &format!("{name}:{tag}"), json!({ "version": version.version }));
        let publish = Publish {
            registry_id: self.registry.id.clone(),
            package_name: name.to_owned(),
            version: version.version.clone(),
            digest: version.digest.clone(),
            size: version.size,
            metadata: version.metadata.clone(),
            refs: Vec::new(),
            tags: vec![tag.to_owned()],
            created_by: self.ctx.actor_id(),
        };
        self.carrack.meta.publish(&publish, &audit).await?;
        Ok(())
    }
}
