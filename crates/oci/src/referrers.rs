use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use carrack_core::Digest;
use serde_json::{Value, json};

use crate::{Handler, INDEX_MEDIA_TYPE, Result};

impl Handler<'_> {
    /// An image index of the manifests whose subject is `subject`, optionally
    /// filtered by `artifactType`.
    pub(crate) async fn referrers(&self, subject: &Digest) -> Result<Response> {
        let filter = self.query.get("artifactType");
        let versions = match self.package().await? {
            Some(package) => self.carrack.meta.referrers(&package.id, subject).await?,
            None => Vec::new(),
        };
        let manifests: Vec<Value> = versions
            .iter()
            .filter(|v| {
                filter.is_none_or(|f| v.metadata.get("artifactType").and_then(Value::as_str) == Some(f.as_str()))
            })
            .map(|v| {
                let mut descriptor = json!({
                    "mediaType": v.metadata.get("mediaType"),
                    "digest": v.digest,
                    "size": v.size,
                });
                for field in ["artifactType", "annotations"] {
                    if let Some(value) = v.metadata.get(field).filter(|value| !value.is_null()) {
                        descriptor[field] = value.clone();
                    }
                }
                descriptor
            })
            .collect();
        let body = json!({ "schemaVersion": 2, "mediaType": INDEX_MEDIA_TYPE, "manifests": manifests });
        let mut response = Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, INDEX_MEDIA_TYPE);
        if filter.is_some() {
            response = response.header("oci-filters-applied", "artifactType");
        }
        Ok(response.body(Body::from(body.to_string())).expect("valid response"))
    }
}
