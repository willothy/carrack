use axum::{
    Json,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::{Handler, OciError, Result};

impl Handler<'_> {
    /// Tags in lexical order, paginated with `n` and `last` and a `Link` header.
    pub(crate) async fn list_tags(&self) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::name_unknown)?;
        let limit = self.query.get("n").and_then(|n| n.parse::<usize>().ok()).unwrap_or(1000).min(10_000);
        let last = self.query.get("last").map(String::as_str);
        let mut tags =
            if limit == 0 { Vec::new() } else { self.carrack.meta.list_tags(&package.id, last, limit + 1).await? };
        let more = tags.len() > limit;
        tags.truncate(limit);
        let names: Vec<&str> = tags.iter().map(|t| t.name.as_str()).collect();
        let mut response = Json(json!({ "name": self.repo.name.full, "tags": names })).into_response();
        if more && let Some(last) = names.last() {
            let link = format!("</v2/{}/tags/list?n={limit}&last={last}>; rel=\"next\"", self.repo.name.full);
            response.headers_mut().insert(header::LINK, HeaderValue::from_str(&link).expect("valid link"));
        }
        Ok(response)
    }
}
