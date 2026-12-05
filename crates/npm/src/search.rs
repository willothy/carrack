//! `npm search`: `GET /-/v1/search?text=&size=&from=` in npmjs's response
//! shape, from the package name index. Results are the packages whose names
//! contain every word of the text (ignoring case, with `-` and `_` alike),
//! narrowed by a `scope:` qualifier, ordered by name, and only those the
//! caller can read. Other npmjs qualifiers (`keywords:`, `author:`, ...) are
//! ignored. A pull-through cache passes the search to its upstream.

use axum::{
    Json,
    response::{IntoResponse, Response},
};
use carrack_core::{
    auth::Action,
    model::{Package, Version},
    search::{PackageCursor, fold_name},
};
use chrono::{SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::{Handler, NpmError, Result};

/// Packages read from the index at a time.
const PAGE: usize = 500;
/// npmjs's largest page.
const MAX_SIZE: usize = 250;
/// Results are counted to `from` and beyond, so deep pages are bounded.
const MAX_FROM: usize = 10_000;

/// The words a name must contain, and the scope it must be in.
struct Terms {
    words: Vec<String>,
    scope: Option<String>,
}

impl Terms {
    fn parse(text: &str) -> Self {
        let mut terms = Terms { words: Vec::new(), scope: None };
        for word in text.split_whitespace() {
            match word.split_once(':') {
                Some(("scope", scope)) => terms.scope = Some(format!("@{}/", scope.trim_start_matches('@'))),
                Some(_) => {}
                None => terms.words.push(fold_name(word)),
            }
        }
        terms
    }

    /// The term the index looks up: the longest, which shares the fewest
    /// grams with other names.
    fn lookup(&self) -> Option<String> {
        let scope = self.scope.as_ref().map(|s| fold_name(s));
        self.words.iter().chain(&scope).max_by_key(|w| w.len()).cloned()
    }

    fn matches(&self, name: &str) -> bool {
        let folded = fold_name(name);
        self.words.iter().all(|w| folded.contains(w.as_str()))
            && self.scope.as_ref().is_none_or(|scope| name.starts_with(scope.as_str()))
    }
}

fn parameter(handler: &Handler<'_>, name: &str, default: usize) -> Result<usize> {
    handler.query.get(name).map_or(Ok(default), |v| {
        v.parse().map_err(|_| NpmError::invalid(format!("{name} must be a non-negative integer")))
    })
}

impl Handler<'_> {
    pub(crate) async fn search(&self) -> Result<Response> {
        self.require_registry(Action::Read)?;
        if self.registry.upstream.is_some() {
            return self.proxy_search().await;
        }
        let terms = Terms::parse(self.query.get("text").map_or("", String::as_str));
        let size = parameter(self, "size", 20)?.clamp(1, MAX_SIZE);
        let from = parameter(self, "from", 0)?.min(MAX_FROM);
        let meta = &self.carrack.meta;
        let registries = [self.registry.id.clone()];
        let lookup = terms.lookup();
        let (mut total, mut found, mut after) = (0, Vec::new(), None::<PackageCursor>);
        loop {
            let page = match &lookup {
                Some(lookup) => meta.search_packages(&registries, lookup, after.as_ref(), PAGE).await?,
                None => meta.list_packages(&self.registry.id, after.as_ref().map(|c| c.name.as_str()), PAGE).await?,
            };
            for package in &page {
                if terms.matches(&package.name)
                    && self.ctx.principal.can(self.registry, Some(&package.name), Action::Read)
                {
                    if total >= from && found.len() < size {
                        found.push(package.clone());
                    }
                    total += 1;
                }
            }
            match page.last() {
                Some(last) if page.len() == PAGE => {
                    after = Some(PackageCursor { name: last.name.clone(), id: last.id.clone() })
                }
                _ => break,
            }
        }
        let mut objects = Vec::with_capacity(found.len());
        for package in found {
            if let Some(version) = self.latest(&package).await? {
                objects.push(result(&package, &version));
            }
        }
        Ok(Json(json!({
            "objects": objects,
            "total": total,
            "time": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }))
        .into_response())
    }

    /// The version the `latest` dist-tag names, else the newest.
    async fn latest(&self, package: &Package) -> Result<Option<Version>> {
        let meta = &self.carrack.meta;
        if let Some(tag) = meta.tag(&package.id, "latest").await?
            && let Some(version) = meta.version(&package.id, &tag.version).await?
        {
            return Ok(Some(version));
        }
        Ok(meta.latest_versions(std::slice::from_ref(&package.id)).await?.into_iter().next())
    }
}

/// One search result in npmjs's shape. Every match scores the same: results
/// are ordered by name.
fn result(package: &Package, version: &Version) -> Value {
    let manifest = &version.metadata;
    let scope = package.name.strip_prefix('@').and_then(|s| s.split_once('/')).map_or("unscoped", |(scope, _)| scope);
    let mut links = serde_json::Map::new();
    if let Some(homepage) = manifest.get("homepage").and_then(Value::as_str) {
        links.insert("homepage".into(), json!(homepage));
    }
    for field in ["repository", "bugs"] {
        let url = manifest.get(field).and_then(|f| f.as_str().or_else(|| f.get("url").and_then(Value::as_str)));
        if let Some(url) = url {
            links.insert(field.into(), json!(url));
        }
    }
    let mut object = json!({
        "package": {
            "name": package.name,
            "scope": scope,
            "version": version.version,
            "description": manifest.get("description").cloned().unwrap_or(Value::Null),
            "keywords": manifest.get("keywords").filter(|k| k.is_array()).cloned().unwrap_or_else(|| json!([])),
            "date": version.created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            "links": links,
            "publisher": { "username": manifest["_npmUser"]["name"] },
            "maintainers": [],
        },
        "score": { "final": 1.0, "detail": { "quality": 1.0, "popularity": 1.0, "maintenance": 1.0 } },
        "searchScore": 1.0,
    });
    if let Some(message) = manifest.get("deprecated").and_then(Value::as_str) {
        object["flags"] = json!({ "deprecated": message });
    }
    object
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms() {
        let terms = Terms::parse("Hello  scope:@acme keywords:x");
        assert_eq!(terms.words, ["hello"]);
        assert_eq!(terms.lookup().as_deref(), Some("@acme/"));
        assert!(terms.matches("@acme/carrack-hello"));
        assert!(!terms.matches("carrack-hello"));
        assert!(!terms.matches("@acme/greet"));

        let terms = Terms::parse("carrack_HELLO");
        assert!(terms.matches("carrack-hello"));
        assert!(terms.matches("@acme/carrack-hello"));
        assert!(Terms::parse("").lookup().is_none());
        assert!(Terms::parse("").matches("anything"));
    }
}
