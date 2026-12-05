use axum::{Json, extract::Query};
use carrack_core::{auth::Action, search::PackageCursor};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Result, registry::Access};

const PAGE: usize = 500;

#[derive(Deserialize)]
pub struct SearchQuery {
    q: Option<String>,
    per_page: Option<usize>,
}

/// `cargo search`: crate names containing the query, ignoring case and
/// treating `-` and `_` alike, or every crate for an empty query. Reads only
/// the matching crates (through the name index), counting all of them for
/// `meta.total`.
pub async fn search(access: Access, Query(query): Query<SearchQuery>) -> Result<Json<Value>> {
    access.authorize(None, Action::Read)?;
    let needle = query.q.unwrap_or_default().trim().to_owned();
    let limit = query.per_page.unwrap_or(10).clamp(1, 100);
    let meta = &access.carrack.meta;
    let registries = [access.registry.id.clone()];
    let (mut total, mut found, mut after) = (0, Vec::new(), None::<PackageCursor>);
    loop {
        let page = if needle.is_empty() {
            meta.list_packages(&registries[0], after.as_ref().map(|c| c.name.as_str()), PAGE).await?
        } else {
            meta.search_packages(&registries, &needle, after.as_ref(), PAGE).await?
        };
        for package in &page {
            if access.ctx.principal.can(&access.registry, Some(&package.name), Action::Read) {
                total += 1;
                if found.len() < limit {
                    found.push(package.clone());
                }
            }
        }
        match page.last() {
            Some(last) if page.len() == PAGE => {
                after = Some(PackageCursor { name: last.name.clone(), id: last.id.clone() })
            }
            _ => break,
        }
    }
    let mut crates = Vec::with_capacity(found.len());
    for package in found {
        let versions = meta.list_versions(&package.id).await?;
        let max_version = versions
            .iter()
            .filter(|v| !v.yanked)
            .filter_map(|v| semver::Version::parse(&v.version).ok())
            .max()
            .map_or_else(|| "0.0.0".to_owned(), |v| v.to_string());
        crates.push(json!({ "name": package.name, "max_version": max_version, "description": null }));
    }
    Ok(Json(json!({ "crates": crates, "meta": { "total": total } })))
}
