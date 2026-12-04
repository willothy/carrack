use axum::{Json, extract::Query};
use gantry_core::auth::Action;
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
/// treating `-` and `_` alike. Scans the registry's package list, which is
/// fine at private-registry sizes.
pub async fn search(access: Access, Query(query): Query<SearchQuery>) -> Result<Json<Value>> {
    access.authorize(None, Action::Read)?;
    let needle = query.q.unwrap_or_default().to_ascii_lowercase().replace('_', "-");
    let limit = query.per_page.unwrap_or(10).clamp(1, 100);
    let meta = &access.gantry.meta;
    let (mut total, mut found, mut after) = (0, Vec::new(), None);
    loop {
        let page = meta.list_packages(&access.registry.id, after.as_deref(), PAGE).await?;
        for package in &page {
            if package.name.to_ascii_lowercase().replace('_', "-").contains(&needle)
                && access.ctx.principal.can(&access.registry, Some(&package.name), Action::Read)
            {
                total += 1;
                if found.len() < limit {
                    found.push(package.clone());
                }
            }
        }
        if page.len() < PAGE {
            break;
        }
        after = page.last().map(|p| p.name.clone());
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
