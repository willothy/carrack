//! Directory listings, for people and tools that browse the repository.
//!
//! A directory is read every way the layout allows: as a group (its
//! subgroups and artifacts), as an artifact (its versions), and as a version
//! (its files). Nothing scans the registry: subgroups come from probing the
//! package names in order, one lookup per name, skipping past each segment
//! found, and artifacts, versions, and files from their own package.

use std::collections::BTreeSet;

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use carrack_core::auth::Action;

use crate::{
    MavenError, Result,
    access::Access,
    download::versions,
    files::Files,
    metadata::dir_of,
    path::{Checksum, Coordinates, METADATA},
};

/// Listings stop after this many entries.
const LIMIT: usize = 1000;

pub async fn list(access: &Access, segments: &[String]) -> Result<Response> {
    access.authorize(None, Action::Read)?;
    let mut entries = BTreeSet::new();
    let group = segments.join(".");
    groups(access, &group, &mut entries).await?;
    if segments.len() >= 2 {
        let (artifact, group) = segments.split_last().expect("two segments");
        let coordinates = Coordinates { group: group.join("."), artifact: artifact.clone() };
        if access.reads(&coordinates.package()) {
            let versions = versions(access, &coordinates).await?;
            let dirs: Vec<String> = versions
                .iter()
                .filter(|v| !Files::of(&v.metadata).files.is_empty())
                .map(|v| format!("{}/", dir_of(&v.version)))
                .collect();
            if !dirs.is_empty() {
                entries.extend(dirs);
                with_checksums(&mut entries, METADATA);
            }
        }
    }
    if segments.len() >= 3 {
        let n = segments.len();
        let coordinates = Coordinates { group: segments[..n - 2].join("."), artifact: segments[n - 2].clone() };
        let dir = &segments[n - 1];
        if access.reads(&coordinates.package()) {
            for version in versions(access, &coordinates).await? {
                if dir_of(&version.version) != *dir {
                    continue;
                }
                for name in Files::of(&version.metadata).files.into_keys() {
                    with_checksums(&mut entries, &name);
                }
                if version.version != *dir {
                    with_checksums(&mut entries, METADATA);
                }
            }
        }
    }
    if entries.is_empty() && !segments.is_empty() {
        return Err(MavenError::not_found(format!("{}/", segments.join("/"))));
    }
    let title = format!(
        "/maven/{}/{}/{}",
        access.org,
        access.registry.slug,
        segments.iter().map(|s| format!("{s}/")).collect::<String>()
    );
    let mut html =
        format!("<!DOCTYPE html>\n<html><head><title>{title}</title></head><body>\n<h1>{title}</h1>\n<pre>\n");
    if !segments.is_empty() {
        html += "<a href=\"../\">../</a>\n";
    }
    for entry in entries.iter().take(LIMIT) {
        html += &format!("<a href=\"{entry}\">{entry}</a>\n");
    }
    html += "</pre>\n</body></html>\n";
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .expect("valid response"))
}

fn with_checksums(entries: &mut BTreeSet<String>, name: &str) {
    entries.insert(name.to_owned());
    for checksum in Checksum::ALL {
        entries.insert(format!("{name}.{}", checksum.extension()));
    }
}

/// Adds what the group `group` (empty for the root) holds: the next segment
/// of every package name below it, as directories. Each probe reads the
/// first name after a cursor; after finding segment `s`, the cursor skips
/// every name continuing `s` with the same separator, so a listing costs two
/// lookups per entry whatever the registry holds. `\u{7f}` sorts after every
/// character a Maven name may contain.
async fn groups(access: &Access, group: &str, entries: &mut BTreeSet<String>) -> Result<()> {
    let prefix = if group.is_empty() { String::new() } else { format!("{group}.") };
    let artifacts = format!("{group}:");
    for prefix in [prefix, artifacts].into_iter().filter(|p| p != ":") {
        let mut after = prefix.clone();
        while entries.len() < LIMIT {
            let page = access.carrack.meta.list_packages(&access.registry.id, Some(&after), 1).await?;
            let Some(package) = page.first() else { break };
            let Some(rest) = package.name.strip_prefix(&prefix) else { break };
            let end = rest.find(['.', ':']).unwrap_or(rest.len());
            let segment = &rest[..end];
            if access.reads(&package.name) && !segment.is_empty() {
                entries.insert(format!("{segment}/"));
            }
            after = match rest[end..].chars().next() {
                Some(separator) => format!("{prefix}{segment}{separator}\u{7f}"),
                None => package.name.clone(),
            };
        }
    }
    Ok(())
}
