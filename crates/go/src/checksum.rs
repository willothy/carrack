//! The checksum database as Carrack uses it: looking up and verifying the
//! go.sum lines of what a pull-through cache fetches, and passing the
//! database through at `sumdb/<name>/` so go clients can verify through the
//! cache when they cannot reach the database themselves.

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use carrack_core::{
    Error,
    auth::Action,
    digest::Algorithm,
    model::RegistryFormat,
    outbound,
    upstream::{self, UpstreamEntry},
};
use chrono::Utc;
use futures::StreamExt;
use url::Url;

use crate::{
    GoError, Result,
    access::Access,
    path,
    sumdb::{self, Tile, Tree, Verifier},
};

/// The checksum database caches verify against (`CARRACK_GO_SUMDB`).
#[derive(Clone, Debug)]
pub struct SumDb {
    pub verifier: Verifier,
    pub url: Url,
}

/// The hashes go.sum records for a module version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sums {
    pub zip: Option<String>,
    pub go_mod: Option<String>,
}

/// `module.MatchPrefixPatterns`: whether a leading run of `module`'s path
/// elements matches one of the comma-separated globs, as GONOSUMDB does.
pub fn matches_prefix(patterns: &[String], module: &str) -> bool {
    patterns.iter().map(|p| p.trim().trim_end_matches('/')).filter(|p| !p.is_empty()).any(|pattern| {
        let elements = pattern.split('/').count();
        let mut prefix = module.split('/');
        let taken: Vec<&str> = prefix.by_ref().take(elements).collect();
        taken.len() == elements && pattern.split('/').zip(&taken).all(|(p, e)| glob(p.as_bytes(), e.as_bytes()))
    })
}

/// `path.Match` within one path element: `*` and `?`.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&pattern[1..], text) || (!text.is_empty() && glob(pattern, &text[1..])),
        (Some(b'?'), Some(_)) => glob(&pattern[1..], &text[1..]),
        (Some(p), Some(t)) if p == t => glob(&pattern[1..], &text[1..]),
        _ => false,
    }
}

/// The most Carrack reads of a checksum database answer (a record or a tile).
const MAX_SUMDB_RESPONSE: usize = 1 << 20;

/// Reads a response body, giving up as soon as it passes `limit` bytes.
pub async fn read_capped(response: reqwest::Response, limit: usize) -> std::result::Result<Bytes, Error> {
    let url = response.url().clone();
    let mut body = Vec::new();
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|err| Error::upstream(format!("reading {url}: {}", outbound::describe(err))))?;
        if body.len() + chunk.len() > limit {
            return Err(Error::upstream(format!("{url} sent more than {limit} bytes")));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(body))
}

/// GETs `url` through the outbound client, reading at most a checksum
/// database answer's worth of body.
pub async fn fetch(access: &Access, url: &str) -> std::result::Result<(StatusCode, Bytes), Error> {
    let request = access.carrack.upstream.http.get(url).map_err(Error::upstream)?;
    let response = upstream::send(RegistryFormat::Go, request).await?;
    let status = response.status();
    Ok((status, read_capped(response, MAX_SUMDB_RESPONSE).await?))
}

/// Whether `rest` is a path the checksum database serves: `latest`,
/// `lookup/<module>@<version>` with a valid module path and version, or a
/// tile (`tile/8/0/x001/234.p/5`, `tile/8/data/000`). Anything else, such
/// as `..` or encoded separators, never reaches the database.
fn database_path(rest: &str) -> bool {
    static TILE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^tile/[1-9][0-9]?/(data|[0-9]{1,2})/(x[0-9]{3}/)*[0-9]{3}(\.p/[1-9][0-9]{0,2})?$")
            .expect("valid pattern")
    });
    match rest.strip_prefix("lookup/").and_then(|r| r.rsplit_once('@')) {
        Some((module, version)) => path::unescape_module(module).is_ok() && path::unescape_version(version).is_ok(),
        None => rest == "latest" || TILE.is_match(rest),
    }
}

/// The go.sum hashes of `module@version` from the checksum database, once
/// the record is proven to be in the database's signed tree. `None` when no
/// database is configured or the module is exempt (`CARRACK_GO_NOSUMDB`).
/// Verified records are kept as upstream entries, so each is looked up once.
pub async fn sums(access: &Access, module: &str, version: &str) -> std::result::Result<Option<Sums>, Error> {
    let Some(db) = &access.config.sumdb else { return Ok(None) };
    if matches_prefix(&access.config.nosumdb, module) {
        return Ok(None);
    }
    let key = format!("sumdb/{module}@{version}");
    let carrack = &access.carrack;
    let cached = match carrack.meta.upstream_entry(&access.registry.id, &key).await? {
        Some(entry) => match carrack.blobs.read(&entry.digest).await {
            Ok(record) => Some(record),
            Err(Error::NotFound(_)) => None,
            Err(err) => return Err(err),
        },
        None => None,
    };
    let record = match cached {
        Some(record) => record,
        None => {
            let record = lookup(access, db, module, version).await?;
            let digest = carrack.blobs.put_bytes(record.clone(), Algorithm::Sha256).await?;
            let entry = UpstreamEntry {
                registry_id: access.registry.id.clone(),
                key,
                digest,
                size: record.len() as i64,
                etag: None,
                fetched_at: Utc::now(),
            };
            carrack.meta.put_upstream_entry(&entry).await?;
            // A sweep may have collected an identical, unreferenced object
            // between the write and the entry; now that the entry holds it, put it back.
            carrack.blobs.put_bytes(record.clone(), Algorithm::Sha256).await?;
            record
        }
    };
    let (zip, go_mod) = sumdb::sums(&record, module, version);
    Ok(Some(Sums { zip, go_mod }))
}

/// Looks up a record and proves it is in the tree the database signed.
async fn lookup(access: &Access, db: &SumDb, module: &str, version: &str) -> std::result::Result<Bytes, Error> {
    let base = db.url.as_str().trim_end_matches('/');
    let url = format!("{base}/lookup/{}@{}", path::escape(module), path::escape(version));
    let (status, body) = fetch(access, &url).await?;
    if !status.is_success() {
        let detail = String::from_utf8_lossy(&body);
        return Err(Error::upstream(format!(
            "the checksum database {} answered {status} for {module}@{version}: {}; refusing to cache it \
             (CARRACK_GO_NOSUMDB exempts private modules)",
            db.verifier.name,
            detail.trim()
        )));
    }
    let refuse =
        |err: String| Error::upstream(format!("{module}@{version}: checksum database {}: {err}", db.verifier.name));
    let (id, record, note) = sumdb::parse_lookup(&body).map_err(refuse)?;
    let text = db.verifier.open(note).map_err(refuse)?;
    let tree = Tree::parse(text).map_err(refuse)?;
    let tile = |tile: Tile| async move {
        let (status, data) = fetch(access, &format!("{base}/{}", tile.path())).await.map_err(|e| e.to_string())?;
        if status.is_success() {
            return Ok(data.to_vec());
        }
        // Old partial tiles may be gone once the tile is complete; a full
        // tile starts with the same hashes.
        let full = Tile { width: 256, ..tile };
        match fetch(access, &format!("{base}/{}", full.path())).await.map_err(|e| e.to_string())? {
            (status, data) if status.is_success() => Ok(data.to_vec()),
            (status, _) => Err(format!("{} answered {status}", tile.path())),
        }
    };
    sumdb::prove_record(&tree, id, record, tile).await.map_err(refuse)?;
    remember(access, db, tree, text, tile).await?;
    Ok(Bytes::copy_from_slice(record))
}

/// Keeps the newest tree head this cache has verified for the database (an
/// upstream entry, `sumdb-tree/<name>`), and accepts a tree that differs from
/// it only with a consistency proof: a larger tree must extend it and a
/// smaller one must be its prefix. A database that signed a forked view for
/// this cache is refused from then on. The check and the write hold a lease,
/// so replicas sharing the database advance the tree one at a time.
async fn remember<F, Fut>(
    access: &Access,
    db: &SumDb,
    tree: Tree,
    text: &[u8],
    tile: F,
) -> std::result::Result<(), Error>
where
    F: Fn(Tile) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<u8>, String>>,
{
    let carrack = &access.carrack;
    let lease = format!("go-sumdb/{}/{}", access.registry.id, db.verifier.name);
    let holder = carrack_core::model::new_id();
    let mut held = false;
    for _ in 0..100 {
        if carrack.meta.acquire_lease(&lease, &holder, chrono::TimeDelta::seconds(60)).await? {
            held = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if !held {
        return Err(Error::upstream(format!("checking {}'s tree head is busy; retry shortly", db.verifier.name)));
    }
    let result = async {
        let key = format!("sumdb-tree/{}", db.verifier.name);
        let stored = match carrack.meta.upstream_entry(&access.registry.id, &key).await? {
            Some(entry) => match carrack.blobs.read(&entry.digest).await {
                Ok(body) => Some(Tree::parse(&body).map_err(Error::internal)?),
                Err(Error::NotFound(_)) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let proven = match stored {
            Some(stored) if stored == tree => return Ok(()),
            Some(stored) if stored.size >= tree.size => {
                return sumdb::prove_consistency(&tree, &stored, &tile).await.map_err(|err| split_view(db, err));
            }
            Some(stored) => sumdb::prove_consistency(&stored, &tree, &tile).await.map_err(|err| split_view(db, err)),
            None => Ok(()),
        };
        proven?;
        let body = Bytes::copy_from_slice(text);
        let digest = carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
        let entry = UpstreamEntry {
            registry_id: access.registry.id.clone(),
            key,
            digest,
            size: body.len() as i64,
            etag: None,
            fetched_at: Utc::now(),
        };
        carrack.meta.put_upstream_entry(&entry).await?;
        carrack.blobs.put_bytes(body, Algorithm::Sha256).await?;
        Ok(())
    }
    .await;
    if let Err(err) = carrack.meta.release_lease(&lease, &holder).await {
        tracing::warn!(lease, error = %err, "releasing a lease failed; it expires on its own");
    }
    result
}

fn split_view(db: &SumDb, err: String) -> Error {
    tracing::error!(sumdb = db.verifier.name, error = %err, "the checksum database signed inconsistent trees");
    Error::upstream(format!(
        "checksum database {} signed a tree inconsistent with one it signed before ({err}); refusing to trust it",
        db.verifier.name
    ))
}

/// `sumdb/<name>/supported`, `/latest`, `/lookup/...`, and `/tile/...`:
/// the checksum database through a pull-through cache. Hosted registries
/// answer 404, which sends the go command to the next proxy or to the
/// database directly. Private registries ask for credentials (401) before
/// saying either, so nothing tells an anonymous caller what a registry is.
pub async fn proxy(access: &Access, name: &str, rest: &str) -> Result<Response> {
    // Before anything about the registry is told, including whether it is a cache.
    access.authorize(None, Action::Read)?;
    let db = match &access.config.sumdb {
        Some(db) if access.registry.upstream.is_some() && db.verifier.name == name => db,
        _ => {
            return Err(GoError::not_found(format!(
                "not found: this registry does not proxy checksum database {name}"
            )));
        }
    };
    if rest == "supported" {
        return Ok(Response::new(Body::empty()));
    }
    if !database_path(rest) {
        return Err(GoError::not_found(format!("not found: sumdb/{name}/{rest}")));
    }
    let url = format!("{}/{rest}", db.url.as_str().trim_end_matches('/'));
    let (status, body) = fetch(access, &url).await?;
    let content_type = if rest.starts_with("tile/") { "application/octet-stream" } else { "text/plain; charset=utf-8" };
    Ok(Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .expect("valid response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_paths() {
        for ok in [
            "latest",
            "lookup/rsc.io/quote@v1.5.2",
            "lookup/github.com/!azure/x@v1.0.0",
            "tile/8/0/000",
            "tile/8/1/x001/x234/067.p/5",
            "tile/8/data/x123/456",
        ] {
            assert!(database_path(ok), "{ok}");
        }
        for bad in [
            "lookup/../../etc@v1",
            "lookup/rsc.io/quote@..%2f..%2fx",
            "lookup/rsc.io/%2e%2e@v1.0.0",
            "tile/8/0/../../x",
            "tile/8/0/000/..",
            "tile/8/0/%2e%2e",
            "../latest",
            "latest/..",
            "",
        ] {
            assert!(!database_path(bad), "{bad}");
        }
    }

    #[test]
    fn prefix_patterns() {
        let patterns = vec!["corp.example".to_owned(), "*.internal/team".to_owned(), " github.com/acme/* ".to_owned()];
        for module in ["corp.example", "corp.example/x/y", "git.internal/team/a", "github.com/acme/tool/v2"] {
            assert!(matches_prefix(&patterns, module), "{module}");
        }
        for module in ["corp.example.com/x", "git.internal/other", "github.com/acme", "rsc.io/quote"] {
            assert!(!matches_prefix(&patterns, module), "{module}");
        }
        assert!(!matches_prefix(&[String::new()], "rsc.io/quote"));
    }
}
