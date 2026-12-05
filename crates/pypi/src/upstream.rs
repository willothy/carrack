//! Pull-through caching of a PyPI-compatible index (`https://pypi.org/simple`).
//!
//! Project pages are documents cached with the registry's TTL, fetched as
//! PEP 691 JSON and served in whichever form the client asks for, with file
//! URLs pointing back at Carrack. A file is fetched from the URL the page
//! names (`files.pythonhosted.org` for PyPI) the first time it is
//! downloaded, checked against the page's SHA-256, and recorded as an
//! ordinary version. METADATA files are cached like pages and checked
//! against the page's `core-metadata` hash.

use std::collections::BTreeMap;

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use carrack_core::{
    Digest, Error,
    audit::{Actor, AuditRecord},
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, RegistryFormat, VersionRef},
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Credentials, Document, Fetched, Source},
};
use chrono::{DateTime, Utc};
use futures::{StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::{
    PypiError, Result,
    dist::{Dist, release_root},
    files,
    names::{Filename, Kind},
    registry::Access,
    simple::{self, File, Form, Project},
};

const ACCEPT_JSON: &str = "application/vnd.pypi.simple.v1+json";

#[derive(Deserialize)]
struct UpstreamPage {
    #[serde(default)]
    files: Vec<UpstreamFile>,
}

#[derive(Deserialize)]
struct UpstreamFile {
    filename: String,
    url: String,
    #[serde(default)]
    hashes: BTreeMap<String, String>,
    #[serde(rename = "requires-python", default)]
    requires_python: Option<String>,
    #[serde(rename = "core-metadata", default)]
    core_metadata: Option<Value>,
    #[serde(rename = "dist-info-metadata", default)]
    dist_info_metadata: Option<Value>,
    #[serde(default)]
    yanked: Option<Value>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(rename = "upload-time", default)]
    upload_time: Option<DateTime<Utc>>,
}

impl UpstreamFile {
    /// The metadata file's hashes: `true` lists none, `false` or nothing
    /// means there is no metadata file.
    fn core_metadata(&self) -> Option<BTreeMap<String, String>> {
        match self.core_metadata.as_ref().or(self.dist_info_metadata.as_ref())? {
            Value::Bool(true) => Some(BTreeMap::new()),
            Value::Object(hashes) => {
                Some(hashes.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned()))).collect())
            }
            _ => None,
        }
    }

    fn yanked(&self) -> Option<String> {
        match self.yanked.as_ref()? {
            Value::Bool(true) => Some(String::new()),
            Value::String(reason) => Some(reason.clone()),
            _ => None,
        }
    }
}

/// The upstream's page for `project`, and the URL its relative links resolve against.
struct Page {
    document: Document,
    url: Url,
    files: Vec<UpstreamFile>,
}

impl Page {
    fn file(&self, project: &str, filename: &str) -> Result<&UpstreamFile> {
        self.files
            .iter()
            .find(|f| f.filename == filename)
            .ok_or_else(|| PypiError::not_found(format!("file {filename} of project {project}")))
    }

    fn resolve(&self, url: &str) -> Result<Url> {
        Ok(self.url.join(url).map_err(|_| Error::upstream(format!("the upstream links an invalid URL {url:?}")))?)
    }
}

/// The registry's credentials when `url` is on the upstream index's own
/// origin; files on another host (`files.pythonhosted.org`) get none.
fn credentials_for(access: &Access, url: &Url) -> Result<Option<Credentials>, Error> {
    let index: Option<Url> = access.registry.upstream.as_ref().and_then(|u| u.url.parse().ok());
    match index.is_some_and(|index| index.origin() == url.origin()) {
        true => access.carrack.upstream.credentials(&access.registry),
        false => Ok(None),
    }
}

fn get(http: &outbound::Client, url: &Url, credentials: Option<Credentials>) -> Result<reqwest::RequestBuilder, Error> {
    let request = http.get(url.as_str()).map_err(Error::upstream)?;
    Ok(match credentials {
        Some(c) => request.basic_auth(c.username.as_deref().unwrap_or("__token__"), Some(c.password)),
        None => request,
    })
}

async fn page(access: &Access, project: &str) -> Result<Option<Page>, Error> {
    let upstream = access.registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    let url: Url = format!("{}/{project}/", upstream.url.trim_end_matches('/'))
        .parse()
        .map_err(|_| Error::upstream(format!("the upstream URL {} is invalid", upstream.url)))?;
    let credentials = credentials_for(access, &url)?;
    let target = url.clone();
    let key = format!("simple/{project}");
    let document = upstream::document(&access.carrack, &access.registry, &key, move |http| {
        Ok(get(http, &target, credentials)?.header(header::ACCEPT, ACCEPT_JSON))
    })
    .await?;
    let Some(document) = document else { return Ok(None) };
    let parsed: UpstreamPage = serde_json::from_slice(&document.body)
        .map_err(|err| Error::upstream(format!("{url} did not answer with PEP 691 JSON ({ACCEPT_JSON}): {err}")))?;
    Ok(Some(Page { document, url, files: parsed.files }))
}

fn with_status(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
    response
}

/// Serves a project's page. With the upstream down and nothing cached for
/// the project, the files cached so far are listed instead.
pub async fn project(access: &Access, name: &str, form: Form) -> Result<Response> {
    let page = match page(access, name).await {
        Ok(Some(page)) => page,
        Ok(None) => return Err(PypiError::not_found(format!("project {name}"))),
        Err(Error::Upstream(message)) => {
            tracing::warn!(project = name, error = %message, "upstream unavailable; serving the cached files");
            let package = access.carrack.meta.package(&access.registry.id, name).await?;
            let project = match &package {
                Some(package) => simple::hosted_project(access, package).await?,
                None => Project { name: name.to_owned(), files: Vec::new() },
            };
            if project.files.is_empty() {
                return Err(Error::Upstream(message).into());
            }
            return Ok(with_status(project.respond(form), CacheStatus::Stale));
        }
        Err(err) => return Err(err.into()),
    };
    let files = page
        .files
        .iter()
        .map(|file| File {
            filename: file.filename.clone(),
            url: access.file_url(name, &file.filename),
            hashes: file.hashes.clone(),
            requires_python: file.requires_python.clone(),
            core_metadata: file.core_metadata(),
            yanked: file.yanked(),
            size: file.size,
            upload_time: file.upload_time,
            version: Filename::parse(&file.filename, name).ok().map(|f| f.raw_version().to_owned()),
        })
        .collect();
    let project = Project { name: name.to_owned(), files };
    Ok(with_status(project.respond(form), page.document.status))
}

/// Fetches a file the cache does not have yet.
pub async fn download(access: &Access, project: &str, filename: &str) -> Result<Response> {
    let page = page(access, project).await?.ok_or_else(|| PypiError::not_found(format!("project {project}")))?;
    let file = page.file(project, filename)?;
    let sha256 = file.hashes.get("sha256").ok_or_else(|| {
        Error::upstream(format!("the upstream lists {filename} without a sha256 hash; refusing to cache it"))
    })?;
    let expected: Digest = format!("sha256:{}", sha256.to_ascii_lowercase())
        .parse()
        .map_err(|_| Error::upstream(format!("the upstream lists {filename} with an invalid sha256 {sha256:?}")))?;
    let url = page.resolve(&file.url)?;
    let credentials = credentials_for(access, &url)?;
    let parsed = Filename::parse(filename, project).ok();
    let release = parsed.as_ref().map(|f| f.version.clone());
    let dist = Dist {
        name: project.to_owned(),
        version: parsed.as_ref().map(|f| f.raw_version().to_owned()).unwrap_or_default(),
        filename: filename.to_owned(),
        packagetype: match parsed.map(|f| f.kind) {
            Some(Kind::Wheel) => "bdist_wheel".into(),
            _ => "sdist".into(),
        },
        requires_python: file.requires_python.clone(),
        sha256: expected.hex().to_owned(),
        core_metadata: file.core_metadata().and_then(|hashes| hashes.get("sha256").cloned()),
        summary: None,
        yanked_reason: None,
    };
    let meta = &access.carrack.meta;
    let package = meta.package(&access.registry.id, project).await?;
    let root = match &release {
        Some(release) => release_root(meta.as_ref(), package.as_ref(), release).await?,
        None => None,
    };

    let http = access.carrack.upstream.http.clone();
    let open = move || async move {
        let response = upstream::send(RegistryFormat::Pypi, get(&http, &url, credentials)?).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Err(Error::not_found(format!("{url}"))),
            status if status.is_success() => Ok(Source {
                size: response.content_length(),
                body: response.bytes_stream().map_err(|err| Error::upstream(outbound::describe(err))).boxed(),
            }),
            status => Err(Error::upstream(format!("{url} answered {status}"))),
        }
    };
    let wanted = expected.clone();
    let check = move |actual: &Digest, _: u64| match actual == &wanted {
        true => Ok(()),
        false => Err(Error::upstream(format!(
            "the upstream sent a file whose sha256 is {}, not the index's {}; refusing to cache it",
            actual.hex(),
            wanted.hex()
        ))),
    };
    let (carrack, registry) = (access.carrack.clone(), access.registry.clone());
    let target = format!("{}/{}/{project}@{filename}", access.org, access.registry.slug);
    let package_name = project.to_owned();
    let record = move |digest: Digest, size: u64| async move {
        let size = size as i64;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some("application/octet-stream".into()) };
        carrack.link_blob(&registry, &package_name, &link).await?;
        let audit = AuditRecord {
            org_id: Some(registry.org_id.clone()),
            actor: Actor::system(),
            action: "version.cache".to_owned(),
            target,
            details: json!({ "upstream": registry.upstream.as_ref().map(|u| &u.url), "size": size, "version": dist.version }),
            ip: None,
            user_agent: None,
        };
        let mut refs = vec![VersionRef { kind: RefKind::Blob, digest: digest.clone() }];
        if let Some(root) = root {
            refs.push(VersionRef { kind: RefKind::Subject, digest: root });
        }
        let publish = Publish {
            registry_id: registry.id.clone(),
            package_name,
            version: dist.filename.clone(),
            digest: Some(digest),
            size,
            metadata: json!(dist),
            refs,
            tags: Vec::new(),
            created_by: None,
        };
        carrack.meta.publish(&publish, &audit).await.map(drop)
    };
    let key = format!("{}/file/{project}/{filename}", access.registry.id);
    match upstream::fetch_blob(&access.carrack, key, Algorithm::Sha256, open, check, record).await? {
        Fetched::Streaming { size, body } => {
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(CACHE_HEADER, CacheStatus::Miss.as_str());
            if let Some(size) = size {
                response = response.header(header::CONTENT_LENGTH, size);
            }
            Ok(response.body(Body::from_stream(body)).expect("valid response"))
        }
        Fetched::Stored => Ok(with_status(files::serve(access, &expected).await?, CacheStatus::Miss)),
    }
}

/// Serves a file's METADATA, cached like a page and checked against the
/// page's hash.
pub async fn metadata(access: &Access, project: &str, filename: &str) -> Result<Response> {
    let missing = || PypiError::not_found(format!("metadata of {filename} in project {project}"));
    let page = page(access, project).await?.ok_or_else(missing)?;
    let file = page.file(project, filename)?;
    let hashes = file.core_metadata().ok_or_else(missing)?;
    let url = page.resolve(&format!("{}.metadata", file.url.split('#').next().unwrap_or_default()))?;
    let credentials = credentials_for(access, &url)?;
    let key = format!("metadata/{project}/{filename}");
    let document =
        upstream::document(&access.carrack, &access.registry, &key, move |http| get(http, &url, credentials))
            .await?
            .ok_or_else(missing)?;
    if let Some(expected) = hashes.get("sha256") {
        let actual = Digest::sha256(&document.body);
        if !actual.hex().eq_ignore_ascii_case(expected) {
            return Err(Error::upstream(format!(
                "the upstream's metadata of {filename} has sha256 {}, not the index's {expected}",
                actual.hex()
            ))
            .into());
        }
    }
    Ok(with_status(files::metadata_response(document.body), document.status))
}
