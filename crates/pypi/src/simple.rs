//! The Simple Repository API: PEP 503 HTML and PEP 691 JSON, chosen by the
//! `Accept` header (or `?format=`), with yanks (PEP 592), metadata files
//! (PEP 658 and 714), and sizes, upload times, and versions (PEP 700).

use std::collections::BTreeMap;

use axum::{
    extract::{Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::{
    auth::Action,
    model::{Package, Version},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{PypiError, Result, dist::Dist, names, pep440, registry::Access, upstream};

const JSON: &str = "application/vnd.pypi.simple.v1+json";
const HTML: &str = "application/vnd.pypi.simple.v1+html";
const API_VERSION: &str = "1.1";

#[derive(Deserialize)]
pub struct ProjectPath {
    project: String,
}

#[derive(Deserialize)]
pub struct Format {
    format: Option<String>,
}

/// The representation a client asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Json,
    Html,
    TextHtml,
}

impl Form {
    fn content_type(self) -> &'static str {
        match self {
            Self::Json => JSON,
            Self::Html => HTML,
            Self::TextHtml => "text/html; charset=utf-8",
        }
    }

    /// Picks the most preferred representation by quality; among equals,
    /// JSON, then versioned HTML, then `text/html`. No `Accept` gets
    /// `text/html`, as PEP 503 clients expect; nothing acceptable is 406.
    pub fn negotiate(headers: &HeaderMap, format: Option<&str>) -> Result<Self> {
        let accept = match format {
            Some(format) => format,
            None => headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or_default(),
        };
        if accept.trim().is_empty() {
            return Ok(Self::TextHtml);
        }
        let mut best: Option<(f32, u8, Self)> = None;
        for item in accept.split(',') {
            let mut params = item.split(';');
            let media = params.next().unwrap_or_default().trim().to_ascii_lowercase();
            let quality = params
                .find_map(|p| p.trim().strip_prefix("q=").and_then(|q| q.trim().parse::<f32>().ok()))
                .unwrap_or(1.0);
            let (form, rank) = match media.as_str() {
                JSON | "application/vnd.pypi.simple.latest+json" => (Self::Json, 3),
                HTML | "application/vnd.pypi.simple.latest+html" => (Self::Html, 2),
                "text/html" | "text/*" | "*/*" => (Self::TextHtml, 1),
                _ => continue,
            };
            if quality > 0.0 && best.is_none_or(|(q, r, _)| quality > q || (quality == q && rank > r)) {
                best = Some((quality, rank, form));
            }
        }
        best.map(|(_, _, form)| form).ok_or_else(|| {
            PypiError::new(StatusCode::NOT_ACCEPTABLE, format!("this index serves {JSON}, {HTML}, and text/html"))
        })
    }
}

/// A file as an index page lists it.
#[derive(Clone, Debug, Default)]
pub struct File {
    pub filename: String,
    pub url: String,
    pub hashes: BTreeMap<String, String>,
    pub requires_python: Option<String>,
    /// Hashes of the metadata file when there is one (empty when it has
    /// none listed).
    pub core_metadata: Option<BTreeMap<String, String>>,
    /// The reason, or an empty string, when the file is yanked.
    pub yanked: Option<String>,
    pub size: Option<u64>,
    pub upload_time: Option<DateTime<Utc>>,
    /// The release the file belongs to.
    pub version: Option<String>,
}

/// A project's index page.
#[derive(Clone, Debug)]
pub struct Project {
    pub name: String,
    pub files: Vec<File>,
}

impl Project {
    /// The releases the files belong to, oldest first, each once.
    fn versions(&self) -> Vec<String> {
        let mut versions: Vec<(pep440::Version, &str)> = self
            .files
            .iter()
            .filter_map(|f| f.version.as_deref())
            .filter_map(|v| pep440::Version::parse(v).map(|parsed| (parsed, v)))
            .collect();
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        versions.dedup_by(|a, b| a.0 == b.0);
        versions.into_iter().map(|(_, v)| v.to_owned()).collect()
    }

    fn json(&self) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|file| {
                let mut entry = Map::new();
                entry.insert("filename".into(), json!(file.filename));
                entry.insert("url".into(), json!(file.url));
                entry.insert("hashes".into(), json!(file.hashes));
                if let Some(requires) = &file.requires_python {
                    entry.insert("requires-python".into(), json!(requires));
                }
                let metadata = file.core_metadata.as_ref().map_or(json!(false), |hashes| match hashes.is_empty() {
                    true => json!(true),
                    false => json!(hashes),
                });
                entry.insert("core-metadata".into(), metadata.clone());
                entry.insert("dist-info-metadata".into(), metadata);
                let yanked = match file.yanked.as_deref() {
                    None => json!(false),
                    Some("") => json!(true),
                    Some(reason) => json!(reason),
                };
                entry.insert("yanked".into(), yanked);
                if let Some(size) = file.size {
                    entry.insert("size".into(), json!(size));
                }
                if let Some(at) = file.upload_time {
                    entry.insert("upload-time".into(), json!(at.to_rfc3339_opts(SecondsFormat::Micros, true)));
                }
                Value::Object(entry)
            })
            .collect();
        json!({
            "meta": { "api-version": API_VERSION },
            "name": self.name,
            "files": files,
            "versions": self.versions(),
        })
    }

    fn html(&self) -> String {
        let mut page = format!(
            "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"{API_VERSION}\">\n    \
             <title>Links for {name}</title>\n  </head>\n  <body>\n    <h1>Links for {name}</h1>\n",
            name = escape(&self.name)
        );
        for file in &self.files {
            let mut href = file.url.clone();
            if let Some((algorithm, hash)) = file.hashes.get_key_value("sha256").or_else(|| file.hashes.iter().next()) {
                href.push_str(&format!("#{algorithm}={hash}"));
            }
            page.push_str(&format!("    <a href=\"{}\"", escape(&href)));
            if let Some(requires) = &file.requires_python {
                page.push_str(&format!(" data-requires-python=\"{}\"", escape(requires)));
            }
            if let Some(hashes) = &file.core_metadata {
                let value = match hashes.get_key_value("sha256").or_else(|| hashes.iter().next()) {
                    Some((algorithm, hash)) => format!("{algorithm}={hash}"),
                    None => "true".to_owned(),
                };
                let value = escape(&value);
                page.push_str(&format!(" data-dist-info-metadata=\"{value}\" data-core-metadata=\"{value}\""));
            }
            if let Some(reason) = &file.yanked {
                page.push_str(&format!(" data-yanked=\"{}\"", escape(reason)));
            }
            page.push_str(&format!(">{}</a><br>\n", escape(&file.filename)));
        }
        page.push_str("  </body>\n</html>\n");
        page
    }

    pub fn respond(&self, form: Form) -> Response {
        let body = match form {
            Form::Json => self.json().to_string(),
            Form::Html | Form::TextHtml => self.html(),
        };
        respond(form, body)
    }
}

fn respond(form: Form, body: String) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(form.content_type()));
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache, private"));
    response
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// A version as its index page lists it.
pub fn hosted_file(access: &Access, project: &str, version: &Version) -> Option<File> {
    let dist = Dist::of(version)?;
    let core_metadata = dist.core_metadata.map(|hash| BTreeMap::from([("sha256".to_owned(), hash)]));
    Some(File {
        url: access.file_url(project, &dist.filename),
        hashes: BTreeMap::from([("sha256".to_owned(), dist.sha256)]),
        requires_python: dist.requires_python,
        core_metadata,
        yanked: version.yanked.then(|| dist.yanked_reason.unwrap_or_default()),
        size: u64::try_from(version.size).ok(),
        upload_time: Some(version.created_at),
        version: Some(dist.version),
        filename: dist.filename,
    })
}

/// The page of a package from the files Carrack has.
pub async fn hosted_project(access: &Access, package: &Package) -> Result<Project> {
    let versions = access.carrack.meta.list_versions(&package.id).await?;
    let files = versions.iter().filter_map(|v| hosted_file(access, &package.name, v)).collect();
    Ok(Project { name: package.name.clone(), files })
}

/// `/simple/`: the projects the caller can read. A pull-through cache lists
/// the projects it has cached.
pub async fn index(access: Access, headers: HeaderMap, Query(query): Query<Format>) -> Result<Response> {
    let form = Form::negotiate(&headers, query.format.as_deref())?;
    access.authorize(None, Action::Read)?;
    let mut projects = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = access.carrack.meta.list_packages(&access.registry.id, after.as_deref(), 1000).await?;
        let Some(last) = page.last() else { break };
        after = Some(last.name.clone());
        projects.extend(
            page.into_iter()
                .filter(|p| access.ctx.principal.can(&access.registry, Some(&p.name), Action::Read))
                .map(|p| p.name),
        );
    }
    let body = match form {
        Form::Json => {
            let projects: Vec<Value> = projects.iter().map(|name| json!({ "name": name })).collect();
            json!({ "meta": { "api-version": API_VERSION }, "projects": projects }).to_string()
        }
        Form::Html | Form::TextHtml => {
            let mut page = format!(
                "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"{API_VERSION}\">\n    \
                 <title>Simple index</title>\n  </head>\n  <body>\n"
            );
            for name in &projects {
                page.push_str(&format!("    <a href=\"{name}/\">{name}</a><br>\n", name = escape(name)));
            }
            page.push_str("  </body>\n</html>\n");
            page
        }
    };
    Ok(respond(form, body))
}

/// `/simple` without the trailing slash.
pub async fn index_slash(access: Access) -> Redirect {
    Redirect::permanent(&format!("{}/simple/", access.base_url()))
}

/// `/simple/{project}` without the trailing slash.
pub async fn project_slash(access: Access, Path(ProjectPath { project }): Path<ProjectPath>) -> Result<Redirect> {
    Ok(Redirect::permanent(&format!("{}/simple/{}/", access.base_url(), names::project(&project)?)))
}

/// `/simple/{project}/`. Other spellings of a name redirect to its
/// normalized URL, as PEP 503 allows.
pub async fn project(
    access: Access,
    Path(ProjectPath { project }): Path<ProjectPath>,
    headers: HeaderMap,
    Query(query): Query<Format>,
) -> Result<Response> {
    let form = Form::negotiate(&headers, query.format.as_deref())?;
    let name = names::project(&project)?;
    if name != project {
        let mut location = format!("{}/simple/{name}/", access.base_url());
        if let Some(format) = &query.format {
            location.push_str(&format!(
                "?format={}",
                percent_encoding::utf8_percent_encode(format, percent_encoding::NON_ALPHANUMERIC)
            ));
        }
        return Ok(Redirect::permanent(&location).into_response());
    }
    if access.registry.upstream.is_some() {
        return upstream::project(&access, &name, form).await;
    }
    let package = access.find_project(&name, Action::Read).await?;
    Ok(hosted_project(&access, &package).await?.respond(form))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accept(value: &str) -> Result<Form> {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, value.parse().unwrap());
        Form::negotiate(&headers, None)
    }

    #[test]
    fn negotiates() {
        assert_eq!(Form::negotiate(&HeaderMap::new(), None).unwrap(), Form::TextHtml);
        let pip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";
        assert_eq!(accept(pip).unwrap(), Form::Json);
        assert_eq!(accept("text/html").unwrap(), Form::TextHtml);
        assert_eq!(accept("*/*").unwrap(), Form::TextHtml);
        assert_eq!(accept("application/vnd.pypi.simple.latest+html").unwrap(), Form::Html);
        assert_eq!(accept("text/html, application/vnd.pypi.simple.v1+json").unwrap(), Form::Json);
        assert_eq!(accept("application/vnd.pypi.simple.v1+json;q=0.5, text/html").unwrap(), Form::TextHtml);
        assert_eq!(accept("application/vnd.pypi.simple.v1+json;q=0, text/html;q=0.2").unwrap(), Form::TextHtml);
        assert_eq!(accept("application/json").unwrap_err().status, StatusCode::NOT_ACCEPTABLE);
        assert_eq!(accept("application/vnd.pypi.simple.v2+json").unwrap_err().status, StatusCode::NOT_ACCEPTABLE);
        let query = Form::negotiate(&HeaderMap::new(), Some(JSON)).unwrap();
        assert_eq!(query, Form::Json);
    }

    fn project() -> Project {
        let file = File {
            filename: "demo-1.0-py3-none-any.whl".into(),
            url: "https://r.example/pypi/acme/py/files/demo/demo-1.0-py3-none-any.whl".into(),
            hashes: BTreeMap::from([("sha256".into(), "ab".into())]),
            requires_python: Some(">=3.9".into()),
            core_metadata: Some(BTreeMap::from([("sha256".into(), "cd".into())])),
            yanked: Some("broken <build>".into()),
            size: Some(10),
            upload_time: Some(DateTime::from_timestamp(1_700_000_000, 5_000).unwrap()),
            version: Some("1.0".into()),
        };
        let sdist = File {
            filename: "demo-0.9.tar.gz".into(),
            url: "https://r.example/pypi/acme/py/files/demo/demo-0.9.tar.gz".into(),
            hashes: BTreeMap::from([("sha256".into(), "ef".into())]),
            version: Some("0.9".into()),
            ..File::default()
        };
        Project { name: "demo".into(), files: vec![file, sdist] }
    }

    #[test]
    fn renders_html() {
        let html = project().html();
        assert!(html.contains(r#"<meta name="pypi:repository-version" content="1.1">"#));
        assert!(html.contains(
            "<a href=\"https://r.example/pypi/acme/py/files/demo/demo-1.0-py3-none-any.whl#sha256=ab\" \
             data-requires-python=\"&gt;=3.9\" data-dist-info-metadata=\"sha256=cd\" data-core-metadata=\"sha256=cd\" \
             data-yanked=\"broken &lt;build&gt;\">demo-1.0-py3-none-any.whl</a><br>"
        ));
        assert!(html.contains("demo-0.9.tar.gz#sha256=ef\">demo-0.9.tar.gz</a>"));
    }

    #[test]
    fn renders_json() {
        assert_eq!(
            project().json(),
            json!({
                "meta": { "api-version": "1.1" },
                "name": "demo",
                "files": [
                    {
                        "filename": "demo-1.0-py3-none-any.whl",
                        "url": "https://r.example/pypi/acme/py/files/demo/demo-1.0-py3-none-any.whl",
                        "hashes": { "sha256": "ab" },
                        "requires-python": ">=3.9",
                        "core-metadata": { "sha256": "cd" },
                        "dist-info-metadata": { "sha256": "cd" },
                        "yanked": "broken <build>",
                        "size": 10,
                        "upload-time": "2023-11-14T22:13:20.000005Z"
                    },
                    {
                        "filename": "demo-0.9.tar.gz",
                        "url": "https://r.example/pypi/acme/py/files/demo/demo-0.9.tar.gz",
                        "hashes": { "sha256": "ef" },
                        "core-metadata": false,
                        "dist-info-metadata": false,
                        "yanked": false
                    }
                ],
                "versions": ["0.9", "1.0"]
            })
        );
    }
}
