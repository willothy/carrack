use carrack_core::Digest;

use crate::OciError;

/// A repository name split into Carrack's namespace: the first two components
/// pick the org and registry, the rest is the package name.
#[derive(Debug, PartialEq, Eq)]
pub struct RepoName<'a> {
    pub full: &'a str,
    pub org: &'a str,
    pub registry: &'a str,
    pub package: &'a str,
}

pub fn split(full: &str) -> Option<RepoName<'_>> {
    if full.len() > 255 || !full.split('/').all(valid_component) {
        return None;
    }
    let mut parts = full.splitn(3, '/');
    let (org, registry, package) = (parts.next()?, parts.next()?, parts.next()?);
    Some(RepoName { full, org, registry, package })
}

/// One path component per the distribution spec:
/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`.
fn valid_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if bytes.is_empty() || !alnum(&bytes[0]) || !alnum(&bytes[bytes.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if alnum(&bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !alnum(&bytes[i]) {
            i += 1;
        }
        let separator = &component[start..i];
        if !(separator == "." || separator == "_" || separator == "__" || separator.bytes().all(|b| b == b'-')) {
            return false;
        }
    }
    true
}

pub fn valid_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reference<'a> {
    Tag(&'a str),
    Digest(Digest),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Route<'a> {
    Manifest(&'a str, Reference<'a>),
    Blob(&'a str, Digest),
    StartUpload(&'a str),
    Upload(&'a str, &'a str),
    Tags(&'a str),
    Referrers(&'a str, Digest),
}

impl<'a> Route<'a> {
    pub fn name(&self) -> &'a str {
        match self {
            Route::Manifest(name, _)
            | Route::Blob(name, _)
            | Route::StartUpload(name)
            | Route::Upload(name, _)
            | Route::Tags(name)
            | Route::Referrers(name, _) => name,
        }
    }

    /// The route's path template, for metrics and traces.
    pub fn template(&self) -> &'static str {
        match self {
            Route::Manifest(..) => "/v2/{name}/manifests/{reference}",
            Route::Blob(..) => "/v2/{name}/blobs/{digest}",
            Route::StartUpload(_) => "/v2/{name}/blobs/uploads/",
            Route::Upload(..) => "/v2/{name}/blobs/uploads/{session}",
            Route::Tags(_) => "/v2/{name}/tags/list",
            Route::Referrers(..) => "/v2/{name}/referrers/{digest}",
        }
    }
}

/// Parses the path after `/v2/`. Names contain slashes, so the operation is
/// found by its suffix.
pub fn route(path: &str) -> Result<Route<'_>, OciError> {
    let digest = |value: &str| -> Result<Digest, OciError> {
        value.parse().map_err(|err: carrack_core::Error| OciError::digest_invalid(err.to_string()))
    };
    if let Some(name) = path.strip_suffix("/tags/list") {
        return Ok(Route::Tags(name));
    }
    if let Some(name) = path.strip_suffix("/blobs/uploads/").or_else(|| path.strip_suffix("/blobs/uploads")) {
        return Ok(Route::StartUpload(name));
    }
    if let Some((name, id)) = path.rsplit_once("/blobs/uploads/") {
        return Ok(Route::Upload(name, id));
    }
    if let Some((name, reference)) = path.rsplit_once("/manifests/") {
        let reference =
            if reference.contains(':') { Reference::Digest(digest(reference)?) } else { Reference::Tag(reference) };
        return Ok(Route::Manifest(name, reference));
    }
    if let Some((name, value)) = path.rsplit_once("/blobs/") {
        return Ok(Route::Blob(name, digest(value)?));
    }
    if let Some((name, value)) = path.rsplit_once("/referrers/") {
        return Ok(Route::Referrers(name, digest(value)?));
    }
    Err(OciError::name_unknown())
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn names() {
        assert_eq!(
            split("acme/containers/team/api"),
            Some(RepoName {
                full: "acme/containers/team/api",
                org: "acme",
                registry: "containers",
                package: "team/api"
            })
        );
        assert!(split("acme/containers").is_none());
        assert!(split("acme/containers/App").is_none());
        assert!(split("acme/containers/a..b").is_none());
        assert!(split("acme/containers/a__b-c---d.e").is_some());
        assert!(split("acme/containers/a___b").is_none());
        assert!(split("acme/containers/-a").is_none());
        assert!(split("acme//a").is_none());
    }

    #[test]
    fn routes() {
        let d: Digest = D.parse().unwrap();
        assert_eq!(route("a/b/c/manifests/latest").unwrap(), Route::Manifest("a/b/c", Reference::Tag("latest")));
        assert_eq!(
            route(&format!("a/b/c/manifests/{D}")).unwrap(),
            Route::Manifest("a/b/c", Reference::Digest(d.clone()))
        );
        assert_eq!(route("a/b/c/blobs/uploads/").unwrap(), Route::StartUpload("a/b/c"));
        assert_eq!(route("a/b/c/blobs/uploads/xyz").unwrap(), Route::Upload("a/b/c", "xyz"));
        assert_eq!(route(&format!("a/b/c/blobs/{D}")).unwrap(), Route::Blob("a/b/c", d.clone()));
        assert_eq!(route("a/b/c/tags/list").unwrap(), Route::Tags("a/b/c"));
        assert_eq!(route(&format!("a/b/c/referrers/{D}")).unwrap(), Route::Referrers("a/b/c", d));
        assert_eq!(
            route("a/b/manifests/x/manifests/y").unwrap(),
            Route::Manifest("a/b/manifests/x", Reference::Tag("y"))
        );
        assert_eq!(route("a/b/c/blobs/sha256:00").unwrap_err().code, "DIGEST_INVALID");
        assert_eq!(route("a/b/c").unwrap_err().code, "NAME_UNKNOWN");
    }

    #[test]
    fn tags() {
        assert!(valid_tag("latest"));
        assert!(valid_tag("_v1.2-rc"));
        assert!(!valid_tag(".hidden"));
        assert!(!valid_tag(&"a".repeat(129)));
    }
}
