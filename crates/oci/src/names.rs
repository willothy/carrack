/// A repository name split into Gantry's namespace: the first two components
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
        let ok = separator == "." || separator == "_" || separator == "__" || separator.bytes().all(|b| b == b'-');
        if !ok {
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
pub enum Route<'a> {
    Manifest(&'a str, &'a str),
    Blob(&'a str, &'a str),
    StartUpload(&'a str),
    Upload(&'a str, &'a str),
    Tags(&'a str),
    Referrers(&'a str, &'a str),
}

/// Parses the path after `/v2/`. Names contain slashes, so the operation is
/// found by its suffix.
pub fn route(path: &str) -> Option<Route<'_>> {
    if let Some(name) = path.strip_suffix("/tags/list") {
        return Some(Route::Tags(name));
    }
    if let Some(name) = path.strip_suffix("/blobs/uploads/").or_else(|| path.strip_suffix("/blobs/uploads")) {
        return Some(Route::StartUpload(name));
    }
    if let Some((name, id)) = path.rsplit_once("/blobs/uploads/") {
        return Some(Route::Upload(name, id));
    }
    if let Some((name, reference)) = path.rsplit_once("/manifests/") {
        return Some(Route::Manifest(name, reference));
    }
    if let Some((name, digest)) = path.rsplit_once("/blobs/") {
        return Some(Route::Blob(name, digest));
    }
    if let Some((name, digest)) = path.rsplit_once("/referrers/") {
        return Some(Route::Referrers(name, digest));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(route("a/b/c/manifests/latest"), Some(Route::Manifest("a/b/c", "latest")));
        assert_eq!(route("a/b/c/blobs/uploads/"), Some(Route::StartUpload("a/b/c")));
        assert_eq!(route("a/b/c/blobs/uploads/xyz"), Some(Route::Upload("a/b/c", "xyz")));
        assert_eq!(route("a/b/c/blobs/sha256:00"), Some(Route::Blob("a/b/c", "sha256:00")));
        assert_eq!(route("a/b/c/tags/list"), Some(Route::Tags("a/b/c")));
        assert_eq!(route("a/b/c/referrers/sha256:00"), Some(Route::Referrers("a/b/c", "sha256:00")));
        assert_eq!(route("a/b/manifests/x/manifests/y"), Some(Route::Manifest("a/b/manifests/x", "y")));
        assert_eq!(route("a/b/c"), None);
    }

    #[test]
    fn tags() {
        assert!(valid_tag("latest"));
        assert!(valid_tag("_v1.2-rc"));
        assert!(!valid_tag(".hidden"));
        assert!(!valid_tag(&"a".repeat(129)));
    }
}
