//! Request paths and npm's naming rules.

use percent_encoding::percent_decode_str;

use crate::NpmError;

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    Ping,
    Whoami,
    /// `npm login` and `npm adduser`, and the user lookup (`GET
    /// /-/user/org.couchdb.user:{name}`) that `npm owner add|rm` starts with.
    Login,
    /// `/{name}` and `/{name}/-rev/{rev}`, with the revision the edit was
    /// made against.
    Packument(String, Option<String>),
    /// `/{name}/{version}`, where the version may also be a dist-tag.
    Version(String, String),
    /// `/{name}/-/{file}`, and `/{name}/-/{file}/-rev/{rev}` for deletes.
    Tarball(String, String, Option<String>),
    /// `/-/package/{name}/dist-tags` and `/-/package/{name}/dist-tags/{tag}`.
    DistTags(String, Option<String>),
    /// `/-/v1/search`.
    Search,
    /// `/-/npm/v1/security/advisories/bulk`, what `npm audit` asks first.
    Advisories,
    /// `/-/npm/v1/security/audits/quick` (and the older `audits`), which
    /// `npm audit` falls back to.
    QuickAudit,
    /// `/-/package/{name}/visibility`, read by `npm access get status`.
    Visibility(String),
    /// What `npm access` manages on npmjs (collaborators, teams, org and
    /// user package lists, publish settings), which Carrack grants decide.
    Access,
    /// `/-/_view/starredByUser`, read by `npm stars`.
    Stars,
}

impl Route {
    pub fn package(&self) -> Option<&str> {
        match self {
            Route::Packument(name, _)
            | Route::Version(name, _)
            | Route::Tarball(name, _, _)
            | Route::DistTags(name, _)
            | Route::Visibility(name) => Some(name),
            Route::Ping
            | Route::Whoami
            | Route::Login
            | Route::Search
            | Route::Advisories
            | Route::QuickAudit
            | Route::Access
            | Route::Stars => None,
        }
    }

    /// The route's path template, for metrics and traces.
    pub fn template(&self) -> &'static str {
        match self {
            Route::Ping => "/npm/{org}/{registry}/-/ping",
            Route::Whoami => "/npm/{org}/{registry}/-/whoami",
            Route::Login => "/npm/{org}/{registry}/-/user/{user}",
            Route::Packument(_, None) => "/npm/{org}/{registry}/{package}",
            Route::Packument(_, Some(_)) => "/npm/{org}/{registry}/{package}/-rev/{rev}",
            Route::Version(..) => "/npm/{org}/{registry}/{package}/{version}",
            Route::Tarball(_, _, None) => "/npm/{org}/{registry}/{package}/-/{file}",
            Route::Tarball(_, _, Some(_)) => "/npm/{org}/{registry}/{package}/-/{file}/-rev/{rev}",
            Route::DistTags(_, None) => "/npm/{org}/{registry}/-/package/{package}/dist-tags",
            Route::DistTags(_, Some(_)) => "/npm/{org}/{registry}/-/package/{package}/dist-tags/{tag}",
            Route::Search => "/npm/{org}/{registry}/-/v1/search",
            Route::Advisories => "/npm/{org}/{registry}/-/npm/v1/security/advisories/bulk",
            Route::QuickAudit => "/npm/{org}/{registry}/-/npm/v1/security/audits/quick",
            Route::Visibility(_) => "/npm/{org}/{registry}/-/package/{package}/visibility",
            Route::Access => "/npm/{org}/{registry}/-/access",
            Route::Stars => "/npm/{org}/{registry}/-/_view/starredByUser",
        }
    }
}

/// Parses the path below the registry mount. npm encodes a scoped name's
/// slash as `%2f`, but some clients send it raw, so names are decoded first
/// and a leading `@scope` segment takes the next segment with it.
pub fn route(path: &str) -> Result<Route, NpmError> {
    let path = percent_decode_str(path).decode_utf8().map_err(|_| NpmError::invalid("path is not UTF-8"))?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let unknown = || NpmError::not_found(format!("/{path}"));
    match segments.as_slice() {
        ["-", "ping"] => Ok(Route::Ping),
        ["-", "whoami"] => Ok(Route::Whoami),
        ["-", "v1", "search"] => Ok(Route::Search),
        ["-", "npm", "v1", "security", "advisories", "bulk"] => Ok(Route::Advisories),
        ["-", "npm", "v1", "security", "audits", "quick"] | ["-", "npm", "v1", "security", "audits"] => {
            Ok(Route::QuickAudit)
        }
        ["-", "_view", "starredByUser"] => Ok(Route::Stars),
        ["-", "org" | "user", _, "package"] | ["-", "team", ..] => Ok(Route::Access),
        ["-", "user", ..] | ["-", "v1", "login"] => Ok(Route::Login),
        ["-", "package", rest @ ..] => match split_name(rest).ok_or_else(unknown)? {
            (name, ["dist-tags"]) => Ok(Route::DistTags(name, None)),
            (name, ["dist-tags", tag]) => Ok(Route::DistTags(name, Some((*tag).to_owned()))),
            (name, ["visibility"]) => Ok(Route::Visibility(name)),
            (_, ["access" | "collaborators"]) => Ok(Route::Access),
            _ => Err(unknown()),
        },
        ["-", ..] => Err(unknown()),
        _ => {
            // npm unpublish builds the tarball delete from the tarball URL's
            // path relative to the registry, which repeats the mount prefix, so
            // the name is the one or two segments right before `-`.
            if let Some(i) = segments.iter().position(|s| *s == "-") {
                let name = match &segments[..i] {
                    [.., scope, name] if scope.starts_with('@') => format!("{scope}/{name}"),
                    [.., name] => (*name).to_owned(),
                    [] => return Err(unknown()),
                };
                return match &segments[i + 1..] {
                    [file] => Ok(Route::Tarball(name, (*file).to_owned(), None)),
                    [file, "-rev", rev] => Ok(Route::Tarball(name, (*file).to_owned(), Some((*rev).to_owned()))),
                    _ => Err(unknown()),
                };
            }
            match split_name(&segments).ok_or_else(unknown)? {
                (name, []) => Ok(Route::Packument(name, None)),
                (name, ["-rev", rev]) => Ok(Route::Packument(name, Some((*rev).to_owned()))),
                (name, [version]) => Ok(Route::Version(name, (*version).to_owned())),
                _ => Err(unknown()),
            }
        }
    }
}

fn split_name<'a, 'b>(segments: &'a [&'b str]) -> Option<(String, &'a [&'b str])> {
    match segments {
        [scope, name, rest @ ..] if scope.starts_with('@') => Some((format!("{scope}/{name}"), rest)),
        [name, rest @ ..] => Some(((*name).to_owned(), rest)),
        [] => None,
    }
}

/// npm's rules for new package names: at most 214 characters, URL-safe
/// lowercase parts that do not start with `.` or `_`, and an optional scope.
pub fn valid_name(name: &str) -> bool {
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with(['.', '_'])
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    };
    let bare = match name.strip_prefix('@').map(|scoped| scoped.split_once('/')) {
        None => name,
        Some(Some((scope, bare))) if valid_part(scope) => bare,
        Some(_) => return false,
    };
    name.len() <= 214 && valid_part(bare)
}

/// Dist-tags share a namespace with version ranges in `npm install name@x`,
/// so anything that starts like a version is refused.
pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !tag.trim_start_matches(['v', '=']).starts_with(|c: char| c.is_ascii_digit())
}

/// `name-1.0.0.tgz`, without the scope, as npmjs names tarballs.
pub fn tarball_file(name: &str, version: &str) -> String {
    let bare = name.rsplit('/').next().unwrap_or(name);
    format!("{bare}-{version}.tgz")
}

pub fn version_from_file<'a>(name: &str, file: &'a str) -> Option<&'a str> {
    let bare = name.rsplit('/').next().unwrap_or(name);
    file.strip_prefix(bare)?.strip_prefix('-')?.strip_suffix(".tgz")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let packument = |name: &str| Route::Packument(name.to_owned(), None);
        let tarball = |name: &str, file: &str| Route::Tarball(name.to_owned(), file.to_owned(), None);
        assert_eq!(route("-/ping").unwrap(), Route::Ping);
        assert_eq!(route("-/whoami").unwrap(), Route::Whoami);
        assert_eq!(route("-/user/org.couchdb.user:bob").unwrap(), Route::Login);
        assert_eq!(route("-/v1/login").unwrap(), Route::Login);
        assert_eq!(route("left-pad").unwrap(), packument("left-pad"));
        assert_eq!(route("left-pad/-rev/3-abc").unwrap(), Route::Packument("left-pad".into(), Some("3-abc".into())));
        assert_eq!(route("@acme%2fui").unwrap(), packument("@acme/ui"));
        assert_eq!(route("@acme%2Fui").unwrap(), packument("@acme/ui"));
        assert_eq!(route("@acme/ui").unwrap(), packument("@acme/ui"));
        assert_eq!(route("left-pad/-/left-pad-1.0.0.tgz").unwrap(), tarball("left-pad", "left-pad-1.0.0.tgz"));
        assert_eq!(route("@acme/ui/-/ui-1.0.0.tgz").unwrap(), tarball("@acme/ui", "ui-1.0.0.tgz"));
        assert_eq!(
            route("npm/acme/js/@acme/ui/-/ui-1.0.0.tgz/-rev/4-x").unwrap(),
            Route::Tarball("@acme/ui".into(), "ui-1.0.0.tgz".into(), Some("4-x".into())),
            "npm unpublish repeats the mount path"
        );
        assert_eq!(route("-/package/@acme%2fui/dist-tags").unwrap(), Route::DistTags("@acme/ui".into(), None));
        assert_eq!(
            route("-/package/left-pad/dist-tags/beta").unwrap(),
            Route::DistTags("left-pad".into(), Some("beta".into()))
        );
        assert_eq!(route("left-pad/1.0.0").unwrap(), Route::Version("left-pad".into(), "1.0.0".into()));
        assert_eq!(route("@acme%2fui/latest").unwrap(), Route::Version("@acme/ui".into(), "latest".into()));
        assert_eq!(route("-/v1/search").unwrap(), Route::Search);
        assert_eq!(route("-/npm/v1/security/advisories/bulk").unwrap(), Route::Advisories);
        assert_eq!(route("-/npm/v1/security/audits/quick").unwrap(), Route::QuickAudit);
        assert_eq!(route("-/user/bob/package").unwrap(), Route::Access);
        assert_eq!(route("-/org/acme/package").unwrap(), Route::Access);
        assert_eq!(route("-/team/acme/dev/package").unwrap(), Route::Access);
        assert_eq!(route("-/package/@acme%2fui/collaborators").unwrap(), Route::Access);
        assert_eq!(route("-/package/@acme%2fui/visibility").unwrap(), Route::Visibility("@acme/ui".into()));
        assert_eq!(route("-/_view/starredByUser").unwrap(), Route::Stars);
        assert!(route("-/npm/v1/security/other").is_err());
        assert!(route("left-pad/1.0.0/extra").is_err());
    }

    #[test]
    fn names_and_tags() {
        assert!(valid_name("left-pad"));
        assert!(valid_name("@acme/ui.kit"));
        assert!(!valid_name("Left-Pad"));
        assert!(!valid_name("_private"));
        assert!(!valid_name("@acme/"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(&"a".repeat(215)));
        assert!(valid_tag("latest"));
        assert!(valid_tag("next-2"));
        assert!(!valid_tag("1.x"));
        assert!(!valid_tag("v2"));
        assert!(!valid_tag("a/b"));
    }

    #[test]
    fn tarball_files() {
        assert_eq!(tarball_file("@acme/ui", "1.0.0-rc.1"), "ui-1.0.0-rc.1.tgz");
        assert_eq!(version_from_file("@acme/ui", "ui-1.0.0-rc.1.tgz"), Some("1.0.0-rc.1"));
        assert_eq!(version_from_file("left-pad", "left-pad-2.0.0.tgz"), Some("2.0.0"));
        assert_eq!(version_from_file("left-pad", "other-2.0.0.tgz"), None);
    }
}
