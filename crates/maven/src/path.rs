//! Paths of the Maven 2 repository layout:
//! `com/example/lib/1.0/lib-1.0.jar`, `com/example/lib/maven-metadata.xml`,
//! `com/example/lib/1.0-SNAPSHOT/maven-metadata.xml`, each with checksum
//! files beside it, and directories ending in `/`.

use crate::{MavenError, Result};

/// A checksum file's algorithm, by its extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl Checksum {
    pub const ALL: [Checksum; 4] = [Self::Md5, Self::Sha1, Self::Sha256, Self::Sha512];

    pub fn extension(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Splits `lib-1.0.jar.sha1` into `lib-1.0.jar` and SHA-1.
    fn strip(file: &str) -> Option<(&str, Self)> {
        let (base, extension) = file.rsplit_once('.')?;
        let checksum = Self::ALL.into_iter().find(|c| c.extension() == extension)?;
        (!base.is_empty()).then_some((base, checksum))
    }
}

/// A Maven coordinate without a version: the package name `group:artifact`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coordinates {
    pub group: String,
    pub artifact: String,
}

impl Coordinates {
    pub fn package(&self) -> String {
        format!("{}:{}", self.group, self.artifact)
    }

    /// The artifact's directory: `com/example/lib`.
    pub fn dir(&self) -> String {
        format!("{}/{}", self.group.replace('.', "/"), self.artifact)
    }
}

/// What a file path names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// `group/artifact/maven-metadata.xml`: the versions of an artifact.
    /// (A group's plugin metadata has the same shape of path.)
    ArtifactMetadata(Coordinates),
    /// `group/artifact/1.0-SNAPSHOT/maven-metadata.xml`: a snapshot's builds.
    SnapshotMetadata(Coordinates, String),
    /// `group/artifact/dir/file`: a file of a version.
    File { coordinates: Coordinates, dir: String, file: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// A directory, by its segments (none for the repository root).
    Listing(Vec<String>),
    /// A file, or with `Some`, its checksum file.
    File(Target, Option<Checksum>),
}

pub const METADATA: &str = "maven-metadata.xml";

impl Route {
    /// The route template for metrics and traces, naming no coordinates.
    pub fn template(&self) -> &'static str {
        match self {
            Self::Listing(_) => "/maven/{org}/{registry}/{dir}/",
            Self::File(Target::ArtifactMetadata(_), None) => {
                "/maven/{org}/{registry}/{group}/{artifact}/maven-metadata.xml"
            }
            Self::File(Target::ArtifactMetadata(_), Some(_)) => {
                "/maven/{org}/{registry}/{group}/{artifact}/maven-metadata.xml.{checksum}"
            }
            Self::File(Target::SnapshotMetadata(..), None) => {
                "/maven/{org}/{registry}/{group}/{artifact}/{version}/maven-metadata.xml"
            }
            Self::File(Target::SnapshotMetadata(..), Some(_)) => {
                "/maven/{org}/{registry}/{group}/{artifact}/{version}/maven-metadata.xml.{checksum}"
            }
            Self::File(Target::File { .. }, None) => "/maven/{org}/{registry}/{group}/{artifact}/{version}/{file}",
            Self::File(Target::File { .. }, Some(_)) => {
                "/maven/{org}/{registry}/{group}/{artifact}/{version}/{file}.{checksum}"
            }
        }
    }
}

/// Group ids, artifact ids, versions, and file names: letters, digits, and
/// `. _ - + ~`, never `.` or `..` alone.
fn validate(segment: &str) -> Result<()> {
    let valid = !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+~".contains(&b));
    if valid { Ok(()) } else { Err(MavenError::invalid(format!("invalid path segment {segment:?}"))) }
}

/// Parses the path below `/maven/{org}/{registry}/`.
pub fn route(path: &str) -> Result<Route> {
    let directory = path.is_empty() || path.ends_with('/');
    let segments: Vec<&str> =
        path.trim_end_matches('/').split('/').filter(|s| !path.is_empty() || !s.is_empty()).collect();
    for segment in &segments {
        validate(segment)?;
    }
    let owned = || segments.iter().map(|s| s.to_string()).collect();
    if directory {
        return Ok(Route::Listing(owned()));
    }
    let n = segments.len();
    let (last, checksum) = match Checksum::strip(segments[n - 1]) {
        Some((base, checksum)) => (base, Some(checksum)),
        None => (segments[n - 1], None),
    };
    // A group's segments hold no dots: `com/example` is group `com.example`, and
    // `com.example/` is not another spelling of it.
    let coordinates = |group: &[&str], artifact: &str| {
        if let Some(dotted) = group.iter().find(|s| s.contains('.')) {
            return Err(MavenError::invalid(format!(
                "group path segment {dotted:?} contains a dot; use one directory per part"
            )));
        }
        Ok(Coordinates { group: group.join("."), artifact: artifact.to_owned() })
    };
    let target = match n {
        _ if last == METADATA && n >= 4 && segments[n - 2].ends_with("-SNAPSHOT") => {
            Target::SnapshotMetadata(coordinates(&segments[..n - 3], segments[n - 3])?, segments[n - 2].to_owned())
        }
        _ if last == METADATA && n >= 3 => Target::ArtifactMetadata(coordinates(&segments[..n - 2], segments[n - 2])?),
        _ if n >= 4 => Target::File {
            coordinates: coordinates(&segments[..n - 3], segments[n - 3])?,
            dir: segments[n - 2].to_owned(),
            file: last.to_owned(),
        },
        _ => return Err(MavenError::not_found(format!("{path:?}: not a path of the Maven repository layout"))),
    };
    Ok(Route::File(target, checksum))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib() -> Coordinates {
        Coordinates { group: "com.example".into(), artifact: "lib".into() }
    }

    #[test]
    fn routes() {
        assert_eq!(route("").unwrap(), Route::Listing(vec![]));
        assert_eq!(route("com/example/").unwrap(), Route::Listing(vec!["com".into(), "example".into()]));
        assert_eq!(
            route("com/example/lib/1.0/lib-1.0.jar").unwrap(),
            Route::File(Target::File { coordinates: lib(), dir: "1.0".into(), file: "lib-1.0.jar".into() }, None)
        );
        assert_eq!(
            route("com/example/lib/1.0/lib-1.0.jar.asc.sha512").unwrap(),
            Route::File(
                Target::File { coordinates: lib(), dir: "1.0".into(), file: "lib-1.0.jar.asc".into() },
                Some(Checksum::Sha512)
            )
        );
        assert_eq!(
            route("com/example/lib/maven-metadata.xml").unwrap(),
            Route::File(Target::ArtifactMetadata(lib()), None)
        );
        assert_eq!(
            route("com/example/lib/1.0-SNAPSHOT/maven-metadata.xml.sha1").unwrap(),
            Route::File(Target::SnapshotMetadata(lib(), "1.0-SNAPSHOT".into()), Some(Checksum::Sha1))
        );
        assert_eq!(
            route("lib/maven-metadata.xml").unwrap_err().status,
            axum::http::StatusCode::NOT_FOUND,
            "an artifact needs a group"
        );
        for bad in [
            "com/../lib/1.0/x.jar",
            "com/%2e%2e/lib/1.0/x.jar",
            "com/%2E%2E%2F/lib/1.0/x.jar",
            "com/..%2f/lib/1.0/x.jar",
            "com//lib/1.0/x.jar",
            "com/ex ample/lib/1.0/x.jar",
            "com/ex%2f/lib/1/x",
            "com/./lib/1.0/x.jar",
            "com/lib/../maven-metadata.xml",
            "com/lib/1.0/..",
            "com/lib/1.0/lib-1.0.jar\\x",
            "com.example/lib/1.0/lib-1.0.jar",
            "com.example/lib/maven-metadata.xml",
        ] {
            assert!(route(bad).is_err(), "{bad}");
        }
    }
}
