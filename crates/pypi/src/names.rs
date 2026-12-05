//! Project names and distribution filenames.

use crate::{PypiError, pep440::Version};

/// The PEP 503 normalized name: lowercase, with every run of `-`, `_`, and
/// `.` replaced by one `-`. Packages are stored under it.
pub fn normalize(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if separator && !normalized.is_empty() {
            normalized.push('-');
        }
        separator = false;
        normalized.push(c.to_ascii_lowercase());
    }
    normalized
}

/// The normalized name of a project named in a request path, refused unless
/// it is only lowercase letters and digits joined by single dashes, so
/// nothing but a project name reaches a package lookup or an upstream URL
/// (a percent-encoded `../` does not normalize to one).
pub fn project(name: &str) -> Result<String, PypiError> {
    let normalized = normalize(name);
    let valid = !normalized.is_empty()
        && normalized
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    if valid { Ok(normalized) } else { Err(PypiError::not_found(format!("project {name:?}"))) }
}

/// The sdist filename PEP 625 requires: the normalized name with
/// underscores, the normalized version, and `.tar.gz`.
pub fn sdist_filename(project: &str, version: &Version) -> String {
    format!("{}-{version}.tar.gz", project.replace('-', "_"))
}

/// Checks a project name against the core metadata rules: ASCII letters,
/// digits, `.`, `_`, and `-`, starting and ending with a letter or digit.
pub fn validate(name: &str) -> Result<(), PypiError> {
    let bytes = name.as_bytes();
    let valid = (1..=200).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    if valid {
        Ok(())
    } else {
        Err(PypiError::invalid(format!(
            "invalid project name {name:?}: use ASCII letters, digits, '.', '_', or '-', starting and ending with a \
             letter or digit"
        )))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Wheel,
    Sdist,
}

impl Kind {
    /// The `filetype` the upload API names it with.
    pub fn filetype(self) -> &'static str {
        match self {
            Self::Wheel => "bdist_wheel",
            Self::Sdist => "sdist",
        }
    }
}

/// A distribution filename, checked against its project.
#[derive(Debug)]
pub struct Filename<'a> {
    pub kind: Kind,
    pub version: Version,
    /// The `.dist-info` directory a wheel keeps its metadata in.
    pub dist_info: Option<String>,
    raw_version: &'a str,
}

impl<'a> Filename<'a> {
    /// Parses `{name}-{version}(-{build})?-{python}-{abi}-{platform}.whl` or
    /// `{name}-{version}.tar.gz` (or `.zip`), requiring the name to
    /// normalize to `project`.
    pub fn parse(filename: &'a str, project: &str) -> Result<Self, String> {
        let safe = !filename.starts_with('.')
            && filename.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'!'));
        if !safe {
            return Err(format!("invalid filename {filename:?}"));
        }
        if let Some(stem) = filename.strip_suffix(".whl") {
            let parts: Vec<&str> = stem.split('-').collect();
            if !matches!(parts.len(), 5 | 6) || parts.iter().any(|p| p.is_empty()) {
                return Err(format!(
                    "invalid wheel filename {filename:?}: expected {{name}}-{{version}}(-{{build}})?-{{python}}-{{abi}}-{{platform}}.whl"
                ));
            }
            if parts.len() == 6 && !parts[2].starts_with(|c: char| c.is_ascii_digit()) {
                return Err(format!("invalid wheel filename {filename:?}: the build tag must start with a digit"));
            }
            if normalize(parts[0]) != project {
                return Err(format!("wheel {filename:?} is not a distribution of project {project:?}"));
            }
            let version = Version::parse(parts[1])
                .ok_or_else(|| format!("wheel {filename:?} has an invalid version {:?}", parts[1]))?;
            let dist_info = Some(format!("{}-{}.dist-info", parts[0], parts[1]));
            return Ok(Self { kind: Kind::Wheel, version, dist_info, raw_version: parts[1] });
        }
        let stem = filename
            .strip_suffix(".tar.gz")
            .or_else(|| filename.strip_suffix(".zip"))
            .ok_or_else(|| format!("invalid filename {filename:?}: upload a wheel (.whl) or an sdist (.tar.gz)"))?;
        for (i, _) in stem.match_indices('-') {
            if normalize(&stem[..i]) != project {
                continue;
            }
            let raw_version = &stem[i + 1..];
            if let Some(version) = Version::parse(raw_version) {
                return Ok(Self { kind: Kind::Sdist, version, dist_info: None, raw_version });
            }
        }
        Err(format!("sdist {filename:?} is not named {{name}}-{{version}} for project {project:?}"))
    }

    /// The version as the filename writes it.
    pub fn raw_version(&self) -> &str {
        self.raw_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        for (raw, normal) in [
            ("Friendly-Bard", "friendly-bard"),
            ("FRIENDLY-BARD", "friendly-bard"),
            ("friendly.bard", "friendly-bard"),
            ("friendly_bard", "friendly-bard"),
            ("friendly--bard", "friendly-bard"),
            ("FrIeNdLy-._.-bArD", "friendly-bard"),
            ("zope.interface", "zope-interface"),
        ] {
            assert_eq!(normalize(raw), normal, "{raw}");
        }
    }

    #[test]
    fn checks_request_names() {
        assert_eq!(project("Zope.Interface").unwrap(), "zope-interface");
        for name in ["%2e%2e/", "../x", "a/b", "", "...", "caf\u{e9}", "a%2Fb", "a b"] {
            assert!(project(name).is_err(), "{name:?}");
        }
        assert_eq!(sdist_filename("my-pkg", &Version::parse("1.0-1").unwrap()), "my_pkg-1.0.post1.tar.gz");
    }

    #[test]
    fn validates_names() {
        for name in ["a", "Django", "zope.interface", "my_pkg-2"] {
            assert!(validate(name).is_ok(), "{name}");
        }
        for name in ["", "-a", "a-", "a b", "caf\u{e9}", "a/b", ".a"] {
            assert!(validate(name).is_err(), "{name}");
        }
    }

    #[test]
    fn parses_filenames() {
        let wheel = Filename::parse("My_Pkg-1.0.0-py3-none-any.whl", "my-pkg").unwrap();
        assert_eq!((wheel.kind, wheel.version.to_string()), (Kind::Wheel, "1.0.0".to_owned()));
        assert_eq!(wheel.dist_info.as_deref(), Some("My_Pkg-1.0.0.dist-info"));
        let built = Filename::parse("pkg-2.0-1abc-cp312-cp312-manylinux_2_17_x86_64.whl", "pkg").unwrap();
        assert_eq!(built.raw_version(), "2.0");
        let sdist = Filename::parse("my-pkg-1.0.post1.tar.gz", "my-pkg").unwrap();
        assert_eq!((sdist.kind, sdist.version.to_string()), (Kind::Sdist, "1.0.post1".to_owned()));
        assert_eq!(Filename::parse("my_pkg-1.0-1.tar.gz", "my-pkg").unwrap().version.to_string(), "1.0.post1");
        assert!(Filename::parse("my_pkg-1.0.zip", "my-pkg").is_ok());

        for (filename, project) in [
            ("other-1.0-py3-none-any.whl", "pkg"),
            ("pkg-1.0-py3-none.whl", "pkg"),
            ("pkg-1.0-x-py3-none-any.whl", "pkg"),
            ("pkg-notaversion-py3-none-any.whl", "pkg"),
            ("pkg-1.0.egg", "pkg"),
            ("pkg-1.0.tar.bz2", "pkg"),
            ("other-1.0.tar.gz", "pkg"),
            ("pkg.tar.gz", "pkg"),
            ("../pkg-1.0.tar.gz", "pkg"),
            (".pkg-1.0.tar.gz", "pkg"),
            ("pkg-1.0 .tar.gz", "pkg"),
        ] {
            assert!(Filename::parse(filename, project).is_err(), "{filename}");
        }
    }
}
