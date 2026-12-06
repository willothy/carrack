//! Module versions: canonical semantic versions with a `v`, where build
//! metadata may only be `+incompatible`, and pseudo-versions, which name a
//! commit by time and revision.

use std::{cmp::Ordering, sync::LazyLock};

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;

use crate::path;

/// `module.IsPseudoVersion`'s pattern.
static PSEUDO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v[0-9]+\.(0\.0-|\d+\.\d+-([^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
        .expect("valid pattern")
});

/// Parses `v1.2.3[-pre][+incompatible]`, refusing short forms (`v1.2`) and
/// other build metadata, which `module.CanonicalVersion` would rewrite.
pub fn parse(version: &str) -> Option<semver::Version> {
    let parsed = semver::Version::parse(version.strip_prefix('v')?).ok()?;
    match parsed.build.as_str() {
        "" | "incompatible" => Some(parsed),
        _ => None,
    }
}

pub fn is_pseudo(version: &str) -> bool {
    version.matches('-').count() >= 2 && parse(version).is_some() && PSEUDO.is_match(version)
}

/// The commit time a pseudo-version records.
pub fn pseudo_time(version: &str) -> Option<DateTime<Utc>> {
    if !is_pseudo(version) {
        return None;
    }
    let without_build = version.split('+').next().unwrap_or(version);
    let (rest, _revision) = without_build.rsplit_once('-')?;
    let timestamp = &rest[rest.len().checked_sub(14)?..];
    NaiveDateTime::parse_from_str(timestamp, "%Y%m%d%H%M%S").ok().map(|t| t.and_utc())
}

/// Orders versions as Go does, by semantic version precedence; versions that
/// do not parse sort first.
pub fn compare(a: &str, b: &str) -> Ordering {
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => a.cmp_precedence(&b),
        (a, b) => a.is_some().cmp(&b.is_some()),
    }
}

/// `module.Check` and `module.CanonicalVersion`: `version` is canonical and
/// its major version matches the path's suffix (`/v2` for v2, none for v0
/// and v1, or none with `+incompatible` for v2 and up).
pub fn check(module: &str, version: &str) -> Result<(), String> {
    path::check_module(module).map_err(|err| err.0)?;
    let parsed = parse(version).ok_or_else(|| {
        format!(
            "version {version:?} is not a canonical semantic version (vMAJOR.MINOR.PATCH[-PRERELEASE][+incompatible])"
        )
    })?;
    let major = format!("v{}", parsed.major);
    let incompatible = parsed.build.as_str() == "incompatible";
    let path_major = path::split_major(module).unwrap_or_default();
    let path_major = path_major.strip_suffix("-unstable").unwrap_or(path_major);
    if incompatible && (parsed.major < 2 || !path_major.is_empty()) {
        return Err(format!(
            "{module}@{version}: +incompatible is only for v2 and later of a module path without a major version suffix"
        ));
    }
    if version.starts_with("v0.0.0-") && path_major == ".v1" {
        return Ok(());
    }
    let expected = match path_major {
        "" if parsed.major <= 1 || incompatible => return Ok(()),
        "" => "v0 or v1".to_owned(),
        suffix if suffix[1..] == major => return Ok(()),
        suffix => suffix[1..].to_owned(),
    };
    Err(format!("{module}@{version}: invalid version: should be {expected}, not {major}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical() {
        for ok in ["v1.2.3", "v0.0.0-20261205120000-abcdef123456", "v2.0.0+incompatible", "v1.0.0-rc.1"] {
            assert!(parse(ok).is_some(), "{ok}");
        }
        for bad in ["1.2.3", "v1.2", "v1", "v01.2.3", "v1.2.3+build", "v1.2.3-01", "latest", "master"] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn pseudo_versions() {
        for (version, time) in [
            ("v0.0.0-20261205120000-abcdef123456", "2026-12-05T12:00:00Z"),
            ("v1.2.4-0.20191109021931-daa7c04131f5", "2019-11-09T02:19:31Z"),
            ("v1.2.4-pre.0.20191109021931-daa7c04131f5", "2019-11-09T02:19:31Z"),
            ("v2.0.1-0.20191109021931-daa7c04131f5+incompatible", "2019-11-09T02:19:31Z"),
        ] {
            assert!(is_pseudo(version), "{version}");
            assert_eq!(pseudo_time(version).unwrap().to_rfc3339(), time.replace('Z', "+00:00"));
        }
        for release in ["v1.2.3", "v1.2.3-pre", "v1.2.3-0.2019"] {
            assert!(!is_pseudo(release), "{release}");
        }
    }

    #[test]
    fn ordering() {
        let mut versions = ["v1.10.0", "v1.2.0", "v1.2.0-rc.1", "v0.0.0-20261205120000-abcdef123456", "bogus"];
        versions.sort_by(|a, b| compare(a, b));
        assert_eq!(versions, ["bogus", "v0.0.0-20261205120000-abcdef123456", "v1.2.0-rc.1", "v1.2.0", "v1.10.0"]);
    }

    #[test]
    fn majors() {
        assert!(check("example.com/m", "v1.0.0").is_ok());
        assert!(check("example.com/m", "v0.1.0").is_ok());
        assert!(check("example.com/m/v2", "v2.3.0").is_ok());
        assert!(check("example.com/m", "v3.0.0+incompatible").is_ok());
        assert!(check("gopkg.in/yaml.v3", "v3.0.1").is_ok());
        assert!(check("gopkg.in/check.v1", "v0.0.0-20161208181325-20d25e280405").is_ok());
        assert!(check("example.com/m", "v2.0.0").unwrap_err().contains("should be v0 or v1, not v2"));
        assert!(check("example.com/m/v2", "v1.0.0").unwrap_err().contains("should be v2, not v1"));
        assert!(check("example.com/m/v2", "v2.0.0+incompatible").unwrap_err().contains("+incompatible"));
        assert!(check("example.com/m", "v1.0.0+incompatible").unwrap_err().contains("+incompatible"));
        assert!(check("example.com/m", "v1.0").unwrap_err().contains("canonical"));
        assert!(check("example/m", "v1.0.0").unwrap_err().contains("missing dot"));
    }
}
