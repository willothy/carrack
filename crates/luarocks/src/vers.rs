//! LuaRocks version numbers and dependency constraints, as `luarocks.core.vers`
//! and `luarocks.queries` read them, so the server filters manifests the way
//! `luarocks-admin make-manifest` does.

use std::cmp::Ordering;

/// A parsed version: numeric components, with words such as `scm`, `rc`,
/// or `beta` weighted the way LuaRocks weighs them, and the rockspec
/// revision after the last `-`.
#[derive(Clone, Debug)]
pub struct Version {
    parts: Vec<f64>,
    revision: Option<u64>,
}

fn delta(word: &str) -> f64 {
    match word {
        "dev" => 120_000_000.0,
        "scm" => 110_000_000.0,
        "cvs" => 100_000_000.0,
        "rc" => -1_000.0,
        "pre" => -10_000.0,
        "beta" => -100_000.0,
        "alpha" => -1_000_000.0,
        other => f64::from(other.as_bytes()[0]) / 1000.0,
    }
}

impl Version {
    pub fn parse(text: &str) -> Self {
        let text = text.trim();
        let (mut rest, revision) = match text.rsplit_once('-') {
            Some((main, rev)) if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) => (main, rev.parse().ok()),
            _ => (text, None),
        };
        let mut parts: Vec<f64> = Vec::new();
        let mut i = 0;
        let separators = |s: &str| s.trim_start_matches(['.', '-', '_']).to_owned();
        while !rest.is_empty() {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                let number: f64 = rest[..digits].parse().unwrap_or(0.0);
                if let Some(slot) = parts.get_mut(i) {
                    *slot += number / 100_000.0;
                } else {
                    parts.push(number);
                }
                i += 1;
                rest = &rest[digits..];
            } else {
                let letters = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
                if letters == 0 {
                    parts.truncate(i);
                    parts.push(0.0);
                    break;
                }
                parts.truncate(i);
                parts.push(delta(&rest[..letters]));
                rest = &rest[letters..];
            }
            let trimmed = separators(rest);
            rest = &rest[rest.len() - trimmed.len()..];
        }
        Self { parts, revision }
    }

    fn cmp_parts(&self, other: &Self) -> Ordering {
        for i in 0..self.parts.len().max(other.parts.len()) {
            let (a, b) = (self.parts.get(i).copied().unwrap_or(0.0), other.parts.get(i).copied().unwrap_or(0.0));
            if a != b {
                return a.partial_cmp(&b).unwrap_or(Ordering::Equal);
            }
        }
        match (self.revision, other.revision) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => Ordering::Equal,
        }
    }

    fn equals(&self, other: &Self) -> bool {
        if self.parts.len() != other.parts.len() || self.parts != other.parts {
            return false;
        }
        match (self.revision, other.revision) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    /// `~>`: every component the constraint names matches.
    fn partial_match(&self, requested: &Self) -> bool {
        let same = requested.parts.iter().enumerate().all(|(i, r)| *r == self.parts.get(i).copied().unwrap_or(0.0));
        same && requested.revision.is_none_or(|r| Some(r) == self.revision)
    }
}

/// Orders version strings the way `luarocks.core.vers.compare_versions` does.
pub fn compare(a: &str, b: &str) -> Ordering {
    Version::parse(a).cmp_parts(&Version::parse(b))
}

/// Whether LuaRocks cannot tell two versions apart: neither sorts before the
/// other (`1.0-1` and `1.0.0-1`, `1.0-1` and `1.0-01`), so a client asking
/// for one may be given the other.
pub fn same(a: &str, b: &str) -> bool {
    compare(a, b) == Ordering::Equal
}

#[derive(Clone, Debug)]
pub struct Constraint {
    op: &'static str,
    version: Version,
}

/// A dependency string such as `lua >= 5.1, < 5.5`: the lowercased name and
/// its constraints.
#[derive(Clone, Debug)]
pub struct Dependency {
    pub name: String,
    pub constraints: Vec<Constraint>,
}

impl Dependency {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim_start();
        let name_len =
            text.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/')).count();
        let name = &text[..name_len];
        if name.is_empty() || name.matches('/').count() > 1 || name.ends_with('/') {
            return None;
        }
        let mut rest = text[name_len..].trim_start();
        let mut constraints = Vec::new();
        while !rest.is_empty() {
            rest = rest.strip_prefix('@').unwrap_or(rest);
            let op_len = rest.bytes().take_while(|b| b"<>=~!".contains(b)).count();
            let op = match &rest[..op_len] {
                "==" | "" | "=" => "==",
                "~=" | "!=" => "~=",
                ">" => ">",
                "<" => "<",
                ">=" => ">=",
                "<=" => "<=",
                "~>" => "~>",
                _ => return None,
            };
            rest = rest[op_len..].trim_start();
            let version_len =
                rest.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')).count();
            if version_len == 0 {
                return None;
            }
            constraints.push(Constraint { op, version: Version::parse(&rest[..version_len]) });
            rest = rest[version_len..].trim_start_matches([' ', '\t', ',']);
        }
        Some(Self { name: name.to_ascii_lowercase(), constraints })
    }

    pub fn matches(&self, version: &Version) -> bool {
        self.constraints.iter().all(|c| match c.op {
            "==" => version.equals(&c.version),
            "~=" => !version.equals(&c.version),
            ">" => c.version.cmp_parts(version) == Ordering::Less,
            "<" => version.cmp_parts(&c.version) == Ordering::Less,
            ">=" => version.cmp_parts(&c.version) != Ordering::Less,
            "<=" => c.version.cmp_parts(version) != Ordering::Less,
            _ => version.partial_match(&c.version),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lua_ok(dep: &str, lua: &str) -> bool {
        Dependency::parse(dep).unwrap().matches(&Version::parse(lua))
    }

    #[test]
    fn orders_like_luarocks() {
        let ordered =
            ["1.0alpha1-1", "1.0beta-1", "1.0rc1-1", "1.0-1", "1.0-2", "1.0.1-1", "1.10-1", "2-1", "scm-1", "dev-1"];
        for pair in ordered.windows(2) {
            assert_eq!(compare(pair[0], pair[1]), Ordering::Less, "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(compare("1.0-1", "1-1"), Ordering::Equal);
        assert_eq!(compare("1.0", "1.0-3"), Ordering::Equal);
    }

    #[test]
    fn lookalikes_are_the_same() {
        for (a, b) in [("1.0-1", "1.0.0-1"), ("1.0-1", "1.0-01"), ("1_0-1", "1.0-1"), ("1.0-1", "1.0.0.0-1")] {
            assert!(same(a, b), "{a} {b}");
        }
        for (a, b) in [("1.0-1", "1.0-2"), ("1.0-1", "1.0.1-1"), ("1.0-1", "1.0rc1-1"), ("1.0-1", "10-1")] {
            assert!(!same(a, b), "{a} {b}");
        }
    }

    #[test]
    fn constraints() {
        assert!(lua_ok("lua >= 5.1", "5.1"));
        assert!(lua_ok("lua >= 5.1, < 5.5", "5.4"));
        assert!(!lua_ok("lua >= 5.1, < 5.4", "5.4"));
        assert!(!lua_ok("lua >= 5.3", "5.1"));
        assert!(lua_ok("lua ~> 5.1", "5.1"));
        assert!(!lua_ok("lua ~> 5.1", "5.4"));
        assert!(lua_ok("lua == 5.4", "5.4"));
        assert!(lua_ok("lua 5.4", "5.4"));
        assert!(!lua_ok("lua ~= 5.4", "5.4"));
        assert!(lua_ok("lua > 5.1", "5.2"));
        assert!(lua_ok("lua <= 5.2", "5.2"));
        assert!(lua_ok("LUA", "5.2"));
        assert_eq!(Dependency::parse("LuaSocket >= 3.0").unwrap().name, "luasocket");
        assert!(Dependency::parse(">= 5.1").is_none());
        assert!(Dependency::parse("lua >== 5.1").is_none());
    }
}
