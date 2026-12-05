//! Module paths, versions in URLs, and file paths, as `golang.org/x/mod/module`
//! checks them.
//!
//! The proxy protocol case-encodes paths and versions: each uppercase letter
//! becomes `!` and its lowercase form, so `github.com/Azure/x` is served at
//! `github.com/!azure/x` on case-insensitive file systems too.

use std::fmt;

/// What a path names, which decides the characters its elements may hold.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Module,
    File,
}

const BAD_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidPath(pub String);

impl fmt::Display for InvalidPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn check_path(path: &str, kind: Kind) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty string".into());
    }
    if path.starts_with('-') && kind != Kind::File {
        return Err("leading dash".into());
    }
    if path.contains("//") {
        return Err("double slash".into());
    }
    if path.ends_with('/') {
        return Err("trailing slash".into());
    }
    path.split('/').try_for_each(|elem| check_elem(elem, kind))
}

fn check_elem(elem: &str, kind: Kind) -> Result<(), String> {
    if elem.is_empty() {
        return Err("empty path element".into());
    }
    if elem.bytes().all(|b| b == b'.') {
        return Err(format!("invalid path element {elem:?}"));
    }
    if elem.starts_with('.') && kind == Kind::Module {
        return Err("leading dot in path element".into());
    }
    if elem.ends_with('.') {
        return Err("trailing dot in path element".into());
    }
    let allowed = |c: char| match kind {
        Kind::Module => c.is_ascii_alphanumeric() || "-._~".contains(c),
        Kind::File if c.is_ascii() => c.is_ascii_alphanumeric() || "!#$%&()+,-.=@[]^_{}~ ".contains(c),
        Kind::File => c.is_alphabetic(),
    };
    if let Some(c) = elem.chars().find(|c| !allowed(*c)) {
        return Err(format!("invalid char {c:?}"));
    }
    let short = elem.split('.').next().unwrap_or(elem);
    if BAD_WINDOWS_NAMES.iter().any(|bad| bad.eq_ignore_ascii_case(short)) {
        return Err(format!("{short:?} disallowed as path element component on Windows"));
    }
    if kind == Kind::Module
        && let Some(tilde) = short.rfind('~')
        && tilde < short.len() - 1
        && short[tilde + 1..].bytes().all(|b| b.is_ascii_digit())
    {
        return Err("trailing tilde and digits in path element".into());
    }
    Ok(())
}

/// `module.CheckPath`: a module path's first element is a lowercase domain
/// with a dot, and a major version suffix (`/v2`, `.v2` for gopkg.in) is
/// well formed.
pub fn check_module(path: &str) -> Result<(), InvalidPath> {
    let invalid = |reason: String| InvalidPath(format!("malformed module path {path:?}: {reason}"));
    check_path(path, Kind::Module).map_err(invalid)?;
    let first = path.split('/').next().unwrap_or_default();
    if !first.contains('.') {
        return Err(invalid("missing dot in first path element".into()));
    }
    if let Some(c) = first.chars().find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || "-.".contains(*c))) {
        return Err(invalid(format!("invalid char {c:?} in first path element")));
    }
    if split_major(path).is_none() {
        return Err(invalid("invalid version".into()));
    }
    Ok(())
}

/// `module.CheckFilePath`, for the files in a module zip.
pub fn check_file(path: &str) -> Result<(), String> {
    check_path(path, Kind::File).map_err(|reason| format!("malformed file path {path:?}: {reason}"))
}

/// `module.SplitPathVersion`: the major version suffix of a module path
/// (`/v2`, or `.v2` and `.v2-unstable` for gopkg.in), empty for v0 and v1,
/// or `None` when the suffix is malformed (`/v1`, `/v0`, `/v2.1`).
pub fn split_major(path: &str) -> Option<&str> {
    if let Some(rest) = path.strip_prefix("gopkg.in/") {
        let trimmed = rest.strip_suffix("-unstable").unwrap_or(rest);
        let digits = trimmed.len() - trimmed.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let end = "gopkg.in/".len() + trimmed.len() - digits;
        let bytes = path.as_bytes();
        if end <= 1 || bytes[end - 1] != b'v' || bytes[end - 2] != b'.' {
            return None;
        }
        let major = &path[end - 2..];
        if major.len() <= 2 || (major.as_bytes()[2] == b'0' && major != ".v0") {
            return None;
        }
        return Some(major);
    }
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    let mut dot = false;
    while i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.') {
        dot |= bytes[i - 1] == b'.';
        i -= 1;
    }
    if i <= 1 || i == bytes.len() || bytes[i - 1] != b'v' || bytes[i - 2] != b'/' {
        return Some("");
    }
    let major = &path[i - 2..];
    if dot || major.len() <= 2 || major.as_bytes()[2] == b'0' || major == "/v1" {
        return None;
    }
    Some(major)
}

/// Case-encodes a path or version for a proxy URL.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Decodes a case-encoded path or version. Uppercase letters, a `!` not
/// followed by a lowercase letter, and non-ASCII are refused, so each
/// module has exactly one URL.
pub fn unescape(escaped: &str) -> Option<String> {
    let mut out = String::with_capacity(escaped.len());
    let mut bang = false;
    for c in escaped.chars() {
        if !c.is_ascii() {
            return None;
        }
        if bang {
            if !c.is_ascii_lowercase() {
                return None;
            }
            out.push(c.to_ascii_uppercase());
            bang = false;
        } else if c == '!' {
            bang = true;
        } else if c.is_ascii_uppercase() {
            return None;
        } else {
            out.push(c);
        }
    }
    (!bang).then_some(out)
}

/// Decodes a case-encoded module path and checks it.
pub fn unescape_module(escaped: &str) -> Result<String, InvalidPath> {
    let path = unescape(escaped).ok_or_else(|| InvalidPath(format!("invalid escaped module path {escaped:?}")))?;
    check_module(&path)?;
    Ok(path)
}

/// Decodes a case-encoded version or version query (a branch or commit, as
/// the go command asks proxies to resolve): one path element of letters,
/// digits, and `-._~+`, so nothing in it can mean anything else in an
/// upstream URL (no `%`, `/`, or `..`).
pub fn unescape_version(escaped: &str) -> Result<String, InvalidPath> {
    let invalid = || InvalidPath(format!("invalid escaped version {escaped:?}"));
    let version = unescape(escaped).ok_or_else(invalid)?;
    if !version.chars().all(|c| c.is_ascii_alphanumeric() || "-._~+".contains(c)) {
        return Err(invalid());
    }
    check_elem(&version, Kind::File).map_err(|_| invalid())?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_paths() {
        for ok in [
            "example.com/m",
            "github.com/Azure/azure-sdk-for-go",
            "example.com/m/v2",
            "gopkg.in/yaml.v3",
            "gopkg.in/check.v1",
            "gopkg.in/foo.v0",
            "gopkg.in/foo.v2-unstable",
            "corp.example",
            "example.com/a~b",
        ] {
            assert_eq!(check_module(ok), Ok(()), "{ok}");
        }
        for (bad, reason) in [
            ("example/m", "missing dot"),
            ("Example.com/m", "invalid char 'E' in first path element"),
            ("example.com/m/v1", "invalid version"),
            ("example.com/m/v0", "invalid version"),
            ("example.com/m/v2.1", "invalid version"),
            ("gopkg.in/yaml", "invalid version"),
            ("gopkg.in/yaml.v01", "invalid version"),
            ("example.com//m", "double slash"),
            ("example.com/m/", "trailing slash"),
            ("-example.com", "leading dash"),
            ("example.com/.m", "leading dot"),
            ("example.com/m.", "trailing dot"),
            ("example.com/m@v1", "invalid char '@'"),
            ("example.com/con", "disallowed as path element component on Windows"),
            ("example.com/abc~1", "trailing tilde and digits"),
            ("example.com/caf\u{e9}", "invalid char"),
        ] {
            let err = check_module(bad).unwrap_err().0;
            assert!(err.contains(reason), "{bad}: {err}");
        }
    }

    #[test]
    fn majors() {
        assert_eq!(split_major("example.com/m"), Some(""));
        assert_eq!(split_major("example.com/m/v2"), Some("/v2"));
        assert_eq!(split_major("example.com/v2"), Some("/v2"));
        assert_eq!(split_major("example.com/m/v10"), Some("/v10"));
        assert_eq!(split_major("example.com/m/v1"), None);
        assert_eq!(split_major("gopkg.in/yaml.v3"), Some(".v3"));
        assert_eq!(split_major("gopkg.in/a.v2-unstable"), Some(".v2-unstable"));
        assert_eq!(split_major("gopkg.in/a"), None);
    }

    #[test]
    fn file_paths() {
        for ok in ["go.mod", "a/b c.go", "pkg/x_test.go", "doc/caf\u{e9}.md", "-x", "a/.hidden", "con-x/a.go"] {
            assert_eq!(check_file(ok), Ok(()), "{ok}");
        }
        for bad in ["a//b", "../a", "a/./b", "a\\b", "a:b", "a*b", "con.txt", "a/", ""] {
            assert!(check_file(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn escaping() {
        assert_eq!(escape("github.com/Azure/Go"), "github.com/!azure/!go");
        assert_eq!(unescape("github.com/!azure/!go").as_deref(), Some("github.com/Azure/Go"));
        assert_eq!(unescape("github.com/Azure"), None, "uppercase must be escaped");
        assert_eq!(unescape("github.com/!1"), None);
        assert_eq!(unescape("a!"), None);
        assert_eq!(unescape_version("v1.0.0-!r!c1").unwrap(), "v1.0.0-RC1");
        assert!(unescape_version("v1/x").is_err());
        for encoded in ["..%2f..%2fx", "%2e%2e", "..", "v1.0.0 x", "v1?x", "v1#x", "v1\\x"] {
            assert!(unescape_version(encoded).is_err(), "{encoded}");
        }
        assert_eq!(unescape_version("master").unwrap(), "master");
        assert!(unescape_module("example.com/%2e%2e/x").is_err());
        assert!(unescape_module("example.com/../x").is_err());
        assert!(unescape_module("example/m").is_err());
    }
}
