//! What Carrack needs from a rockspec: the package, the version, the
//! dependencies (manifests leave out versions whose `lua` dependency rules
//! out a Lua version), and the description the dashboard shows.

use serde::Serialize;

use crate::{
    lua::{self, Lua},
    names,
    vers::Dependency,
};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Rockspec {
    /// The package as written; files and manifests use it lowercased.
    pub package: String,
    pub version: String,
    pub dependencies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

impl Rockspec {
    pub fn parse(source: &[u8]) -> Result<Self, String> {
        let spec = lua::eval(source).map_err(|err| format!("invalid rockspec: {err}"))?;
        let text = |key: &str| -> Result<String, String> {
            match spec.get(key) {
                Some(Lua::Str(s)) if !s.is_empty() => Ok(s.clone()),
                Some(Lua::Str(_)) => Err(format!("invalid rockspec: `{key}` is blank")),
                Some(_) => Err(format!("invalid rockspec: `{key}` is not a string")),
                None => Err(format!("invalid rockspec: missing `{key}`")),
            }
        };
        let package = text("package")?;
        let version = text("version")?;
        if !names::valid_name(&package) {
            return Err(format!(
                "invalid rockspec: package {package:?} may only use letters, digits, `.`, `_`, and `-`"
            ));
        }
        if !names::valid_version(&version) {
            return Err(format!(
                "invalid rockspec: version {version:?} must be `<version>-<revision>`, such as 1.0-1, using letters, \
                 digits, `.`, and `_`"
            ));
        }
        let dependencies = match spec.get("dependencies") {
            None | Some(Lua::Nil) => Vec::new(),
            Some(Lua::Table(table)) => table
                .array
                .iter()
                .map(|dep| match dep {
                    Lua::Str(dep) if Dependency::parse(dep).is_some() => Ok(dep.clone()),
                    Lua::Str(dep) => Err(format!("invalid rockspec: cannot read the dependency {dep:?}")),
                    _ => Err("invalid rockspec: dependencies must be strings".to_owned()),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("invalid rockspec: `dependencies` is not a table".to_owned()),
        };
        let description = spec.get("description").and_then(Lua::as_table);
        let field = |key: &str| description.and_then(|d| d.get(key)).and_then(Lua::as_str).map(str::to_owned);
        Ok(Self {
            package,
            version,
            dependencies,
            summary: field("summary"),
            homepage: field("homepage"),
            license: field("license"),
        })
    }

    pub fn name(&self) -> String {
        self.package.to_ascii_lowercase()
    }

    pub fn version(&self) -> String {
        self.version.to_ascii_lowercase()
    }

    /// The constraints the rockspec puts on Lua itself, if any.
    pub fn lua(dependencies: &[String]) -> Option<String> {
        dependencies.iter().find(|d| Dependency::parse(d).is_some_and(|d| d.name == "lua")).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields() {
        let spec = Rockspec::parse(
            br#"package = "Carrack-E2E"
version = "1.0-1"
source = { url = "https://example.com/x.tar.gz" }
description = { summary = "s", homepage = "https://h", license = "MIT" }
dependencies = { "lua >= 5.1, < 5.5", "inspect >= 3.1" }
build = { type = "builtin", modules = {} }"#,
        )
        .unwrap();
        assert_eq!((spec.name(), spec.version()), ("carrack-e2e".to_owned(), "1.0-1".to_owned()));
        assert_eq!(Rockspec::lua(&spec.dependencies).as_deref(), Some("lua >= 5.1, < 5.5"));
        assert_eq!(spec.summary.as_deref(), Some("s"));
    }

    #[test]
    fn refuses_bad_rockspecs() {
        for (src, needle) in [
            ("version = '1.0-1'", "missing `package`"),
            ("package = 'x' version = '1.0'", "<version>-<revision>"),
            ("package = 'a/b' version = '1.0-1'", "may only use"),
            ("package = 'x' version = '1.0-1' dependencies = { 'lua >== 5' }", "cannot read"),
            ("package = 'x' version = '1.0-1' dependencies = 'lua'", "not a table"),
            ("package = 'x' version = io.read()", "not supported"),
        ] {
            let err = Rockspec::parse(src.as_bytes()).unwrap_err();
            assert!(err.contains(needle), "{src}: {err}");
        }
    }
}
