//! The file names a rocks server serves: manifests, rockspecs, rocks, and
//! their `.asc` signatures. LuaRocks lowercases package names and versions,
//! and file names put the version (`<number>-<revision>`) after the name.

/// What a path below a registry names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum File {
    /// `manifest`, `manifest-5.4`, and their `.zip` and `.json` forms.
    Manifest { lua: Option<String>, form: Form },
    /// A rockspec, rock, or signature of one version.
    Rock(RockFile),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Form {
    Lua,
    Zip,
    Json,
}

/// A file of one version: `key` is `rockspec`, a rock's architecture (`src`,
/// `all`, `linux-x86_64`), or either followed by `.asc` for its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RockFile {
    pub name: String,
    pub version: String,
    pub key: String,
}

impl RockFile {
    pub fn file_name(&self) -> String {
        file_name(&self.name, &self.version, &self.key)
    }

    pub fn is_signature(&self) -> bool {
        self.key.ends_with(".asc")
    }
}

pub fn file_name(name: &str, version: &str, key: &str) -> String {
    let (key, asc) = match key.strip_suffix(".asc") {
        Some(key) => (key, ".asc"),
        None => (key, ""),
    };
    match key {
        "rockspec" => format!("{name}-{version}.rockspec{asc}"),
        arch => format!("{name}-{version}.{arch}.rock{asc}"),
    }
}

/// Characters luarocks.org allows in names, versions, and architectures,
/// which are written into manifests.
pub fn valid(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && !text.contains("..")
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A package name: what [`valid`] allows, starting with a letter or digit.
pub fn valid_name(name: &str) -> bool {
    valid(name) && name.as_bytes()[0].is_ascii_alphanumeric()
}

/// A version: `<number>-<revision>`, where the number has no `-`.
pub fn valid_version(version: &str) -> bool {
    valid(version)
        && version.rsplit_once('-').is_some_and(|(number, rev)| {
            !number.is_empty() && !number.contains('-') && rev.bytes().all(|b| b.is_ascii_digit()) && !rev.is_empty()
        })
}

pub fn parse(file: &str) -> Option<File> {
    if let Some(manifest) = manifest(file) {
        return Some(manifest);
    }
    let (file, asc) = match file.strip_suffix(".asc") {
        Some(file) => (file, ".asc"),
        None => (file, ""),
    };
    let (stem, key) = if let Some(stem) = file.strip_suffix(".rockspec") {
        (stem, "rockspec".to_owned())
    } else {
        let (stem, arch) = file.strip_suffix(".rock")?.rsplit_once('.')?;
        if !valid(arch) || arch == "rockspec" {
            return None;
        }
        (stem, arch.to_ascii_lowercase())
    };
    let (rest, revision) = stem.rsplit_once('-')?;
    let (name, number) = rest.rsplit_once('-')?;
    let (name, version) = (name.to_ascii_lowercase(), format!("{number}-{revision}").to_ascii_lowercase());
    (valid_name(&name) && valid_version(&version)).then(|| File::Rock(RockFile { name, version, key: key + asc }))
}

fn manifest(file: &str) -> Option<File> {
    let (stem, form) = match file.rsplit_once('.') {
        Some((stem, "zip")) => (stem, Form::Zip),
        Some((stem, "json")) => (stem, Form::Json),
        _ => (file, Form::Lua),
    };
    if stem == "manifest" {
        return Some(File::Manifest { lua: None, form });
    }
    let lua = stem.strip_prefix("manifest-")?;
    let (major, minor) = lua.split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
    (digits(major) && digits(minor)).then(|| File::Manifest { lua: Some(lua.to_owned()), form })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rock(name: &str, version: &str, key: &str) -> Option<File> {
        Some(File::Rock(RockFile { name: name.into(), version: version.into(), key: key.into() }))
    }

    #[test]
    fn parses_files() {
        assert_eq!(parse("manifest"), Some(File::Manifest { lua: None, form: Form::Lua }));
        assert_eq!(parse("manifest-5.4.zip"), Some(File::Manifest { lua: Some("5.4".into()), form: Form::Zip }));
        assert_eq!(parse("manifest-5.1.json"), Some(File::Manifest { lua: Some("5.1".into()), form: Form::Json }));
        assert_eq!(parse("manifest-5"), None);
        assert_eq!(parse("lua-cjson-2.1.0-1.rockspec"), rock("lua-cjson", "2.1.0-1", "rockspec"));
        assert_eq!(parse("LuaSocket-3.0-1.SRC.rock"), rock("luasocket", "3.0-1", "src"));
        assert_eq!(parse("foo-1.0-1.linux-x86_64.rock"), rock("foo", "1.0-1", "linux-x86_64"));
        assert_eq!(parse("foo-scm-1.rockspec.asc"), rock("foo", "scm-1", "rockspec.asc"));
        assert_eq!(parse("foo-1.0-1.src.rock.asc"), rock("foo", "1.0-1", "src.asc"));
        for bad in [
            "foo.rockspec",
            "foo-1.0.rockspec",
            "foo-1.0-x.rockspec",
            "-1.0-1.rockspec",
            "foo-1.0-1.rock",
            "foo-1.0-1.rockspec.rock",
            "../x-1.0-1.rockspec",
            "foo-1.0-1.a/b.rock",
            "foo-1..0-1.rockspec",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(file_name("foo", "1.0-1", "src.asc"), "foo-1.0-1.src.rock.asc");
        assert_eq!(file_name("foo", "1.0-1", "rockspec"), "foo-1.0-1.rockspec");
    }
}
