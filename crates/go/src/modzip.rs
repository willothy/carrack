//! Module zip files, checked by the rules of `golang.org/x/mod/zip`, and
//! their `h1:` hashes (`golang.org/x/mod/sumdb/dirhash`), which go.sum and
//! the checksum database record.
//!
//! Every file sits under `<module>@<version>/` with a valid, clean path; no
//! two names fold to the same case; go.mod may only be at the root; the
//! contents total at most 500 MiB, with go.mod and LICENSE at most 16 MiB each.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use sha2::{Digest, Sha256};

use crate::{gomod, path, zip};

/// The largest module zip, and the most its contents may expand to.
pub const MAX_ZIP: usize = 500 << 20;
const MAX_GO_MOD: u64 = 16 << 20;
const MAX_LICENSE: u64 = 16 << 20;

/// A module zip that passed every check.
#[derive(Debug)]
pub struct Checked {
    /// The root go.mod, if the module has one.
    pub go_mod: Option<Vec<u8>>,
    /// The `h1:` hash go.sum records for the zip.
    pub hash: String,
    pub files: usize,
}

/// `h1:` over files named and hashed in any order: sorted by name, each
/// line `<hex sha256>  <name>`, the whole summary hashed again.
fn hash1(mut files: Vec<(String, [u8; 32])>) -> String {
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut summary = Sha256::new();
    for (name, digest) in files {
        summary.update(format!("{}  {name}\n", hex(&digest)));
    }
    format!("h1:{}", B64.encode(summary.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `h1:` hash go.sum records for a go.mod file (`<version>/go.mod`).
pub fn hash_go_mod(contents: &[u8]) -> String {
    hash1(vec![("go.mod".to_owned(), Sha256::digest(contents).into())])
}

/// `strToFold`: each character replaced by the smallest member of its
/// simple case-folding orbit (`unicode.SimpleFold`), then ASCII lowercased,
/// so `ſ` and `s`, `ς` and `σ`, or the Kelvin sign and `k` collide as they do
/// for the go command. The orbit is the closure of the single-character
/// upper- and lowercase mappings, except for the Turkic dotted and dotless I,
/// which Go's `caseOrbit` folds only to themselves.
fn fold(s: &str) -> String {
    let single = |mapped: &mut dyn Iterator<Item = char>| match (mapped.next(), mapped.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    };
    s.chars()
        .map(|c| {
            if c == '\u{130}' || c == '\u{131}' {
                return c;
            }
            let mut orbit = vec![c];
            let mut i = 0;
            while i < orbit.len() {
                let at = orbit[i];
                for next in [single(&mut at.to_lowercase()), single(&mut at.to_uppercase())].into_iter().flatten() {
                    if !orbit.contains(&next) {
                        orbit.push(next);
                    }
                }
                i += 1;
            }
            orbit.into_iter().min().unwrap_or(c).to_ascii_lowercase()
        })
        .collect()
}

/// Finds case-insensitive collisions and paths that are both a file and a
/// directory, as `collisionChecker` does.
#[derive(Default)]
struct Collisions(HashMap<String, (String, bool)>);

impl Collisions {
    fn check(&mut self, path: &str, is_dir: bool) -> Result<(), String> {
        let folded = fold(path);
        match self.0.get(&folded) {
            Some((other, _)) if other != path => {
                return Err(format!("case-insensitive file name collision: {other:?} and {path:?}"));
            }
            Some((_, other_dir)) if *other_dir != is_dir => {
                return Err(format!("entry {path:?} is both a file and a directory"));
            }
            Some(_) if !is_dir => return Err(format!("multiple entries for file {path:?}")),
            Some(_) => {}
            None => {
                self.0.insert(folded, (path.to_owned(), is_dir));
            }
        }
        match path.rsplit_once('/') {
            Some((parent, _)) => self.check(parent, true),
            None => Ok(()),
        }
    }
}

/// `zip.CheckZip` plus what `zip.Unzip` checks while extracting (sizes and
/// CRC-32s), computing the zip's `h1:` hash on the way. Errors list every
/// invalid file, as the go command reports them.
pub fn check(module: &str, version: &str, data: &[u8]) -> Result<Checked, String> {
    crate::version::check(module, version)?;
    if data.len() > MAX_ZIP {
        return Err(format!("module zip file is too large ({} bytes; limit is {MAX_ZIP} bytes)", data.len()));
    }
    let entries = zip::entries(data)?;
    let prefix = format!("{module}@{version}/");
    let mut invalid = Vec::new();
    let mut collisions = Collisions::default();
    let mut total: u64 = 0;
    for entry in &entries {
        let Some(name) = entry.name.strip_prefix(&prefix) else {
            invalid.push(format!("{}: path does not have prefix {prefix:?}", entry.name));
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let (name, is_dir) = match name.strip_suffix('/') {
            Some(dir) => (dir, true),
            None => (name, false),
        };
        let problem = if name.split('/').any(|e| e == "." || e == "..") || name.starts_with('/') {
            Some("file path is not clean".to_owned())
        } else {
            path::check_file(name).err().or_else(|| collisions.check(name, is_dir).err())
        };
        let base = name.rsplit('/').next().unwrap_or(name);
        let problem = problem.or_else(|| match () {
            _ if is_dir && entry.size != 0 => Some("directory entry has a non-zero size".into()),
            _ if is_dir => None,
            _ if base.eq_ignore_ascii_case("go.mod") && base != name => {
                Some("go.mod file not in module root directory".into())
            }
            _ if base.eq_ignore_ascii_case("go.mod") && name != "go.mod" => {
                Some("go.mod files must be named go.mod".into())
            }
            _ if name == "go.mod" && entry.size > MAX_GO_MOD => {
                Some(format!("go.mod file too large (max size is {MAX_GO_MOD} bytes)"))
            }
            _ if name == "LICENSE" && entry.size > MAX_LICENSE => {
                Some(format!("LICENSE file too large (max size is {MAX_LICENSE} bytes)"))
            }
            _ => None,
        });
        if let Some(problem) = problem {
            invalid.push(format!("{}: {problem}", entry.name));
            continue;
        }
        if !is_dir {
            total = total.saturating_add(entry.size);
        }
    }
    if !invalid.is_empty() {
        return Err(format!("invalid module zip:\n\t{}", invalid.join("\n\t")));
    }
    if total > MAX_ZIP as u64 {
        return Err(format!("total uncompressed size of module contents too large (max size is {MAX_ZIP} bytes)"));
    }
    let mut go_mod = None;
    let mut hashes = Vec::with_capacity(entries.len());
    for entry in &entries {
        if entry.name.contains('\n') {
            return Err("file names with newlines are not supported".into());
        }
        let contents = if entry.name.ends_with('/') { Vec::new() } else { entry.read(data)? };
        hashes.push((entry.name.clone(), Sha256::digest(&contents).into()));
        if entry.name.len() == prefix.len() + "go.mod".len() && entry.name.ends_with("/go.mod") {
            go_mod = Some(contents);
        }
    }
    let files = entries.iter().filter(|e| !e.name.ends_with('/') && e.name != prefix).count();
    Ok(Checked { go_mod, hash: hash1(hashes), files })
}

/// `isVendoredPackage`: files in packages under a vendor directory, which
/// module zips leave out (and, from go 1.24, vendor/modules.txt too).
fn is_vendored(name: &str, go_1_24: bool) -> bool {
    if go_1_24 && name == "vendor/modules.txt" {
        return true;
    }
    let start = if let Some(rest) = name.strip_prefix("vendor/") {
        name.len() - rest.len()
    } else if let Some(at) = name.find("/vendor/") {
        if go_1_24 { at + "/vendor/".len() } else { "/vendor/".len() }
    } else {
        return false;
    };
    name[start..].contains('/')
}

/// `zip.CreateFromDir`: a module zip of `dir`, leaving out VCS directories,
/// nested modules, vendored packages, and anything but regular files, and
/// refusing invalid names. Returns the zip and the files it left out.
pub fn create_from_dir(module: &str, version: &str, dir: &Path) -> Result<(Vec<u8>, Vec<String>), String> {
    crate::version::check(module, version)?;
    let root_go_mod = fs::read(dir.join("go.mod")).ok();
    let go_1_24 = root_go_mod.as_deref().is_some_and(|g| gomod::parse(&String::from_utf8_lossy(g)).go_at_least(1, 24));
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut omitted = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((at, relative)) = stack.pop() {
        let mut children: Vec<_> = fs::read_dir(&at)
            .map_err(|err| format!("reading {}: {err}", at.display()))?
            .collect::<Result<_, _>>()
            .map_err(|err| format!("reading {}: {err}", at.display()))?;
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let name = child.file_name().to_string_lossy().into_owned();
            let slash = if relative.is_empty() { name.clone() } else { format!("{relative}/{name}") };
            if is_vendored(&slash, go_1_24) {
                omitted.push(format!("{slash}: file is in another module's vendor directory"));
                continue;
            }
            let kind = child.file_type().map_err(|err| format!("{slash}: {err}"))?;
            if kind.is_dir() {
                if [".bzr", ".git", ".hg", ".svn"].contains(&name.as_str()) {
                    omitted.push(format!("{slash}: version control directory"));
                } else if fs::symlink_metadata(child.path().join("go.mod")).is_ok_and(|m| !m.is_dir()) {
                    omitted.push(format!("{slash}: directory is in another module"));
                } else {
                    stack.push((child.path(), slash));
                }
            } else if !kind.is_file() {
                omitted.push(format!("{slash}: not a regular file"));
            } else if slash == ".hg_archival.txt" {
                omitted.push(format!("{slash}: file inserted by 'hg archive'"));
            } else {
                files.push((slash, child.path()));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut contents = Vec::with_capacity(files.len());
    let mut collisions = Collisions::default();
    let mut total = 0usize;
    let mut invalid = Vec::new();
    for (name, path) in files {
        if let Err(problem) = path::check_file(&name).and_then(|()| collisions.check(&name, false)) {
            invalid.push(problem);
            continue;
        }
        if name.eq_ignore_ascii_case("go.mod") && name != "go.mod" {
            invalid.push(format!("{name}: go.mod files must be named go.mod"));
            continue;
        }
        let data = fs::read(&path).map_err(|err| format!("reading {}: {err}", path.display()))?;
        total += data.len();
        if total > MAX_ZIP {
            return Err(format!("module source tree too large (max size is {MAX_ZIP} bytes)"));
        }
        contents.push((format!("{module}@{version}/{name}"), data));
    }
    if !invalid.is_empty() {
        return Err(format!("invalid files in {}:\n\t{}", dir.display(), invalid.join("\n\t")));
    }
    let archive = zip::write(&contents);
    check(module, version, &archive)?;
    Ok((archive, omitted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        zip::write(&files.iter().map(|(n, c)| (n.to_string(), c.to_vec())).collect::<Vec<_>>())
    }

    #[test]
    fn hashes_match_go() {
        // rsc.io/quote v1.5.2/go.mod, as go.sum files record it.
        assert_eq!(
            hash_go_mod(b"module \"rsc.io/quote\"\n\nrequire \"rsc.io/sampler\" v1.3.0\n"),
            "h1:LzX7hefJvL54yjefDEDHNONDjII0t9xZLPXsUe+TKr0="
        );
        // Computed with dirhash.Hash1.
        let mut files = vec![
            ("xyz/abc".to_owned(), Sha256::digest(b"data for abc").into()),
            ("xyz/def".to_owned(), Sha256::digest(b"data for def").into()),
        ];
        files.reverse();
        assert_eq!(hash1(files), "h1:wMuY9JQExWnecNYAaVcEe2i3piwoszORYsTas86qZhk=");
    }

    #[test]
    fn accepts_a_valid_zip() {
        let zip = archive(&[
            ("example.com/m@v1.0.0/go.mod", b"module example.com/m\n"),
            ("example.com/m@v1.0.0/m.go", b"package m\n"),
            ("example.com/m@v1.0.0/sub/", b""),
            ("example.com/m@v1.0.0/sub/x.go", b"package sub\n"),
        ]);
        let checked = check("example.com/m", "v1.0.0", &zip).unwrap();
        assert_eq!(checked.go_mod.as_deref(), Some(&b"module example.com/m\n"[..]));
        assert_eq!(checked.files, 3);
        assert!(checked.hash.starts_with("h1:"));
    }

    #[test]
    fn refuses_invalid_zips() {
        let m = "example.com/m@v1.0.0";
        for (files, problem) in [
            (vec![("other@v1.0.0/a.go", &b""[..])], "does not have prefix"),
            (vec![(&*format!("{m}/a/go.mod"), &b""[..])], "go.mod file not in module root"),
            (vec![(&*format!("{m}/GO.MOD"), &b""[..])], "must be named go.mod"),
            (vec![(&*format!("{m}/a.go"), &b""[..]), (&*format!("{m}/A.go"), &b""[..])], "collision"),
            (vec![(&*format!("{m}/a.go"), &b""[..]), (&*format!("{m}/a.go"), &b""[..])], "multiple entries"),
            (vec![(&*format!("{m}/a"), &b""[..]), (&*format!("{m}/a/b"), &b""[..])], "both a file and a directory"),
            (vec![(&*format!("{m}/../a.go"), &b""[..])], "not clean"),
            (vec![(&*format!("{m}/a:b.go"), &b""[..])], "invalid char"),
            (vec![(&*format!("{m}/sub/"), &b"x"[..])], "directory entry has a non-zero size"),
            (vec![(&*format!("{m}/\u{17f}.go"), &b""[..]), (&*format!("{m}/s.go"), &b""[..])], "collision"),
            (vec![(&*format!("{m}/\u{3c3}.go"), &b""[..]), (&*format!("{m}/\u{3c2}.go"), &b""[..])], "collision"),
            (vec![(&*format!("{m}/\u{212a}.go"), &b""[..]), (&*format!("{m}/k.go"), &b""[..])], "collision"),
        ] {
            let err = check("example.com/m", "v1.0.0", &archive(&files)).unwrap_err();
            assert!(err.contains(problem), "{problem}: {err}");
        }
        let ok = archive(&[(&format!("{m}/a.go"), b"")]);
        assert!(check("example.com/m", "v1.0", &ok).unwrap_err().contains("canonical"));
        assert!(check("example.com/m", "v2.0.0", &ok).unwrap_err().contains("should be v0 or v1"));
    }

    #[test]
    fn folds_like_go() {
        assert_eq!(fold("\u{17f}"), "s");
        assert_eq!(fold("S"), "s");
        assert_eq!(fold("\u{3c3}"), fold("\u{3c2}"));
        assert_eq!(fold("\u{3a3}"), fold("\u{3c2}"));
        assert_eq!(fold("\u{212a}"), "k");
        assert_eq!(fold("\u{131}"), "\u{131}", "dotless i folds only to itself, as in Go's caseOrbit");
        assert_eq!(fold("\u{130}"), "\u{130}", "dotted capital I has no simple fold");
        assert_eq!(fold("\u{df}"), fold("\u{1e9e}"));
        assert_ne!(fold("a.go"), fold("b.go"));
    }

    #[test]
    fn vendored_packages() {
        assert!(is_vendored("vendor/a/b.go", false));
        assert!(!is_vendored("vendor/modules.txt", false));
        assert!(is_vendored("vendor/modules.txt", true));
        assert!(!is_vendored("pkg/vendor/vendor.go", true));
        assert!(is_vendored("pkg/vendor/foo/foo.go", true));
        assert!(!is_vendored("a/b.go", false));
    }

    #[test]
    fn creates_zips_from_directories() {
        let dir = std::env::temp_dir().join(format!("carrack-go-modzip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (path, contents) in [
            ("go.mod", "module example.com/m\n\ngo 1.24\n"),
            ("m.go", "package m\n"),
            ("internal/x.go", "package internal\n"),
            (".git/HEAD", "ref: refs/heads/main\n"),
            ("nested/go.mod", "module example.com/m/nested\n"),
            ("nested/n.go", "package nested\n"),
            ("vendor/modules.txt", "# vendored\n"),
            ("vendor/example.org/dep/dep.go", "package dep\n"),
        ] {
            let file = dir.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, contents).unwrap();
        }
        let (zip, omitted) = create_from_dir("example.com/m", "v1.2.3", &dir).unwrap();
        let names: Vec<String> = zip::entries(&zip).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(
            names,
            ["example.com/m@v1.2.3/go.mod", "example.com/m@v1.2.3/internal/x.go", "example.com/m@v1.2.3/m.go"]
        );
        assert_eq!(omitted.len(), 4, "{omitted:?}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
