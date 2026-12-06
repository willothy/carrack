//! A version's files: how a file name maps to its version, classifier, and
//! extension, and what Carrack keeps about each file in the version's
//! metadata (`{"files": {"lib-1.0.jar": {...}}}`).

use std::collections::BTreeMap;

use carrack_core::{Digest, model::maven_snapshot_base};
use chrono::{DateTime, Utc};
use md5::Md5;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

use crate::{MavenError, Result, path::Checksum};

/// One file of a version, as stored in the version's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFile {
    pub size: i64,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub sha512: String,
    pub updated_at: DateTime<Utc>,
    /// The token that deployed it; none for files a cache fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploaded_by: Option<String>,
}

impl StoredFile {
    pub fn digest(&self) -> Digest {
        format!("sha256:{}", self.sha256).parse().expect("stored files keep a valid sha256")
    }

    pub fn checksum(&self, checksum: Checksum) -> &str {
        match checksum {
            Checksum::Md5 => &self.md5,
            Checksum::Sha1 => &self.sha1,
            Checksum::Sha256 => &self.sha256,
            Checksum::Sha512 => &self.sha512,
        }
    }
}

/// A version's metadata: its files by name.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Files {
    #[serde(default)]
    pub files: BTreeMap<String, StoredFile>,
}

impl Files {
    pub fn of(metadata: &Value) -> Self {
        serde_json::from_value(metadata.clone()).unwrap_or_default()
    }

    pub fn size(&self) -> i64 {
        self.files.values().map(|f| f.size).sum()
    }
}

/// The checksums of content, computed as it streams.
#[derive(Clone, Default)]
pub struct Hashes {
    sha1: Sha1,
    md5: Md5,
    sha512: Sha512,
}

impl Hashes {
    pub fn update(&mut self, data: &[u8]) {
        self.sha1.update(data);
        self.md5.update(data);
        self.sha512.update(data);
    }

    /// The stored file for content whose SHA-256 `digest` the blob store
    /// computed.
    pub fn finish(self, digest: &Digest, size: u64) -> StoredFile {
        StoredFile {
            size: size as i64,
            sha256: digest.hex().to_owned(),
            sha1: hex::encode(self.sha1.finalize()),
            md5: hex::encode(self.md5.finalize()),
            sha512: hex::encode(self.sha512.finalize()),
            updated_at: Utc::now(),
            uploaded_by: None,
        }
    }
}

/// The checksums of a document held in memory (generated metadata).
pub fn checksum_of(data: &[u8], checksum: Checksum) -> String {
    match checksum {
        Checksum::Md5 => hex::encode(Md5::digest(data)),
        Checksum::Sha1 => hex::encode(Sha1::digest(data)),
        Checksum::Sha256 => hex::encode(Sha256::digest(data)),
        Checksum::Sha512 => hex::encode(Sha512::digest(data)),
    }
}

/// A checksum file's value: its first word, as Maven Central and some older
/// tools write `<hex>  <file name>`.
pub fn parse_checksum(body: &[u8], checksum: Checksum) -> Option<String> {
    let value = std::str::from_utf8(body).ok()?.split_whitespace().next()?.to_ascii_lowercase();
    let len = match checksum {
        Checksum::Md5 => 32,
        Checksum::Sha1 => 40,
        Checksum::Sha256 => 64,
        Checksum::Sha512 => 128,
    };
    (value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())).then_some(value)
}

/// What a file name in a version directory says about the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileName {
    /// The version it belongs to: the directory for releases and
    /// non-unique snapshots (`1.0-SNAPSHOT`), or the timestamped build
    /// (`1.0-20261205.123456-1`) for a file under `1.0-SNAPSHOT/`.
    pub version: String,
    pub classifier: Option<String>,
    pub extension: String,
}

impl FileName {
    /// Parses `file` in the directory `dir` of `artifact`:
    /// `<artifact>-<version>[-<classifier>].<extension>`.
    pub fn parse(artifact: &str, dir: &str, file: &str) -> Result<Self> {
        let invalid = || {
            MavenError::invalid(format!(
                "{file:?} is not a file of {artifact} {dir}: expected {artifact}-<version>[-<classifier>].<extension>"
            ))
        };
        let rest = file.strip_prefix(artifact).and_then(|r| r.strip_prefix('-')).ok_or_else(invalid)?;
        let (version, tail) = match dir.strip_suffix("SNAPSHOT").filter(|base| base.ends_with('-')) {
            Some(_) if rest.starts_with(dir) => (dir.to_owned(), &rest[dir.len()..]),
            Some(base) => {
                let stamped = rest.strip_prefix(base).ok_or_else(invalid)?;
                let digits = stamped.get(15..).ok_or_else(invalid)?.strip_prefix('-').ok_or_else(invalid)?;
                let number = digits.bytes().take_while(u8::is_ascii_digit).count();
                let version = format!("{base}{}-{}", &stamped[..15], &digits[..number]);
                if number == 0 || maven_snapshot_base(&version).as_deref() != Some(dir) {
                    return Err(invalid());
                }
                (version, &digits[number..])
            }
            None if maven_snapshot_base(dir).is_some() => {
                return Err(MavenError::invalid(format!(
                    "{dir} is a snapshot build; deploy it under {}",
                    maven_snapshot_base(dir).unwrap_or_default()
                )));
            }
            None => (dir.to_owned(), rest.strip_prefix(dir).ok_or_else(invalid)?),
        };
        let (classifier, extension) = match tail.as_bytes().first() {
            Some(b'.') => (None, &tail[1..]),
            Some(b'-') => {
                let (classifier, extension) = tail[1..].split_once('.').ok_or_else(invalid)?;
                (Some(classifier.to_owned()), extension)
            }
            _ => return Err(invalid()),
        };
        if extension.is_empty() || classifier.as_deref() == Some("") {
            return Err(invalid());
        }
        Ok(Self { version, classifier, extension: extension.to_owned() })
    }

    /// A file each deploy sends once (the POM, Gradle module metadata, the
    /// main artifact), not a classifier artifact or a signature.
    pub fn primary(&self) -> bool {
        self.classifier.is_none() && !self.extension.ends_with("asc")
    }
}

/// Every stored or cached file is served as bytes to download, never as a
/// type a browser would render: a POM or metadata file holding markup must
/// not run as a page of the registry's origin.
pub const CONTENT_TYPE: &str = "application/octet-stream";

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(dir: &str, file: &str) -> Option<(String, Option<String>, String)> {
        FileName::parse("lib", dir, file).ok().map(|f| (f.version, f.classifier, f.extension))
    }

    fn name(version: &str, classifier: Option<&str>, extension: &str) -> Option<(String, Option<String>, String)> {
        Some((version.into(), classifier.map(Into::into), extension.into()))
    }

    #[test]
    fn file_names() {
        assert_eq!(parse("1.0", "lib-1.0.jar"), name("1.0", None, "jar"));
        assert_eq!(parse("1.0", "lib-1.0-sources.jar"), name("1.0", Some("sources"), "jar"));
        assert_eq!(parse("1.0", "lib-1.0.jar.asc"), name("1.0", None, "jar.asc"));
        assert_eq!(parse("1.0", "lib-1.0-bin.tar.gz"), name("1.0", Some("bin"), "tar.gz"));
        assert_eq!(parse("1.0-SNAPSHOT", "lib-1.0-SNAPSHOT.pom"), name("1.0-SNAPSHOT", None, "pom"));
        assert_eq!(
            parse("1.0-SNAPSHOT", "lib-1.0-20261205.123456-12-javadoc.jar"),
            name("1.0-20261205.123456-12", Some("javadoc"), "jar")
        );
        assert_eq!(
            parse("1.0-SNAPSHOT", "lib-1.0-20261205.123456-3.module"),
            name("1.0-20261205.123456-3", None, "module")
        );
        for (dir, file) in [
            ("1.0", "other-1.0.jar"),
            ("1.0", "lib-1.1.jar"),
            ("1.0", "lib-1.0"),
            ("1.0", "lib-1.0-.jar"),
            ("1.0", "lib-1.0."),
            ("1.0-SNAPSHOT", "lib-1.0-2026.jar"),
            ("1.0-SNAPSHOT", "lib-1.1-20261205.123456-1.jar"),
            ("1.0-20261205.123456-1", "lib-1.0-20261205.123456-1.jar"),
        ] {
            assert_eq!(parse(dir, file), None, "{dir}/{file}");
        }
    }

    #[test]
    fn checksums() {
        let sha1 = "a9993e364706816aba3e25717850c26c9cd0d89d";
        assert_eq!(checksum_of(b"abc", Checksum::Sha1), sha1);
        assert_eq!(
            parse_checksum(format!("{}  lib.jar\n", sha1.to_uppercase()).as_bytes(), Checksum::Sha1).as_deref(),
            Some(sha1)
        );
        assert_eq!(parse_checksum(b"abc", Checksum::Sha1), None);
        let mut hashes = Hashes::default();
        hashes.update(b"ab");
        hashes.update(b"c");
        let file = hashes.finish(&Digest::sha256(b"abc"), 3);
        assert_eq!((file.sha1.as_str(), file.md5.as_str()), (sha1, "900150983cd24fb0d6963f7d28e17f72"));
        assert_eq!(file.digest(), Digest::sha256(b"abc"));
    }
}
