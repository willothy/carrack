//! `maven-metadata.xml`, generated from the versions on each request: the
//! artifact's (its versions, `latest`, `release`) and each snapshot's (its
//! newest build and the file each classifier and extension resolves to).
//! Clients' own uploads of these files are accepted and ignored.

use std::collections::BTreeMap;

use carrack_core::model::{Version, is_maven_snapshot, maven_snapshot_base};
use chrono::{DateTime, Utc};

use crate::{
    files::{FileName, Files},
    path::Coordinates,
    version::MavenVersion,
};

fn escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn stamp(at: DateTime<Utc>) -> String {
    at.format("%Y%m%d%H%M%S").to_string()
}

/// The directory a version's files live in: the version itself, or for a
/// timestamped build, its snapshot.
pub fn dir_of(version: &str) -> String {
    maven_snapshot_base(version).unwrap_or_else(|| version.to_owned())
}

/// The newest file time of a version, or when it was published.
fn updated(version: &Version) -> DateTime<Utc> {
    Files::of(&version.metadata).files.values().map(|f| f.updated_at).max().unwrap_or(version.created_at)
}

/// The versions with files: a release whose only file was removed (its
/// checksum disagreed) is not offered to clients.
fn with_files(versions: &[Version]) -> Vec<&Version> {
    versions.iter().filter(|v| !Files::of(&v.metadata).files.is_empty()).collect()
}

/// The artifact-level metadata, or `None` without versions.
pub fn artifact(coordinates: &Coordinates, versions: &[Version]) -> Option<String> {
    let versions = with_files(versions);
    let mut dirs: BTreeMap<String, MavenVersion> = BTreeMap::new();
    for version in &versions {
        let dir = dir_of(&version.version);
        dirs.entry(dir.clone()).or_insert_with(|| MavenVersion::parse(&dir));
    }
    let mut ordered: Vec<(&String, &MavenVersion)> = dirs.iter().collect();
    ordered.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
    let latest = ordered.last()?.0;
    let release = ordered.iter().rev().find(|(dir, _)| !is_maven_snapshot(dir)).map(|(dir, _)| dir);
    let last_updated = versions.iter().map(|v| updated(v)).max()?;
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n");
    xml += &format!("  <groupId>{}</groupId>\n", escape(&coordinates.group));
    xml += &format!("  <artifactId>{}</artifactId>\n", escape(&coordinates.artifact));
    xml += "  <versioning>\n";
    xml += &format!("    <latest>{}</latest>\n", escape(latest));
    if let Some(release) = release {
        xml += &format!("    <release>{}</release>\n", escape(release));
    }
    xml += "    <versions>\n";
    for (dir, _) in &ordered {
        xml += &format!("      <version>{}</version>\n", escape(dir));
    }
    xml += "    </versions>\n";
    xml += &format!("    <lastUpdated>{}</lastUpdated>\n", stamp(last_updated));
    xml += "  </versioning>\n</metadata>\n";
    Some(xml)
}

/// A build's timestamp and number: `1.0-20261205.123456-3` is
/// `("20261205.123456", 3)`.
fn build(version: &str) -> Option<(&str, u64)> {
    let (rest, number) = version.rsplit_once('-')?;
    let (_, timestamp) = rest.rsplit_once('-')?;
    Some((timestamp, number.parse().ok()?))
}

/// The metadata of the snapshot `dir` (`1.0-SNAPSHOT`), or `None` without
/// builds. Each classifier and extension resolves to the newest file that
/// has it, so a javadoc jar deployed only with an older build stays
/// resolvable.
pub fn snapshot(coordinates: &Coordinates, dir: &str, versions: &[Version]) -> Option<String> {
    let builds: Vec<&Version> = with_files(versions).into_iter().filter(|v| dir_of(&v.version) == dir).collect();
    let newest = builds.iter().filter_map(|v| build(&v.version).map(|b| (b.1, b.0))).max();
    let mut resolved: BTreeMap<(String, String), (DateTime<Utc>, String)> = BTreeMap::new();
    for version in &builds {
        for (name, file) in Files::of(&version.metadata).files {
            let Ok(parsed) = FileName::parse(&coordinates.artifact, dir, &name) else { continue };
            let key = (parsed.classifier.unwrap_or_default(), parsed.extension);
            let candidate = (file.updated_at, version.version.clone());
            if resolved.get(&key).is_none_or(|current| candidate > *current) {
                resolved.insert(key, candidate);
            }
        }
    }
    let last_updated = builds.iter().map(|v| updated(v)).max()?;
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata modelVersion=\"1.1.0\">\n");
    xml += &format!("  <groupId>{}</groupId>\n", escape(&coordinates.group));
    xml += &format!("  <artifactId>{}</artifactId>\n", escape(&coordinates.artifact));
    xml += &format!("  <version>{}</version>\n", escape(dir));
    xml += "  <versioning>\n    <snapshot>\n";
    match newest {
        Some((number, timestamp)) => {
            xml += &format!("      <timestamp>{timestamp}</timestamp>\n      <buildNumber>{number}</buildNumber>\n");
        }
        None => xml += "      <localCopy>true</localCopy>\n",
    }
    xml += "    </snapshot>\n";
    xml += &format!("    <lastUpdated>{}</lastUpdated>\n", stamp(last_updated));
    xml += "    <snapshotVersions>\n";
    for ((classifier, extension), (at, value)) in &resolved {
        xml += "      <snapshotVersion>\n";
        if !classifier.is_empty() {
            xml += &format!("        <classifier>{}</classifier>\n", escape(classifier));
        }
        xml += &format!("        <extension>{}</extension>\n", escape(extension));
        xml += &format!("        <value>{}</value>\n", escape(value));
        xml += &format!("        <updated>{}</updated>\n", stamp(*at));
        xml += "      </snapshotVersion>\n";
    }
    xml += "    </snapshotVersions>\n  </versioning>\n</metadata>\n";
    Some(xml)
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use serde_json::json;

    use super::*;
    use crate::files::StoredFile;

    fn version(version: &str, files: &[&str], minutes: i64) -> Version {
        let at = DateTime::from_timestamp(1_800_000_000, 0).unwrap() + TimeDelta::minutes(minutes);
        let file = |_: &&str| StoredFile {
            size: 1,
            sha256: "00".repeat(32),
            sha1: String::new(),
            md5: String::new(),
            sha512: String::new(),
            updated_at: at,
            uploaded_by: None,
        };
        let files: BTreeMap<_, _> = files.iter().map(|f| (f.to_string(), file(f))).collect();
        Version {
            id: version.into(),
            package_id: "p".into(),
            version: version.into(),
            digest: None,
            size: 0,
            metadata: json!({ "files": files }),
            yanked: false,
            created_at: at,
            created_by: None,
        }
    }

    fn lib() -> Coordinates {
        Coordinates { group: "com.example".into(), artifact: "lib".into() }
    }

    #[test]
    fn artifact_metadata() {
        let versions = [
            version("1.10", &["lib-1.10.jar"], 3),
            version("1.9", &["lib-1.9.jar"], 1),
            version("2.0-20261205.120000-1", &["lib-2.0-20261205.120000-1.jar"], 4),
            version("2.0-20261205.130000-2", &["lib-2.0-20261205.130000-2.jar"], 5),
        ];
        let xml = artifact(&lib(), &versions).unwrap();
        assert!(xml.contains("<latest>2.0-SNAPSHOT</latest>"), "{xml}");
        assert!(xml.contains("<release>1.10</release>"), "{xml}");
        assert!(xml.contains(
            "<versions>\n      <version>1.9</version>\n      <version>1.10</version>\n      <version>2.0-SNAPSHOT</version>\n    </versions>"
        ), "{xml}");
        assert!(xml.contains("<lastUpdated>20270115080500</lastUpdated>"), "{xml}");
        assert_eq!(artifact(&lib(), &[]), None);
    }

    #[test]
    fn snapshot_metadata() {
        let versions = [
            version("1.0", &["lib-1.0.jar"], 0),
            version(
                "2.0-20261205.120000-1",
                &["lib-2.0-20261205.120000-1.jar", "lib-2.0-20261205.120000-1-javadoc.jar"],
                1,
            ),
            version("2.0-20261205.130000-2", &["lib-2.0-20261205.130000-2.jar", "lib-2.0-20261205.130000-2.pom"], 2),
        ];
        let xml = snapshot(&lib(), "2.0-SNAPSHOT", &versions).unwrap();
        assert!(xml.contains("<timestamp>20261205.130000</timestamp>\n      <buildNumber>2</buildNumber>"), "{xml}");
        assert!(xml.contains("<classifier>javadoc</classifier>\n        <extension>jar</extension>\n        <value>2.0-20261205.120000-1</value>"), "{xml}");
        assert!(xml.contains("<extension>jar</extension>\n        <value>2.0-20261205.130000-2</value>"), "{xml}");
        assert!(xml.contains("<extension>pom</extension>"), "{xml}");
        let legacy = [version("3.0-SNAPSHOT", &["lib-3.0-SNAPSHOT.jar"], 0)];
        let xml = snapshot(&lib(), "3.0-SNAPSHOT", &legacy).unwrap();
        assert!(xml.contains("<localCopy>true</localCopy>") && xml.contains("<value>3.0-SNAPSHOT</value>"), "{xml}");
        assert_eq!(snapshot(&lib(), "1.0-SNAPSHOT", &versions), None);
    }
}
