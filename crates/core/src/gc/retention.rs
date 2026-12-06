//! Applying retention policies: which versions a policy deletes, and deleting
//! them through `MetaStore` with an audit record each.

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;

use super::{RetentionPolicy, RetentionVersion, run::Run};
use crate::{
    Carrack, Result,
    audit::{Actor, AuditRecord},
    auth::glob_match,
    model::{Org, RefKind, Registry, RegistryFormat, is_maven_snapshot, maven_snapshot_base},
};

/// Why a version is deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    /// Not among the newest `keep_latest`, and `max_age` is not set.
    KeepLatest,
    /// Older than `max_age` and, when `keep_latest` is set, not among the newest.
    MaxAge,
    /// An untagged OCI manifest older than `untagged_max_age`.
    UntaggedMaxAge,
    /// A Maven snapshot build not among the newest `snapshot_keep_latest` of
    /// its snapshot, and `snapshot_max_age` is not set.
    SnapshotKeepLatest,
    /// A Maven snapshot build older than `snapshot_max_age` and, when
    /// `snapshot_keep_latest` is set, not among the newest of its snapshot.
    SnapshotMaxAge,
    /// Needed only by versions that are deleted: a manifest of a deleted
    /// index, or a referrer of a deleted subject.
    Dependent,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeepLatest => "keep_latest",
            Self::MaxAge => "max_age",
            Self::UntaggedMaxAge => "untagged_max_age",
            Self::SnapshotKeepLatest => "snapshot_keep_latest",
            Self::SnapshotMaxAge => "snapshot_max_age",
            Self::Dependent => "dependent",
        }
    }
}

/// A version a policy deletes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    pub version_id: String,
    pub version: String,
    pub rule: Rule,
}

/// Decides which versions of one package `policy` deletes.
///
/// Versions that another version of the package needs (an index's
/// manifests, a referrer through its subject) are *dependents*; the rest are
/// *roots*. The rules judge roots only: `keep_latest` ranks roots by age, so
/// a multi-platform image counts once. In Maven registries releases are
/// ranked among themselves by `keep_latest` and `max_age`, and each
/// snapshot's builds among themselves by `snapshot_keep_latest` and
/// `snapshot_max_age`. Tagged versions and roots no rule deletes are kept, and keeping spreads along references until nothing
/// changes: a kept index keeps its manifests, a kept referrer its subject,
/// and a kept subject its referrers. Everything not kept is deleted.
pub fn plan(
    policy: &RetentionPolicy,
    format: RegistryFormat,
    versions: &[RetentionVersion],
    now: DateTime<Utc>,
) -> Vec<Planned> {
    let by_digest: HashMap<&str, usize> =
        versions.iter().enumerate().filter_map(|(i, v)| v.version.digest.as_ref().map(|d| (d.as_str(), i))).collect();
    let mut needs = vec![Vec::new(); versions.len()];
    let mut dependent = vec![false; versions.len()];
    for (i, v) in versions.iter().enumerate() {
        for reference in &v.refs {
            let Some(&j) = by_digest.get(reference.digest.as_str()).filter(|&&j| j != i) else { continue };
            match reference.kind {
                RefKind::Manifest => {
                    needs[i].push(j);
                    dependent[j] = true;
                }
                RefKind::Subject => {
                    needs[i].push(j);
                    needs[j].push(i);
                    dependent[i] = true;
                }
                RefKind::Blob => {}
            }
        }
    }

    let mut roots: Vec<usize> = (0..versions.len()).filter(|&i| !dependent[i]).collect();
    roots.sort_by(|&a, &b| {
        let (a, b) = (&versions[a].version, &versions[b].version);
        b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id))
    });
    let mut rules = vec![None; versions.len()];
    let mut ranks: HashMap<Option<String>, usize> = HashMap::new();
    for &i in &roots {
        let v = &versions[i];
        let snapshot = (format == RegistryFormat::Maven && is_maven_snapshot(&v.version.version))
            .then(|| maven_snapshot_base(&v.version.version).unwrap_or_else(|| v.version.version.clone()));
        let ((keep_latest, max_age), (by_rank, by_age)) = match snapshot {
            Some(_) => (
                (policy.snapshot_keep_latest, policy.snapshot_max_age),
                (Rule::SnapshotKeepLatest, Rule::SnapshotMaxAge),
            ),
            None => ((policy.keep_latest, policy.max_age), (Rule::KeepLatest, Rule::MaxAge)),
        };
        let rank = ranks.entry(snapshot).or_default();
        let age = now - v.version.created_at;
        let latest = keep_latest.map(|n| *rank < n as usize);
        *rank += 1;
        let young = max_age.map(|max| age < max.0);
        let untagged = format == RegistryFormat::Oci
            && v.tags.is_empty()
            && policy.untagged_max_age.is_some_and(|max| age >= max.0);
        rules[i] = match (latest, young) {
            _ if untagged => Some(Rule::UntaggedMaxAge),
            (Some(false), None) => Some(by_rank),
            (None | Some(false), Some(false)) => Some(by_age),
            _ => None,
        };
    }

    let mut kept = vec![false; versions.len()];
    let mut queue: VecDeque<usize> = (0..versions.len())
        .filter(|&i| !versions[i].tags.is_empty() || (!dependent[i] && rules[i].is_none()))
        .collect();
    for &i in &queue {
        kept[i] = true;
    }
    while let Some(i) = queue.pop_front() {
        for &j in &needs[i] {
            if !kept[j] {
                kept[j] = true;
                queue.push_back(j);
            }
        }
    }
    (0..versions.len())
        .filter(|&i| !kept[i])
        .map(|i| Planned {
            version_id: versions[i].version.id.clone(),
            version: versions[i].version.version.clone(),
            rule: rules[i].unwrap_or(Rule::Dependent),
        })
        .collect()
}

/// A version a policy would delete, as a preview shows it.
#[derive(Clone, Debug, Serialize)]
pub struct PreviewVersion {
    pub package: String,
    pub version: String,
    pub rule: Rule,
    pub created_at: DateTime<Utc>,
    pub size: i64,
}

/// What a policy would delete in a registry right now.
#[derive(Clone, Debug, Serialize)]
pub struct RetentionPreview {
    /// The first \`limit\` versions, by package name.
    pub versions: Vec<PreviewVersion>,
    /// How many versions the policy would delete in all.
    pub total: u64,
    /// Packages the policy's \`packages\` glob matched.
    pub packages: u64,
}

/// Plans \`policy\` against a registry without deleting or recording anything
/// and without the lease, so an unsaved policy can be checked. A run
/// deciding later may differ as versions are pushed and tags move.
pub async fn preview(
    carrack: &Carrack,
    registry: &Registry,
    policy: &RetentionPolicy,
    limit: usize,
) -> Result<RetentionPreview> {
    let pattern = policy.packages.as_deref().unwrap_or("*");
    let now = Utc::now();
    let mut preview = RetentionPreview { versions: Vec::new(), total: 0, packages: 0 };
    let mut after: Option<String> = None;
    loop {
        let packages = carrack.meta.list_packages(&registry.id, after.as_deref(), 100).await?;
        let Some(last) = packages.last() else { break };
        after = Some(last.name.clone());
        for package in packages.iter().filter(|p| glob_match(pattern, &p.name)) {
            preview.packages += 1;
            let versions = carrack.meta.retention_versions(&package.id).await?;
            let planned = plan(policy, registry.format, &versions, now);
            preview.total += planned.len() as u64;
            let room = limit.saturating_sub(preview.versions.len());
            for planned in planned.into_iter().take(room) {
                let version = versions.iter().find(|v| v.version.id == planned.version_id).map(|v| &v.version);
                preview.versions.push(PreviewVersion {
                    package: package.name.clone(),
                    version: planned.version,
                    rule: planned.rule,
                    created_at: version.map_or(now, |v| v.created_at),
                    size: version.map_or(0, |v| v.size),
                });
            }
        }
    }
    Ok(preview)
}

impl Run<'_> {
    /// Applies a registry's policy to every package it matches.
    pub(super) async fn retention(&mut self, org: &Org, registry: &Registry, policy: &RetentionPolicy) -> Result<()> {
        let pattern = policy.packages.as_deref().unwrap_or("*");
        let mut after: Option<String> = None;
        loop {
            self.keep_lease().await?;
            let packages = self.carrack.meta.list_packages(&registry.id, after.as_deref(), 100).await?;
            let Some(last) = packages.last() else { break };
            after = Some(last.name.clone());
            for package in packages.iter().filter(|p| glob_match(pattern, &p.name)) {
                let versions = self.carrack.meta.retention_versions(&package.id).await?;
                let mut pending = plan(policy, registry.format, &versions, self.now);
                let target = |version: &str| format!("{}/{}/{}@{version}", org.slug, registry.slug, package.name);
                if self.record.dry_run {
                    for planned in pending {
                        self.record.stats.versions_deleted += 1;
                        self.report_version(org, registry, &package.name, &planned);
                    }
                    continue;
                }
                // A version is only deleted once nothing references it, so
                // referrers and indexes go before what they point at.
                loop {
                    let before = pending.len();
                    let mut still = Vec::new();
                    for planned in pending {
                        let audit = AuditRecord {
                            org_id: Some(org.id.clone()),
                            actor: Actor::system(),
                            action: "version.delete".to_owned(),
                            target: target(&planned.version),
                            details: json!({
                                "reason": "retention",
                                "registry": format!("{}/{}", org.slug, registry.slug),
                                "rule": planned.rule.as_str(),
                                "policy": policy,
                                "run_id": self.record.id,
                                "requested_by": self.record.requested_by,
                            }),
                            ip: None,
                            user_agent: None,
                        };
                        if self.carrack.meta.delete_version_if_unreferenced(&planned.version_id, &audit).await? {
                            self.record.stats.versions_deleted += 1;
                            self.report_version(org, registry, &package.name, &planned);
                        } else {
                            still.push(planned);
                        }
                    }
                    pending = still;
                    if pending.is_empty() || pending.len() == before {
                        break;
                    }
                }
                self.record.stats.versions_skipped += pending.len() as u64;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use serde_json::Value;

    use super::*;
    use crate::{
        Digest,
        model::{Version, VersionRef},
    };

    fn version(name: &str, days_old: i64, tags: &[&str], refs: Vec<VersionRef>) -> RetentionVersion {
        RetentionVersion {
            version: Version {
                id: name.to_owned(),
                package_id: "p".into(),
                version: name.to_owned(),
                digest: Some(Digest::sha256(name.as_bytes())),
                size: 1,
                metadata: Value::Null,
                yanked: false,
                created_at: now() - TimeDelta::days(days_old),
                created_by: None,
            },
            tags: tags.iter().map(|t| t.to_string()).collect(),
            refs,
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn to(kind: RefKind, name: &str) -> VersionRef {
        VersionRef { kind, digest: Digest::sha256(name.as_bytes()) }
    }

    fn deleted(policy: &str, format: RegistryFormat, versions: &[RetentionVersion]) -> Vec<(String, Rule)> {
        let policy: RetentionPolicy = serde_json::from_str(policy).unwrap();
        let mut out: Vec<_> = plan(&policy, format, versions, now()).into_iter().map(|p| (p.version, p.rule)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn names(list: &[(&str, Rule)]) -> Vec<(String, Rule)> {
        list.iter().map(|(n, r)| (n.to_string(), *r)).collect()
    }

    #[test]
    fn keep_latest_and_max_age() {
        let versions = [
            version("1.0.0", 40, &["latest"], vec![]),
            version("1.1.0", 30, &[], vec![]),
            version("1.2.0", 20, &[], vec![]),
            version("1.3.0", 10, &[], vec![]),
            version("1.4.0", 1, &[], vec![]),
        ];
        let npm = RegistryFormat::Npm;
        assert_eq!(
            deleted(r#"{"keep_latest": 2}"#, npm, &versions),
            names(&[("1.1.0", Rule::KeepLatest), ("1.2.0", Rule::KeepLatest)])
        );
        assert_eq!(
            deleted(r#"{"max_age": "15d"}"#, npm, &versions),
            names(&[("1.1.0", Rule::MaxAge), ("1.2.0", Rule::MaxAge)])
        );
        assert_eq!(
            deleted(r#"{"keep_latest": 3, "max_age": "15d"}"#, npm, &versions),
            names(&[("1.1.0", Rule::MaxAge)])
        );
        assert_eq!(
            deleted(r#"{"keep_latest": 1, "max_age": "25d"}"#, npm, &versions),
            names(&[("1.1.0", Rule::MaxAge)])
        );
    }

    #[test]
    fn untagged_manifests_and_their_dependents() {
        let oci = RegistryFormat::Oci;
        let versions = [
            // A tagged multi-platform index and its two manifests.
            version("amd64", 30, &[], vec![]),
            version("arm64", 30, &[], vec![]),
            version("index", 30, &["v1"], vec![to(RefKind::Manifest, "amd64"), to(RefKind::Manifest, "arm64")]),
            // An old untagged index whose manifest is shared with nothing.
            version("old-amd64", 60, &[], vec![]),
            version("old-index", 60, &[], vec![to(RefKind::Manifest, "old-amd64")]),
            // A signature of the tagged index, and of the old one.
            version("sig", 50, &[], vec![to(RefKind::Subject, "index")]),
            version("old-sig", 1, &[], vec![to(RefKind::Subject, "old-index")]),
            // A young untagged image.
            version("fresh", 1, &[], vec![]),
        ];
        assert_eq!(
            deleted(r#"{"untagged_max_age": "7d"}"#, oci, &versions),
            names(&[("old-amd64", Rule::Dependent), ("old-index", Rule::UntaggedMaxAge), ("old-sig", Rule::Dependent)])
        );
        // An untagged referrer keeps its subject, which keeps its manifests.
        let mut kept_by_referrer = versions.clone();
        kept_by_referrer[6].tags.push("sig".into());
        assert!(deleted(r#"{"untagged_max_age": "7d"}"#, oci, &kept_by_referrer).is_empty());
        // keep_latest counts roots, so manifests inside an index do not use up the count.
        assert_eq!(
            deleted(r#"{"keep_latest": 1}"#, oci, &versions),
            names(&[("old-amd64", Rule::Dependent), ("old-index", Rule::KeepLatest), ("old-sig", Rule::Dependent)])
        );
    }

    #[test]
    fn untagged_rule_is_oci_only() {
        let versions = [version("1.0.0", 30, &[], vec![])];
        assert!(deleted(r#"{"untagged_max_age": "7d"}"#, RegistryFormat::Npm, &versions).is_empty());
    }

    #[test]
    fn maven_snapshots_are_judged_per_snapshot() {
        let maven = RegistryFormat::Maven;
        let versions = [
            version("1.0", 40, &[], vec![]),
            version("1.1", 30, &[], vec![]),
            version("1.2-20261101.000000-1", 35, &[], vec![]),
            version("1.2-20261102.000000-2", 25, &[], vec![]),
            version("1.2-20261103.000000-3", 5, &["1.2-SNAPSHOT"], vec![]),
            version("2.0-20261103.000000-1", 20, &[], vec![]),
            version("2.0-SNAPSHOT", 2, &[], vec![]),
        ];
        // Releases count only releases; snapshots are kept without snapshot rules.
        assert_eq!(deleted(r#"{"keep_latest": 1}"#, maven, &versions), names(&[("1.0", Rule::KeepLatest)]));
        // Each snapshot keeps its newest builds; the tagged newest is always kept.
        assert_eq!(
            deleted(r#"{"snapshot_keep_latest": 1}"#, maven, &versions),
            names(&[
                ("1.2-20261101.000000-1", Rule::SnapshotKeepLatest),
                ("1.2-20261102.000000-2", Rule::SnapshotKeepLatest),
                ("2.0-20261103.000000-1", Rule::SnapshotKeepLatest),
            ])
        );
        assert_eq!(
            deleted(r#"{"snapshot_keep_latest": 2, "snapshot_max_age": "30d"}"#, maven, &versions),
            names(&[("1.2-20261101.000000-1", Rule::SnapshotMaxAge)])
        );
        // Outside Maven, a SNAPSHOT-looking version is an ordinary one.
        assert_eq!(
            deleted(r#"{"keep_latest": 6}"#, RegistryFormat::Npm, &versions),
            names(&[("1.0", Rule::KeepLatest)])
        );
    }
}
