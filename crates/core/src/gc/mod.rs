//! Retention policies and garbage collection.
//!
//! Garbage collection removes what nothing can reach any more: blobs that no
//! package links and no version references, objects in the bucket that have
//! no blob row (left by crashes), and abandoned uploads. Retention policies
//! decide which versions to delete in the first place. See the "Garbage
//! collection" section of docs/architecture.md for the race analysis.

mod retention;
mod run;
mod sweep;

use std::{fmt, str::FromStr};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use self::{
    retention::{Planned, PreviewVersion, RetentionPreview, Rule, plan, preview},
    run::{BlobReport, Collector, GcConfig, GcReport, RunRequest, Scope, VersionReport},
};
use crate::{
    Digest, Error, Result,
    model::{RegistryFormat, Version, VersionRef},
};

/// The lease that admits one garbage collection or retention run at a time
/// per metadata database.
pub const GC_LEASE: &str = "gc";

/// A length of time written as a whole number and a unit: `90s`, `30m`,
/// `24h`, `7d`, or `2w`. A bare `0` is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Period(pub TimeDelta);

const UNITS: [(&str, i64); 5] = [("w", 7 * 86_400), ("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)];

impl FromStr for Period {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s == "0" {
            return Ok(Self(TimeDelta::zero()));
        }
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (number, unit) = s.split_at(split);
        let seconds = UNITS.iter().find(|(name, _)| *name == unit).map(|(_, seconds)| *seconds);
        match (number.parse::<i64>(), seconds) {
            (Ok(n), Some(seconds)) => n
                .checked_mul(seconds)
                .and_then(TimeDelta::try_seconds)
                .map(Self)
                .ok_or_else(|| Error::invalid(format!("duration {s:?} is too long"))),
            _ => Err(Error::invalid(format!("invalid duration {s:?}: use a number and s, m, h, d, or w, like 24h"))),
        }
    }
}

impl fmt::Display for Period {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.num_seconds();
        if seconds == 0 {
            return f.write_str("0");
        }
        let (unit, size) = UNITS.iter().find(|(_, size)| seconds % size == 0).expect("seconds divide by 1");
        write!(f, "{}{unit}", seconds / size)
    }
}

impl Serialize for Period {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Period {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Which versions of a registry's packages to delete. Each rule keeps some
/// versions; a version is deleted when no configured rule keeps it. Tagged
/// versions (OCI tags, npm dist-tags) are always kept, as is everything a
/// kept version needs: the manifests of a kept index, the subject of a kept
/// referrer, and the referrers of a kept subject.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Whether scheduled garbage collection applies the policy. A manual
    /// retention run applies it either way.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Only packages whose names match this glob (`*` matches anything) are
    /// considered; others are left alone. Defaults to every package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<String>,
    /// Keeps the newest N versions of each package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_latest: Option<u32>,
    /// Keeps versions younger than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<Period>,
    /// OCI only: deletes untagged manifests older than this, whatever the
    /// other rules say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untagged_max_age: Option<Period>,
    /// Maven only: keeps the newest N builds of each snapshot
    /// (`1.0-SNAPSHOT`). In Maven registries `keep_latest` and `max_age`
    /// judge releases, and these two rules judge snapshot builds; with
    /// neither set, snapshots are kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_keep_latest: Option<u32>,
    /// Maven only: keeps snapshot builds younger than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_max_age: Option<Period>,
}

fn enabled_by_default() -> bool {
    true
}

impl RetentionPolicy {
    pub fn validate(&self, format: RegistryFormat) -> Result<()> {
        let snapshots = self.snapshot_keep_latest.is_some() || self.snapshot_max_age.is_some();
        if self.keep_latest.is_none() && self.max_age.is_none() && self.untagged_max_age.is_none() && !snapshots {
            return Err(Error::invalid("a retention policy needs keep_latest, max_age, or untagged_max_age"));
        }
        if self.keep_latest == Some(0) || self.snapshot_keep_latest == Some(0) {
            return Err(Error::invalid("keep_latest must be at least 1"));
        }
        let ages = [self.max_age, self.untagged_max_age, self.snapshot_max_age];
        if ages.into_iter().flatten().any(|age| age.0 <= TimeDelta::zero()) {
            return Err(Error::invalid("retention ages must be longer than zero"));
        }
        if self.untagged_max_age.is_some() && format != RegistryFormat::Oci {
            return Err(Error::invalid("untagged_max_age applies only to OCI registries"));
        }
        if snapshots && format != RegistryFormat::Maven {
            return Err(Error::invalid("snapshot_keep_latest and snapshot_max_age apply only to Maven registries"));
        }
        if self.packages.as_deref().is_some_and(str::is_empty) {
            return Err(Error::invalid("packages must be a non-empty glob"));
        }
        Ok(())
    }
}

/// A version with what retention needs to judge it: the tags pointing at it
/// and the digests it references.
#[derive(Clone, Debug)]
pub struct RetentionVersion {
    pub version: Version,
    pub tags: Vec<String>,
    pub refs: Vec<VersionRef>,
}

/// A blob that garbage collection may delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobCandidate {
    pub digest: Digest,
    pub size: i64,
    /// Already claimed by an earlier run that did not finish.
    pub claimed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GcKind {
    /// Retention for every registry with an enabled policy, then the sweep
    /// of uploads, blobs, and orphaned objects.
    Full,
    /// Retention for one registry, without a sweep.
    Retention,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GcTrigger {
    Schedule,
    Api,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GcStatus {
    Running,
    Succeeded,
    /// Finished with errors; `errors` says which steps failed.
    Failed,
}

macro_rules! str_enum {
    ($ty:ty { $($variant:ident => $name:literal),* $(,)? }) => {
        impl $ty {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name),* }
            }
        }

        impl FromStr for $ty {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self> {
                match s {
                    $($name => Ok(Self::$variant),)*
                    other => Err(Error::invalid(format!("unknown {} {other:?}", stringify!($ty)))),
                }
            }
        }
    };
}

str_enum!(GcKind { Full => "full", Retention => "retention" });
str_enum!(GcTrigger { Schedule => "schedule", Api => "api" });
str_enum!(GcStatus { Running => "running", Succeeded => "succeeded", Failed => "failed" });

/// What a run deleted, or would delete in a dry run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStats {
    pub versions_deleted: u64,
    /// Versions a policy selected that a concurrent tag or reference saved.
    pub versions_skipped: u64,
    pub blobs_deleted: u64,
    /// Objects in the bucket that had no blob row.
    pub orphans_deleted: u64,
    /// Upload sessions, and leftover parts of sessions that no longer exist.
    pub uploads_deleted: u64,
    pub bytes_freed: u64,
}

/// The record of one garbage collection or retention run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GcRun {
    pub id: String,
    pub kind: GcKind,
    /// The registry of a retention run.
    pub org_id: Option<String>,
    pub registry_id: Option<String>,
    pub trigger: GcTrigger,
    /// The token that asked for an API-triggered run.
    pub requested_by: Option<String>,
    pub dry_run: bool,
    pub status: GcStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub stats: GcStats,
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods() {
        assert_eq!("24h".parse::<Period>().unwrap().0, TimeDelta::hours(24));
        assert_eq!("0".parse::<Period>().unwrap().0, TimeDelta::zero());
        assert_eq!("0s".parse::<Period>().unwrap().0, TimeDelta::zero());
        assert_eq!("2w".parse::<Period>().unwrap().0, TimeDelta::days(14));
        for bad in ["", "h", "10", "1.5h", "-1h", "3y", "99999999999999999w"] {
            assert!(bad.parse::<Period>().is_err(), "{bad:?}");
        }
        assert_eq!("48h".parse::<Period>().unwrap().to_string(), "2d");
        assert_eq!("90m".parse::<Period>().unwrap().to_string(), "90m");
        assert_eq!(serde_json::to_string(&"7d".parse::<Period>().unwrap()).unwrap(), "\"1w\"");
    }

    #[test]
    fn policy_validation() {
        let policy: RetentionPolicy = serde_json::from_str(r#"{"keep_latest": 3}"#).unwrap();
        assert!(policy.enabled);
        assert!(policy.validate(RegistryFormat::Npm).is_ok());
        let untagged: RetentionPolicy = serde_json::from_str(r#"{"untagged_max_age": "7d"}"#).unwrap();
        assert!(untagged.validate(RegistryFormat::Oci).is_ok());
        assert!(untagged.validate(RegistryFormat::Cargo).is_err());
        let snapshots: RetentionPolicy = serde_json::from_str(r#"{"snapshot_keep_latest": 2}"#).unwrap();
        assert!(snapshots.validate(RegistryFormat::Maven).is_ok());
        assert!(snapshots.validate(RegistryFormat::Npm).is_err());
        let zero: RetentionPolicy = serde_json::from_str(r#"{"snapshot_keep_latest": 0}"#).unwrap();
        assert!(zero.validate(RegistryFormat::Maven).is_err());
        let empty: RetentionPolicy = serde_json::from_str(r#"{"enabled": false}"#).unwrap();
        assert!(empty.validate(RegistryFormat::Oci).is_err());
        assert!(serde_json::from_str::<RetentionPolicy>(r#"{"keep_latest": 1, "keep": 2}"#).is_err());
        assert!(serde_json::from_str::<RetentionPolicy>(r#"{"max_age": "soon"}"#).is_err());
    }
}
