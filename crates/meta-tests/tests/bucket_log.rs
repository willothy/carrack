//! What the bucket log is for: an empty disk restores every acknowledged
//! write, a write whose segment did not land is not lost, a second writer is
//! fenced at its first segment, and a gap stops a restore. Each scenario runs
//! on an in-memory bucket and, with `CARRACK_TEST_S3_URL`, on S3 (MinIO in CI,
//! whose conditional writes behave like S3's).

use std::{sync::Arc, time::Duration};

use carrack_core::{
    Digest,
    audit::{Actor, AuditRecord},
    meta::MetaStore,
    model::{Org, Publish, RefKind, Registry, RegistryFormat, VersionRef, Visibility, new_id},
};
use carrack_meta_tests::{
    faulty::{Fault, Faulty},
    fixtures::{self, Logged, dump, memory_log, open_logged, s3_log, verify_audit_chains},
};
use carrack_meta_turso::{BucketLog, TursoMeta};
use futures::TryStreamExt;
use serde_json::json;

macro_rules! on_each_bucket {
    ($($scenario:ident),* $(,)?) => {
        mod memory {
            $(
                #[tokio::test]
                async fn $scenario() {
                    super::$scenario(super::memory_log()).await;
                }
            )*
        }
        mod s3 {
            $(
                #[tokio::test]
                async fn $scenario() {
                    if let Some(log) = super::s3_log() {
                        super::$scenario(log).await;
                    }
                }
            )*
        }
    };
}

on_each_bucket!(
    an_empty_disk_restores_every_acknowledged_write,
    a_failed_put_ships_with_the_next_write,
    a_crash_between_commit_and_put_ships_on_restart,
    a_put_that_landed_but_failed_is_not_another_writer,
    a_restore_fences_the_old_writer,
    the_second_of_two_writers_on_one_generation_is_fenced,
    a_gap_stops_the_restore,
    snapshots_prune_the_log_and_do_not_block_writers,
    a_data_directory_refuses_another_databases_log,
);

fn record(org_id: Option<&str>, action: &str) -> AuditRecord {
    AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: Actor::system(),
        action: action.into(),
        target: "t".into(),
        details: json!({ "n": 1 }),
        ip: None,
        user_agent: None,
    }
}

fn org(slug: &str) -> Org {
    Org { id: new_id(), slug: slug.into(), name: slug.into(), created_at: chrono::Utc::now() }
}

async fn registry(meta: &dyn MetaStore, org: &Org, slug: &str) -> carrack_core::Result<Registry> {
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: slug.into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: None,
        created_at: chrono::Utc::now(),
        upstream: None,
    };
    meta.create_registry(&registry, &record(Some(&org.id), "registry.create")).await?;
    Ok(registry)
}

async fn registries(meta: &dyn MetaStore, org: &Org) -> Vec<String> {
    meta.list_registries(&org.id).await.unwrap().into_iter().map(|r| r.slug).collect()
}

/// Wraps the log's store so a test can fail its writes.
fn faulty(mut log: BucketLog) -> (BucketLog, Arc<Faulty>) {
    let faulty = Faulty::new(log.bucket.store.clone());
    log.bucket.store = faulty.clone();
    (log, faulty)
}

/// The log's object keys, relative to its prefix.
async fn keys(log: &BucketLog) -> Vec<String> {
    let mut keys: Vec<String> = log.bucket.list("").map_ok(|(key, _)| key).try_collect().await.unwrap();
    keys.sort();
    keys
}

/// Restores the log onto a fresh disk.
async fn restore(log: &BucketLog) -> (tempfile::TempDir, TursoMeta) {
    let disk = tempfile::tempdir().unwrap();
    let meta = TursoMeta::open_logged(disk.path().join("meta.db"), log).await.unwrap();
    (disk, meta)
}

fn assert_fenced<T>(result: carrack_core::Result<T>, why: &str) {
    let Err(err) = result else { panic!("expected a refusal mentioning {why:?}") };
    assert!(err.to_string().contains(why), "unexpected error: {err}");
}

async fn an_empty_disk_restores_every_acknowledged_write(log: BucketLog) {
    let (logged, meta) = open_logged(BucketLog { snapshot_every: 1000, ..log }).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();
    let containers = registry(&meta, &acme, "containers").await.unwrap();
    let mut published = Vec::new();
    for (version, tags) in [("1", &["old"][..]), ("2", &["latest", "stable"][..])] {
        let publish = Publish {
            registry_id: containers.id.clone(),
            package_name: "app".into(),
            version: version.into(),
            digest: Some(Digest::sha256(version.as_bytes())),
            size: 1,
            metadata: json!({ "v": version, "blob": [0, 255] }),
            refs: vec![VersionRef { kind: RefKind::Blob, digest: Digest::sha256(b"layer") }],
            tags: tags.iter().map(|t| t.to_string()).collect(),
            created_by: None,
        };
        published.push(meta.publish(&publish, &record(Some(&acme.id), "version.publish")).await.unwrap());
    }
    // The restore starts from this snapshot and replays the rest.
    assert!(meta.snapshot().await.unwrap().is_some());
    meta.delete_version(&published[0].version.id, &record(Some(&acme.id), "version.delete")).await.unwrap();
    meta.secret("session-signing-key", vec![7; 32]).await.unwrap();
    drop(meta);
    let original = dump(&logged.dir.path().join("meta.db")).await;

    let (disk, restored) = restore(&logged.log).await;
    let package = &published[1].package.id;
    let versions: Vec<_> = restored.list_versions(package).await.unwrap().into_iter().map(|v| v.id).collect();
    assert_eq!(versions, [published[1].version.id.clone()]);
    let tags: Vec<_> = restored.list_tags(package, None, 10).await.unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(tags, ["latest", "stable"]);
    assert_eq!(restored.secret("session-signing-key", vec![]).await.unwrap(), vec![7; 32]);
    verify_audit_chains(&restored).await;
    drop(restored);
    assert_eq!(dump(&disk.path().join("meta.db")).await, original);

    // The restore sealed generation 1 and started generation 2 from a
    // snapshot; the restored store writes there, and restores again.
    let keys = keys(&logged.log).await;
    assert!(keys.contains(&"snap/0000000002/00000000000000000000.snap".to_owned()), "{keys:?}");
    let restored = TursoMeta::open_logged(disk.path().join("meta.db"), &logged.log).await.unwrap();
    registry(&restored, &acme, "after-restore").await.unwrap();
    drop(restored);
    let (_again, twice) = restore(&logged.log).await;
    assert_eq!(registries(&twice, &acme).await, ["after-restore", "containers"]);
    verify_audit_chains(&twice).await;
}

async fn a_failed_put_ships_with_the_next_write(log: BucketLog) {
    let (log, faults) = faulty(log);
    let (logged, meta) = open_logged(log).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();

    faults.set(Fault::FailPuts);
    let err = registry(&meta, &acme, "unshipped").await.unwrap_err().to_string();
    assert!(err.contains("not written to the metadata log"), "{err}");
    // Committed locally, so this replica already serves it.
    assert_eq!(registries(&meta, &acme).await, ["unshipped"]);

    faults.set(Fault::None);
    registry(&meta, &acme, "next").await.unwrap();
    fixtures::restore_matches(logged, meta).await;
}

async fn a_crash_between_commit_and_put_ships_on_restart(log: BucketLog) {
    let (log, faults) = faulty(log);
    let (logged, meta) = open_logged(log).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();
    faults.set(Fault::FailPuts);
    assert!(registry(&meta, &acme, "unshipped").await.is_err());
    drop(meta);

    // The bucket is still failing: startup refuses rather than run with
    // changes it cannot ship.
    assert!(TursoMeta::open_logged(logged.dir.path().join("meta.db"), &logged.log).await.is_err());

    faults.set(Fault::None);
    let meta = TursoMeta::open_logged(logged.dir.path().join("meta.db"), &logged.log).await.unwrap();
    drop(meta);
    let (_disk, restored) = restore(&logged.log).await;
    assert_eq!(registries(&restored, &acme).await, ["unshipped"]);
    verify_audit_chains(&restored).await;
}

async fn a_put_that_landed_but_failed_is_not_another_writer(log: BucketLog) {
    let (log, faults) = faulty(log);
    let (logged, meta) = open_logged(log).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();

    faults.set(Fault::LandThenFail);
    assert!(registry(&meta, &acme, "landed").await.is_err());
    faults.set(Fault::None);
    registry(&meta, &acme, "next").await.unwrap();

    // Again, then a crash before the next write.
    faults.set(Fault::LandThenFail);
    assert!(registry(&meta, &acme, "landed-before-crash").await.is_err());
    drop(meta);
    faults.set(Fault::None);
    let meta = TursoMeta::open_logged(logged.dir.path().join("meta.db"), &logged.log).await.unwrap();
    registry(&meta, &acme, "after-restart").await.unwrap();
    assert_eq!(registries(&meta, &acme).await, ["after-restart", "landed", "landed-before-crash", "next"]);
    fixtures::restore_matches(logged, meta).await;
}

async fn a_restore_fences_the_old_writer(log: BucketLog) {
    let (old_disk, old) = open_logged(log).await;
    let acme = org("acme");
    old.create_org(&acme, &record(None, "org.create")).await.unwrap();
    registry(&old, &acme, "before").await.unwrap();

    // A second carrack on an empty disk, while the first still runs.
    let fenced = old.fenced();
    let (_new_disk, new) = restore(&old_disk.log).await;
    let fenced = tokio::spawn(fenced);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!fenced.is_finished(), "fenced before its next write");
    assert_fenced(registry(&old, &acme, "lost").await, "sealed by a restore");
    let reason = tokio::time::timeout(Duration::from_secs(5), fenced).await.unwrap().unwrap();
    assert!(reason.contains("sealed by a restore"), "{reason}");
    assert_fenced(registry(&old, &acme, "lost-again").await, "metadata writes are stopped");
    // Reads keep working, and the refused writes reached no one.
    assert_eq!(registries(&old, &acme).await, ["before", "lost"]);
    registry(&new, &acme, "after").await.unwrap();
    drop(old);
    drop(new);

    // The old data directory cannot rejoin, and says how to recover.
    let reopened = TursoMeta::open_logged(old_disk.dir.path().join("meta.db"), &old_disk.log).await;
    assert_fenced(reopened, "superseded");
    let reopened = TursoMeta::open_logged(old_disk.dir.path().join("meta.db"), &old_disk.log).await;
    assert_fenced(reopened, "Remove meta.db from the data directory");

    let (_disk, restored) = restore(&old_disk.log).await;
    assert_eq!(registries(&restored, &acme).await, ["after", "before"]);
    verify_audit_chains(&restored).await;
}

async fn the_second_of_two_writers_on_one_generation_is_fenced(log: BucketLog) {
    let (first, meta) = open_logged(log).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();
    drop(meta);
    // A copied volume: two data directories in the same generation.
    let copy = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(first.dir.path()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
    }
    let a = TursoMeta::open_logged(first.dir.path().join("meta.db"), &first.log).await.unwrap();
    let b = TursoMeta::open_logged(copy.path().join("meta.db"), &first.log).await.unwrap();
    registry(&a, &acme, "a").await.unwrap();
    assert_fenced(registry(&b, &acme, "b").await, "written by another carrack");
    assert_fenced(registry(&b, &acme, "b-again").await, "metadata writes are stopped");
    registry(&a, &acme, "a-again").await.unwrap();
    drop(a);
    drop(b);
    let reopened = TursoMeta::open_logged(copy.path().join("meta.db"), &first.log).await;
    assert_fenced(reopened, "superseded");
    let (_disk, restored) = restore(&first.log).await;
    assert_eq!(registries(&restored, &acme).await, ["a", "a-again"]);
}

async fn a_gap_stops_the_restore(log: BucketLog) {
    let (logged, meta) = open_logged(BucketLog { snapshot_every: 1000, ..log }).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();
    for slug in ["a", "b", "c"] {
        registry(&meta, &acme, slug).await.unwrap();
    }
    // Segment 1 is the migrations, 2 the org, then one per registry.
    let keys_before = keys(&logged.log).await;
    let b = "log/0000000001/00000000000000000004.seg";
    assert!(keys_before.contains(&b.to_owned()), "{keys_before:?}");
    logged.log.bucket.delete_if_exists(&logged.log.bucket.path(b)).await.unwrap();

    let (_disk, restored) = restore(&logged.log).await;
    assert_eq!(registries(&restored, &acme).await, ["a"]);
    verify_audit_chains(&restored).await;
    // The seal goes after the last segment, past the gap, so the writer that
    // wrote it is fenced too.
    assert!(keys(&logged.log).await.contains(&"log/0000000001/00000000000000000006.seg".to_owned()));
    assert_fenced(registry(&meta, &acme, "d").await, "sealed by a restore");
}

async fn snapshots_prune_the_log_and_do_not_block_writers(log: BucketLog) {
    let (log, faults) = faulty(BucketLog { snapshot_every: 1000, ..log });
    let (logged, meta) = open_logged(log).await;
    let acme = org("acme");
    meta.create_org(&acme, &record(None, "org.create")).await.unwrap();
    for i in 0..3 {
        registry(&meta, &acme, &format!("r{i}")).await.unwrap();
    }
    assert_eq!(meta.snapshot().await.unwrap(), Some(5));
    assert_eq!(meta.snapshot().await.unwrap(), None, "nothing new to snapshot");
    let keys_now = keys(&logged.log).await;
    assert_eq!(keys_now, ["database", "snap/0000000001/00000000000000000005.snap"]);

    // While a snapshot is stopped mid-upload, writers carry on: the writes
    // commit before the upload is released, so a snapshot that blocked them
    // would never finish (the timeout only turns that deadlock into a failure).
    let hold = faults.hold_next_snapshot();
    registry(&meta, &acme, "r3").await.unwrap();
    let writes = async {
        hold.reached().await;
        for i in 4..9 {
            registry(&meta, &acme, &format!("r{i}")).await.unwrap();
        }
        hold.release();
    };
    let both = async { tokio::join!(meta.snapshot(), writes).0 };
    let snapshot = tokio::time::timeout(Duration::from_secs(30), both).await.expect("writes waited for the snapshot");
    assert_eq!(snapshot.unwrap(), Some(6), "the snapshot covers what was committed when it started");
    assert_eq!(registries(&meta, &acme).await, ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]);

    // A restore starts generation 2; its first snapshot prunes generation 1
    // down to the seal that fences its old writer.
    drop(meta);
    let (_disk, restored) = restore(&logged.log).await;
    registry(&restored, &acme, "gen2").await.unwrap();
    assert_eq!(restored.snapshot().await.unwrap(), Some(1));
    assert_eq!(
        keys(&logged.log).await,
        ["database", "log/0000000001/00000000000000000012.seg", "snap/0000000002/00000000000000000001.snap"]
    );
    fixtures::restore_matches(Logged { dir: _disk, log: logged.log.clone() }, restored).await;
}

async fn a_data_directory_refuses_another_databases_log(log: BucketLog) {
    let (first, meta) = open_logged(log).await;
    meta.create_org(&org("first"), &record(None, "org.create")).await.unwrap();
    drop(meta);
    let other = BucketLog { bucket: memory_log().bucket, snapshot_every: 1000 };
    let (second, meta) = open_logged(other).await;
    meta.create_org(&org("second"), &record(None, "org.create")).await.unwrap();
    drop(meta);

    let mixed = TursoMeta::open_logged(first.dir.path().join("meta.db"), &second.log).await;
    assert_fenced(mixed, "not this data directory's");

    // A plain database that never logged cannot take over a log either.
    let plain = tempfile::tempdir().unwrap();
    drop(TursoMeta::open(plain.path().join("meta.db")).await.unwrap());
    let adopted = TursoMeta::open_logged(plain.path().join("meta.db"), &first.log).await;
    assert_fenced(adopted, "did not write");

    // An empty log adopts an existing database as a new generation.
    let empty = memory_log();
    let meta = TursoMeta::open_logged(first.dir.path().join("meta.db"), &empty).await.unwrap();
    assert!(meta.org_by_slug("first").await.unwrap().is_some());
    drop(meta);
    let (_disk, restored) = restore(&empty).await;
    assert!(restored.org_by_slug("first").await.unwrap().is_some());
}
