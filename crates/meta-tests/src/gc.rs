use std::time::Duration;

use carrack_core::{
    Digest, Error,
    audit::AuditQuery,
    gc::{GcKind, GcRun, GcStatus, GcTrigger, RetentionPolicy},
    meta::MetaStore,
    model::{BlobLink, Publish, RefKind, VersionRef, new_id},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

use crate::support::{audit, publish, setup};

fn link(digest: &Digest) -> BlobLink {
    BlobLink { digest: digest.clone(), size: 7, media_type: None }
}

fn far_future() -> DateTime<Utc> {
    Utc::now() + TimeDelta::hours(1)
}

/// A cutoff after now, once a few milliseconds have passed, so links made
/// before it are stale and links made after it are fresh.
async fn cutoff_now() -> DateTime<Utc> {
    tokio::time::sleep(Duration::from_millis(5)).await;
    let cutoff = Utc::now();
    tokio::time::sleep(Duration::from_millis(5)).await;
    cutoff
}

async fn candidates(meta: &dyn MetaStore, cutoff: DateTime<Utc>) -> Vec<Digest> {
    meta.unreferenced_blobs(cutoff, None, 10).await.unwrap().into_iter().map(|c| c.digest).collect()
}

pub async fn blob_claims_follow_references_and_grace(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let layer = Digest::sha256(b"layer");
    let package = meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
    // Within the grace period nothing is a candidate, and a claim refuses.
    let past = Utc::now() - TimeDelta::hours(1);
    assert!(candidates(meta, past).await.is_empty());
    assert!(!meta.claim_blob(&layer, 7, past).await.unwrap());

    // A version referencing the blob keeps it, whatever the cutoff.
    let m = Digest::sha256(b"m");
    let published = meta
        .publish(&publish(&registry, "app", m.as_str(), &m, &[]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    assert!(candidates(meta, far_future()).await.is_empty());
    assert!(!meta.claim_blob(&layer, 7, far_future()).await.unwrap());

    // Once the version is gone the stale link no longer protects it.
    meta.delete_version(&published.version.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    assert_eq!(candidates(meta, far_future()).await, std::slice::from_ref(&layer));
    assert!(meta.claim_blob(&layer, 7, far_future()).await.unwrap());
    assert!(meta.package_blob(&package.id, &layer).await.unwrap().is_none());
    assert!(meta.unreferenced_blobs(far_future(), None, 10).await.unwrap()[0].claimed);

    // While claimed, linking and publishing it fail and change nothing.
    assert!(matches!(meta.link_blob(&registry.id, "app", &link(&layer)).await, Err(Error::Conflict(_))));
    let again =
        meta.publish(&publish(&registry, "app", "v2", &Digest::sha256(b"m2"), &[]), &audit(Some(&org.id), "x")).await;
    assert!(matches!(again, Err(Error::Conflict(_))));
    assert!(meta.version(&package.id, "v2").await.unwrap().is_none());
    // A claim is never undone; it only completes.
    assert!(meta.claim_blob(&layer, 7, past).await.unwrap());

    meta.delete_claimed_blob(&layer).await.unwrap();
    assert_eq!(meta.missing_blobs(std::slice::from_ref(&layer)).await.unwrap(), std::slice::from_ref(&layer));
    meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
    assert!(meta.missing_blobs(std::slice::from_ref(&layer)).await.unwrap().is_empty());
}

pub async fn orphan_claims_and_touched_links(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let orphan = Digest::sha256(b"orphan");
    assert!(meta.claim_blob(&orphan, 5, far_future()).await.unwrap());
    assert!(meta.missing_blobs(std::slice::from_ref(&orphan)).await.unwrap().is_empty());
    assert!(matches!(meta.link_blob(&registry.id, "app", &link(&orphan)).await, Err(Error::Conflict(_))));
    meta.delete_claimed_blob(&orphan).await.unwrap();
    assert_eq!(meta.missing_blobs(std::slice::from_ref(&orphan)).await.unwrap(), [orphan]);

    // An object without a row that a version refers to is not an orphan.
    let subject = Digest::sha256(b"subject");
    let mut referrer = publish(&registry, "app", "sig", &Digest::sha256(b"sig"), &[]);
    referrer.refs = vec![VersionRef { kind: RefKind::Subject, digest: subject.clone() }];
    meta.publish(&referrer, &audit(Some(&org.id), "version.publish")).await.unwrap();
    assert!(!meta.claim_blob(&subject, 5, far_future()).await.unwrap());

    // Touching returns what the package links and restarts the grace period.
    let layer = Digest::sha256(b"layer");
    let package = meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
    let before_touch = cutoff_now().await;
    let linked = meta.touch_blob_links(&package.id, &[layer.clone(), Digest::sha256(b"nope")]).await.unwrap();
    assert_eq!(linked, std::slice::from_ref(&layer));
    assert!(!meta.claim_blob(&layer, 7, before_touch).await.unwrap());
    assert!(meta.touch_blob_links(&package.id, &[]).await.unwrap().is_empty());
    assert!(meta.missing_blobs(&[]).await.unwrap().is_empty());
}

pub async fn unreferenced_blobs_page_by_digest(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let mut digests: Vec<Digest> = (0..5).map(|i| Digest::sha256(format!("blob {i}").as_bytes())).collect();
    for digest in &digests {
        meta.link_blob(&registry.id, "app", &link(digest)).await.unwrap();
    }
    digests.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let first = meta.unreferenced_blobs(far_future(), None, 2).await.unwrap();
    assert_eq!(first.iter().map(|c| &c.digest).collect::<Vec<_>>(), digests[..2].iter().collect::<Vec<_>>());
    assert!(first.iter().all(|c| c.size == 7 && !c.claimed));
    let rest = meta.unreferenced_blobs(far_future(), Some(&first[1].digest), 10).await.unwrap();
    assert_eq!(rest.iter().map(|c| &c.digest).collect::<Vec<_>>(), digests[2..].iter().collect::<Vec<_>>());
}

pub async fn stale_uploads_page_by_id(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let mut ids = Vec::new();
    for i in 0..3 {
        let upload = carrack_core::model::Upload {
            id: format!("u{i}"),
            registry_id: registry.id.clone(),
            package_name: "app".into(),
            size: 0,
            parts: 0,
            created_at: Utc::now(),
        };
        meta.create_upload(&upload).await.unwrap();
        ids.push(upload.id);
    }
    let cutoff = cutoff_now().await;
    meta.update_upload("u1", 10, 1).await.unwrap();
    let stale: Vec<_> = meta.stale_uploads(cutoff, None, 10).await.unwrap().into_iter().map(|u| u.id).collect();
    assert_eq!(stale, ["u0", "u2"]);
    let page: Vec<_> =
        meta.stale_uploads(far_future(), Some("u0"), 1).await.unwrap().into_iter().map(|u| u.id).collect();
    assert_eq!(page, ["u1"]);
}

pub async fn conditional_version_deletes(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let child = Digest::sha256(b"child");
    let index = Digest::sha256(b"index");
    let a = audit(Some(&org.id), "version.publish");
    let missing = Publish {
        refs: vec![VersionRef { kind: RefKind::Manifest, digest: child.clone() }],
        ..publish(&registry, "app", index.as_str(), &index, &["v1"])
    };
    assert!(matches!(meta.publish(&missing, &a).await, Err(Error::Conflict(_))));
    let child_version =
        meta.publish(&publish(&registry, "app", child.as_str(), &child, &[]), &a).await.unwrap().version;
    let index_version = meta.publish(&missing, &a).await.unwrap();
    let package = index_version.package.id.clone();

    let versions = meta.retention_versions(&package).await.unwrap();
    assert_eq!(versions.len(), 2);
    let listed = versions.iter().find(|v| v.version.id == index_version.version.id).unwrap();
    assert_eq!(listed.tags, ["v1"]);
    assert!(listed.refs.iter().any(|r| r.kind == RefKind::Manifest && r.digest == child));

    let delete = audit(Some(&org.id), "version.delete");
    assert!(!meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
    assert!(!meta.delete_version_if_unreferenced(&index_version.version.id, &delete).await.unwrap());
    meta.delete_tag(&package, "v1", &audit(Some(&org.id), "tag.delete")).await.unwrap();
    assert!(meta.delete_version_if_unreferenced(&index_version.version.id, &delete).await.unwrap());
    assert!(meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
    assert!(!meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
    let events = meta
        .list_audit(&AuditQuery {
            org_id: Some(org.id.clone()),
            action: Some("version.delete".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
}

pub async fn leases_runs_and_policies(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let ttl = TimeDelta::minutes(5);
    assert!(meta.acquire_lease("gc", "a", ttl).await.unwrap());
    assert!(!meta.acquire_lease("gc", "b", ttl).await.unwrap());
    assert!(meta.acquire_lease("gc", "a", ttl).await.unwrap());
    meta.release_lease("gc", "b").await.unwrap();
    assert!(!meta.acquire_lease("gc", "b", ttl).await.unwrap());
    meta.release_lease("gc", "a").await.unwrap();
    assert!(meta.acquire_lease("gc", "b", -TimeDelta::seconds(1)).await.unwrap());
    assert!(meta.acquire_lease("gc", "c", ttl).await.unwrap(), "an expired lease is free");
    assert!(meta.acquire_lease("other", "a", ttl).await.unwrap(), "leases are per name");

    assert!(meta.retention_policy(&registry.id).await.unwrap().is_none());
    let policy: RetentionPolicy = serde_json::from_value(json!({ "keep_latest": 2, "packages": "app*" })).unwrap();
    meta.put_retention_policy(&registry.id, &policy, &audit(Some(&org.id), "retention.update")).await.unwrap();
    assert_eq!(meta.retention_policy(&registry.id).await.unwrap(), Some(policy));
    meta.delete_registry(&registry.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.retention_policy(&registry.id).await.unwrap().is_none());

    let mut run = GcRun {
        id: new_id(),
        kind: GcKind::Full,
        org_id: None,
        registry_id: None,
        trigger: GcTrigger::Api,
        requested_by: Some("tok".into()),
        dry_run: false,
        status: GcStatus::Running,
        started_at: DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap(),
        finished_at: None,
        stats: Default::default(),
        errors: Vec::new(),
    };
    meta.put_gc_run(&run).await.unwrap();
    run.status = GcStatus::Failed;
    run.stats.blobs_deleted = 3;
    run.errors.push("blobs: boom".into());
    run.finished_at = Some(run.started_at);
    meta.put_gc_run(&run).await.unwrap();
    let second = GcRun { id: new_id(), ..run.clone() };
    meta.put_gc_run(&second).await.unwrap();
    let runs = meta.list_gc_runs(None, 10).await.unwrap();
    assert_eq!(runs, [second.clone(), run.clone()]);
    assert_eq!(meta.list_gc_runs(Some(&second.id), 10).await.unwrap(), [run]);
    assert_eq!(meta.list_gc_runs(None, 1).await.unwrap(), [second]);
}

const RACES: usize = 24;

/// A claim racing a link of the same stale blob: one of them wins, never
/// both (a claimed blob with a live link would be deleted under it).
pub async fn claims_race_links(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let digests: Vec<Digest> = (0..RACES).map(|i| Digest::sha256(format!("race {i}").as_bytes())).collect();
    for digest in &digests {
        meta.link_blob(&registry.id, "app", &link(digest)).await.unwrap();
    }
    let cutoff = cutoff_now().await;
    let races = digests.iter().map(|digest| async {
        let blob = link(digest);
        let (claimed, linked) =
            tokio::join!(meta.claim_blob(digest, 7, cutoff), meta.link_blob(&registry.id, "app", &blob));
        (claimed.unwrap(), linked)
    });
    for (digest, (claimed, linked)) in digests.iter().zip(futures::future::join_all(races).await) {
        let package = meta.package(&registry.id, "app").await.unwrap().unwrap();
        let link_row = meta.package_blob(&package.id, digest).await.unwrap();
        match linked {
            Ok(_) => {
                assert!(!claimed, "{digest}: claimed while a link committed");
                assert!(link_row.is_some());
            }
            Err(Error::Conflict(_)) => {
                assert!(claimed);
                assert!(link_row.is_none());
            }
            Err(e) => panic!("{digest}: {e}"),
        }
    }
}

/// A claim racing a publish that references the blob: never both.
pub async fn claims_race_publishes(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let layers: Vec<Digest> = (0..RACES).map(|i| Digest::sha256(format!("layer {i}").as_bytes())).collect();
    for layer in &layers {
        meta.link_blob(&registry.id, "app", &link(layer)).await.unwrap();
    }
    let cutoff = cutoff_now().await;
    let races = layers.iter().enumerate().map(|(i, layer)| {
        let manifest = Digest::sha256(format!("manifest {i}").as_bytes());
        let mut version = publish(&registry, "app", manifest.as_str(), &manifest, &[]);
        version.refs = vec![VersionRef { kind: RefKind::Blob, digest: layer.clone() }];
        let a = audit(Some(&org.id), "version.publish");
        async move {
            let (claimed, published) = tokio::join!(meta.claim_blob(layer, 7, cutoff), meta.publish(&version, &a));
            (claimed.unwrap(), published)
        }
    });
    for (layer, (claimed, published)) in layers.iter().zip(futures::future::join_all(races).await) {
        match published {
            Ok(_) => assert!(!claimed, "{layer}: claimed while a version referencing it committed"),
            Err(Error::Conflict(_)) => assert!(claimed),
            Err(e) => panic!("{layer}: {e}"),
        }
    }
}

/// A claim racing `touch_blob_links`: a link the touch reports as present
/// was not collected.
pub async fn claims_race_touches(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let digests: Vec<Digest> = (0..RACES).map(|i| Digest::sha256(format!("touch {i}").as_bytes())).collect();
    let mut package_id = String::new();
    for digest in &digests {
        package_id = meta.link_blob(&registry.id, "app", &link(digest)).await.unwrap().id;
    }
    let cutoff = cutoff_now().await;
    let package_id = &package_id;
    let races = digests.iter().map(|digest| async move {
        let (claimed, linked) = tokio::join!(
            meta.claim_blob(digest, 7, cutoff),
            meta.touch_blob_links(package_id, std::slice::from_ref(digest))
        );
        (claimed.unwrap(), linked.unwrap())
    });
    for (digest, (claimed, linked)) in digests.iter().zip(futures::future::join_all(races).await) {
        assert_ne!(claimed, linked.contains(digest), "{digest}: claimed {claimed}, touched {linked:?}");
    }
}

/// Retention deleting a version while a publish moves a tag onto it: the
/// version survives with its tag, or the publish recreates it.
pub async fn conditional_deletes_race_tags(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let mut versions = Vec::new();
    for i in 0..RACES {
        let digest = Digest::sha256(format!("v{i}").as_bytes());
        let p = publish(&registry, "app", &format!("v{i}"), &digest, &[]);
        versions.push((p.clone(), meta.publish(&p, &audit(Some(&org.id), "version.publish")).await.unwrap()));
    }
    let races = versions.iter().enumerate().map(|(i, (p, published))| {
        let tagged = Publish { tags: vec![format!("t{i}")], ..p.clone() };
        let (a, d) = (audit(Some(&org.id), "version.publish"), audit(Some(&org.id), "version.delete"));
        async move {
            let (deleted, retagged) =
                tokio::join!(meta.delete_version_if_unreferenced(&published.version.id, &d), meta.publish(&tagged, &a));
            (deleted.unwrap(), retagged.unwrap())
        }
    });
    let package_id = versions[0].1.package.id.clone();
    for (i, (deleted, retagged)) in futures::future::join_all(races).await.into_iter().enumerate() {
        let tag = meta.tag(&package_id, &format!("t{i}")).await.unwrap();
        let tag = tag.unwrap_or_else(|| panic!("t{i}: the publish succeeded but its tag is gone"));
        assert_eq!(tag.version_id, retagged.version.id);
        assert_eq!(deleted, retagged.created, "t{i}: deleted {deleted}, recreated {}", retagged.created);
    }
}

/// Replicas racing for the collector's lease: exactly one gets it.
pub async fn leases_have_one_holder(meta: &dyn MetaStore) {
    for round in 0..8 {
        let name = format!("gc-{round}");
        let holders: Vec<String> = (0..8).map(|i| format!("replica-{i}")).collect();
        let tries = holders.iter().map(|h| meta.acquire_lease(&name, h, TimeDelta::minutes(1)));
        let won = futures::future::join_all(tries).await.into_iter().filter(|r| *r.as_ref().unwrap()).count();
        assert_eq!(won, 1, "{name}");
    }
}
