use carrack_core::{
    Digest, Error,
    gc::Period,
    meta::MetaStore,
    model::{Registry, RegistryFormat, Upstream, Visibility, new_id},
    upstream::UpstreamEntry,
};
use chrono::{DateTime, TimeDelta, Utc};

use crate::support::{audit, org, setup};

const RACES: usize = 16;

fn entry(registry: &Registry, key: &str, digest: &Digest, fetched_at: DateTime<Utc>) -> UpstreamEntry {
    UpstreamEntry {
        registry_id: registry.id.clone(),
        key: key.into(),
        digest: digest.clone(),
        size: 9,
        etag: Some("\"abc\"".into()),
        fetched_at,
    }
}

fn far_future() -> DateTime<Utc> {
    Utc::now() + TimeDelta::hours(1)
}

pub async fn upstream_registries_round_trip(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let hub = Registry {
        id: new_id(),
        org_id: acme.id.clone(),
        slug: "hub".into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: None,
        created_at: Utc::now(),
        upstream: Some(Upstream {
            url: "https://registry-1.docker.io".into(),
            username: Some("robot".into()),
            password: Some(vec![1, 0, 255, 7]),
            ttl: Period(TimeDelta::minutes(10)),
        }),
    };
    meta.create_registry(&hub, &audit(Some(&acme.id), "registry.create")).await.unwrap();
    let npm = Registry {
        id: new_id(),
        slug: "npmjs".into(),
        format: RegistryFormat::Npm,
        upstream: Some(Upstream {
            url: "https://registry.npmjs.org".into(),
            username: None,
            password: None,
            ttl: Period(TimeDelta::seconds(90)),
        }),
        ..hub.clone()
    };
    meta.create_registry(&npm, &audit(Some(&acme.id), "registry.create")).await.unwrap();

    let found = meta.registry(&acme.id, "hub").await.unwrap().unwrap().upstream.unwrap();
    assert_eq!(found.url, "https://registry-1.docker.io");
    assert_eq!(found.username.as_deref(), Some("robot"));
    assert_eq!(found.password.as_deref(), Some(&[1, 0, 255, 7][..]));
    assert_eq!(found.ttl, Period(TimeDelta::minutes(10)));
    let listed = meta.list_registries(&acme.id).await.unwrap();
    let npm = listed.iter().find(|r| r.slug == "npmjs").unwrap().upstream.as_ref().unwrap();
    assert_eq!((npm.username.as_deref(), npm.password.as_deref()), (None, None));
    assert_eq!(npm.ttl, Period(TimeDelta::seconds(90)));

    let hosted = crate::support::registry(meta, &acme, "hosted").await;
    assert!(hosted.upstream.is_none());
}

pub async fn upstream_entries_replace_and_cascade(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    assert!(meta.upstream_entry(&registry.id, "packument/express").await.unwrap().is_none());
    let first = entry(&registry, "packument/express", &Digest::sha256(b"one"), Utc::now() - TimeDelta::hours(2));
    meta.put_upstream_entry(&first).await.unwrap();
    let found = meta.upstream_entry(&registry.id, "packument/express").await.unwrap().unwrap();
    assert_eq!(found.fetched_at.timestamp_millis(), first.fetched_at.timestamp_millis());
    assert_eq!(UpstreamEntry { fetched_at: first.fetched_at, ..found }, first);

    let second = UpstreamEntry { etag: None, digest: Digest::sha256(b"two"), size: 3, fetched_at: Utc::now(), ..first };
    meta.put_upstream_entry(&second).await.unwrap();
    let found = meta.upstream_entry(&registry.id, "packument/express").await.unwrap().unwrap();
    assert_eq!((found.digest, found.size, found.etag), (second.digest.clone(), 3, None));
    assert!(meta.upstream_entry(&registry.id, "packument/Express").await.unwrap().is_none());

    // Entries are bookkeeping, not changes anyone made: nothing is audited.
    assert_eq!(crate::support::actions(&crate::support::events(meta, Some(&org.id)).await), ["registry.create"]);

    meta.delete_registry(&registry.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.upstream_entry(&registry.id, "packument/express").await.unwrap().is_none());
    // With the entry gone, its document is garbage once the grace period passes.
    let candidates = meta.unreferenced_blobs(far_future(), None, 10).await.unwrap();
    assert!(candidates.iter().any(|c| c.digest == second.digest));
}

pub async fn upstream_entries_keep_their_blobs(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let document = Digest::sha256(b"document");
    meta.put_upstream_entry(&entry(&registry, "index/se/rd/serde", &document, Utc::now())).await.unwrap();
    // The entry inserted the blob's row and references it, whatever the cutoff.
    assert!(meta.missing_blobs(std::slice::from_ref(&document)).await.unwrap().is_empty());
    assert!(meta.unreferenced_blobs(far_future(), None, 10).await.unwrap().is_empty());
    assert!(!meta.claim_blob(&document, 9, far_future()).await.unwrap());

    // Pointing the entry at a new document frees the old one.
    let newer = Digest::sha256(b"newer");
    meta.put_upstream_entry(&entry(&registry, "index/se/rd/serde", &newer, Utc::now())).await.unwrap();
    let candidates: Vec<_> =
        meta.unreferenced_blobs(far_future(), None, 10).await.unwrap().into_iter().map(|c| c.digest).collect();
    assert_eq!(candidates, std::slice::from_ref(&document));
    assert!(meta.claim_blob(&document, 9, far_future()).await.unwrap());

    // A claimed blob cannot be cached again until its collection completes.
    let reuse = meta.put_upstream_entry(&entry(&registry, "index/an/yh/anyhow", &document, Utc::now())).await;
    assert!(matches!(reuse, Err(Error::Conflict(_))));
    assert!(meta.upstream_entry(&registry.id, "index/an/yh/anyhow").await.unwrap().is_none());
    meta.delete_claimed_blob(&document).await.unwrap();
    meta.put_upstream_entry(&entry(&registry, "index/an/yh/anyhow", &document, Utc::now())).await.unwrap();
}

/// A claim racing an entry that references the blob: never both.
pub async fn claims_race_upstream_entries(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let digests: Vec<Digest> = (0..RACES).map(|i| Digest::sha256(format!("document {i}").as_bytes())).collect();
    let races = digests.iter().enumerate().map(|(i, digest)| {
        let entry = entry(&registry, &format!("packument/p{i}"), digest, Utc::now());
        async move {
            let (claimed, put) =
                tokio::join!(meta.claim_blob(digest, 9, far_future()), meta.put_upstream_entry(&entry));
            (claimed.unwrap(), put)
        }
    });
    for (i, (claimed, put)) in futures::future::join_all(races).await.into_iter().enumerate() {
        let stored = meta.upstream_entry(&registry.id, &format!("packument/p{i}")).await.unwrap();
        match put {
            Ok(()) => {
                assert!(!claimed, "p{i}: claimed while an entry committed");
                assert!(stored.is_some());
            }
            Err(Error::Conflict(_)) => {
                assert!(claimed);
                assert!(stored.is_none());
            }
            Err(e) => panic!("p{i}: {e}"),
        }
    }
}
