use carrack_core::{
    Digest,
    meta::MetaStore,
    model::{RefKind, Registry, Version, VersionRef},
    signing::{SignatureMode, SignaturePolicy, SignatureVerdict, TrustedKey, VerdictStatus},
};
use chrono::{TimeDelta, Utc};
use serde_json::json;

use crate::support::{actions, audit, events, publish, setup};

fn policy(revision: &str) -> SignaturePolicy {
    SignaturePolicy {
        mode: SignatureMode::Enforce,
        repositories: Some("prod/*".into()),
        keys: vec![TrustedKey { name: "ci".into(), pem: "-----BEGIN PUBLIC KEY-----".into() }],
        identities: Vec::new(),
        trusted_root: Some(json!({ "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1" })),
        revision: revision.into(),
        updated_at: Some(Utc::now()),
    }
}

fn verdict(registry: &Registry, version: &Version, revision: &str, status: VerdictStatus) -> SignatureVerdict {
    SignatureVerdict {
        registry_id: registry.id.clone(),
        package_id: version.package_id.clone(),
        version_id: version.id.clone(),
        digest: version.digest.clone().unwrap(),
        revision: revision.into(),
        status,
        details: json!({ "reason": status.as_str() }),
        checked_at: Utc::now(),
    }
}

async fn image(meta: &dyn MetaStore, registry: &Registry, package: &str, content: &[u8]) -> Version {
    let digest = Digest::sha256(content);
    let published = publish(registry, package, digest.as_str(), &digest, &[]);
    meta.publish(&published, &audit(Some(&registry.org_id), "version.publish")).await.unwrap().version
}

pub async fn signature_policies_replace_and_drop_verdicts(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    assert!(meta.signature_policy(&registry.id).await.unwrap().is_none());
    let first = policy("r1");
    meta.put_signature_policy(&registry.id, &first, &audit(Some(&org.id), "signature_policy.update")).await.unwrap();
    let found = meta.signature_policy(&registry.id).await.unwrap().unwrap();
    assert_eq!((found.revision.as_str(), &found.keys, &found.trusted_root), ("r1", &first.keys, &first.trusted_root));
    assert_eq!(found.updated_at.map(|t| t.timestamp_millis()), first.updated_at.map(|t| t.timestamp_millis()));

    let app = image(meta, &registry, "prod/app", b"app").await;
    meta.put_signature_verdict(&verdict(&registry, &app, "r1", VerdictStatus::Signed)).await.unwrap();
    assert!(meta.signature_verdict(&app.package_id, app.digest.as_ref().unwrap()).await.unwrap().is_some());

    let second = SignaturePolicy { mode: SignatureMode::Audit, repositories: None, ..policy("r2") };
    meta.put_signature_policy(&registry.id, &second, &audit(Some(&org.id), "signature_policy.update")).await.unwrap();
    let found = meta.signature_policy(&registry.id).await.unwrap().unwrap();
    assert_eq!((found.mode, found.repositories, found.revision.as_str()), (SignatureMode::Audit, None, "r2"));
    assert!(meta.signature_verdicts(&app.package_id).await.unwrap().is_empty(), "a new revision drops verdicts");

    meta.put_signature_verdict(&verdict(&registry, &app, "r2", VerdictStatus::Unsigned)).await.unwrap();
    let delete = audit(Some(&org.id), "signature_policy.delete");
    assert!(meta.delete_signature_policy(&registry.id, &delete).await.unwrap());
    assert!(!meta.delete_signature_policy(&registry.id, &delete).await.unwrap());
    assert!(meta.signature_policy(&registry.id).await.unwrap().is_none());
    assert!(meta.signature_verdicts(&app.package_id).await.unwrap().is_empty());
    let logged = events(meta, Some(&org.id)).await;
    let logged: Vec<&str> = actions(&logged).into_iter().filter(|a| a.starts_with("signature_policy.")).collect();
    assert_eq!(logged, ["signature_policy.update", "signature_policy.update", "signature_policy.delete"]);

    let other = crate::support::registry(meta, &org, "other").await;
    meta.put_signature_policy(&other.id, &policy("r3"), &audit(Some(&org.id), "signature_policy.update"))
        .await
        .unwrap();
    meta.delete_registry(&other.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.signature_policy(&other.id).await.unwrap().is_none());
}

pub async fn signature_verdicts_follow_their_versions(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let app = image(meta, &registry, "app", b"app").await;
    let api = image(meta, &registry, "api", b"api").await;
    let web = image(meta, &registry, "api", b"web").await;

    let mut stale = verdict(&registry, &app, "r1", VerdictStatus::Unsigned);
    stale.checked_at -= TimeDelta::minutes(5);
    meta.put_signature_verdict(&stale).await.unwrap();
    let replaced = verdict(&registry, &app, "r1", VerdictStatus::Invalid);
    meta.put_signature_verdict(&replaced).await.unwrap();
    let found = meta.signature_verdict(&app.package_id, app.digest.as_ref().unwrap()).await.unwrap().unwrap();
    assert_eq!((found.status, &found.details), (VerdictStatus::Invalid, &replaced.details));
    assert_eq!(found.checked_at.timestamp_millis(), replaced.checked_at.timestamp_millis());
    assert_eq!((found.version_id.as_str(), found.revision.as_str()), (app.id.as_str(), "r1"));

    meta.put_signature_verdict(&verdict(&registry, &api, "r1", VerdictStatus::Unsigned)).await.unwrap();
    meta.put_signature_verdict(&verdict(&registry, &web, "r1", VerdictStatus::Signed)).await.unwrap();
    meta.put_signature_verdict(&verdict(&registry, &web, "r0", VerdictStatus::Unsigned)).await.unwrap();
    let violations = meta.signature_violations(&registry.id, "r1", 10).await.unwrap();
    let names: Vec<(&str, VerdictStatus)> = violations.iter().map(|(n, v)| (n.as_str(), v.status)).collect();
    assert_eq!(names, [("api", VerdictStatus::Unsigned), ("app", VerdictStatus::Invalid)], "newest first");
    assert_eq!(meta.signature_violations(&registry.id, "r1", 1).await.unwrap().len(), 1);
    assert!(meta.signature_violations(&registry.id, "r9", 10).await.unwrap().is_empty());

    let mut gone = verdict(&registry, &app, "r1", VerdictStatus::Signed);
    gone.version_id = "missing".into();
    gone.digest = Digest::sha256(b"missing");
    meta.put_signature_verdict(&gone).await.unwrap();
    assert!(meta.signature_verdict(&app.package_id, &gone.digest).await.unwrap().is_none());

    meta.delete_version(&app.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    assert!(meta.signature_verdict(&app.package_id, app.digest.as_ref().unwrap()).await.unwrap().is_none());

    assert_eq!(meta.signature_verdicts(&api.package_id).await.unwrap().len(), 2);
    meta.delete_signature_verdicts(&api.package_id, Some(std::slice::from_ref(web.digest.as_ref().unwrap())))
        .await
        .unwrap();
    let left = meta.signature_verdicts(&api.package_id).await.unwrap();
    assert_eq!(left.iter().map(|v| &v.version_id).collect::<Vec<_>>(), [&api.id]);
    meta.put_signature_verdict(&verdict(&registry, &web, "r1", VerdictStatus::Signed)).await.unwrap();
    meta.delete_signature_verdicts(&api.package_id, None).await.unwrap();
    assert!(meta.signature_verdicts(&api.package_id).await.unwrap().is_empty());
}

pub async fn manifest_parents_are_the_indexes_listing_a_manifest(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let platform = image(meta, &registry, "app", b"platform").await;
    let digest = platform.digest.clone().unwrap();
    let mut index = publish(&registry, "app", Digest::sha256(b"index").as_str(), &Digest::sha256(b"index"), &[]);
    index.refs = vec![VersionRef { kind: RefKind::Manifest, digest: digest.clone() }];
    let index = meta.publish(&index, &audit(Some(&org.id), "version.publish")).await.unwrap().version;
    let mut sig = publish(&registry, "app", Digest::sha256(b"sig").as_str(), &Digest::sha256(b"sig"), &[]);
    sig.refs.push(VersionRef { kind: RefKind::Subject, digest: digest.clone() });
    meta.publish(&sig, &audit(Some(&org.id), "version.publish")).await.unwrap();
    let elsewhere = image(meta, &registry, "other", b"platform").await;

    let parents = meta.manifest_parents(&platform.package_id, &digest).await.unwrap();
    assert_eq!(parents.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(), [index.id.as_str()]);
    assert!(meta.manifest_parents(&elsewhere.package_id, &digest).await.unwrap().is_empty());
    assert!(meta.manifest_parents(&platform.package_id, index.digest.as_ref().unwrap()).await.unwrap().is_empty());
}
