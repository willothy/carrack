use carrack_core::{
    auth::SessionKey,
    encryption::{SealedKind, SealedSecret},
    gc::Period,
    identity::{CloudLink, Role, SsoConnection},
    meta::MetaStore,
    model::{Registry, RegistryFormat, Upstream, Visibility, new_id},
};
use chrono::{Duration, Utc};

use crate::support::{actions, audit, events, org};

/// Every sealed value is listed, and replaced only while it still holds
/// what the caller read, with an audit event in the owner's chain.
pub async fn sealed_secrets_reseal_once(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let now = Utc::now();
    let connection = SsoConnection {
        org_id: acme.id.clone(),
        issuer: "https://idp.example".into(),
        client_id: "carrack".into(),
        client_secret: vec![1, 1],
        scopes: vec!["openid".into()],
        groups_claim: None,
        allowed_domains: vec![],
        default_role: Role::Member,
        created_at: now,
        updated_at: now,
    };
    meta.put_sso_connection(&connection, &audit(Some(&acme.id), "sso.put")).await.unwrap();
    let cache = Registry {
        id: new_id(),
        org_id: acme.id.clone(),
        slug: "hub".into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: None,
        created_at: now,
        upstream: Some(Upstream {
            url: "https://registry-1.docker.io".into(),
            username: Some("u".into()),
            password: Some(vec![2, 2]),
            ttl: Period(chrono::TimeDelta::minutes(5)),
        }),
    };
    meta.create_registry(&cache, &audit(Some(&acme.id), "registry.create")).await.unwrap();
    let plain = Registry { id: new_id(), slug: "plain".into(), upstream: None, ..cache.clone() };
    meta.create_registry(&plain, &audit(Some(&acme.id), "registry.create")).await.unwrap();
    let link = CloudLink {
        cloud_url: "https://cloud.carrack.dev".into(),
        token_hash: "h".into(),
        public_url: "https://registry.acme.dev".into(),
        tenant: "acme".into(),
        issuer: "https://cloud.carrack.dev".into(),
        client_id: "c".into(),
        client_secret: vec![3, 3],
        private_key: Some(vec![4, 4]),
        dashboard_origin: None,
        registered_at: now,
    };
    meta.put_cloud_link(&link, &audit(None, "cloud.register")).await.unwrap();

    let mut sealed = meta.sealed_secrets().await.unwrap();
    sealed.sort_by_key(|s| s.value.clone());
    let expected = [
        (SealedKind::SsoClientSecret, acme.id.as_str(), Some(acme.id.as_str()), vec![1, 1]),
        (SealedKind::UpstreamPassword, cache.id.as_str(), Some(acme.id.as_str()), vec![2, 2]),
        (SealedKind::CloudClientSecret, "cloud_link", None, vec![3, 3]),
        (SealedKind::CloudPrivateKey, "cloud_link", None, vec![4, 4]),
    ];
    let found: Vec<_> = sealed.iter().map(|s| (s.kind, s.id.as_str(), s.org_id.as_deref(), s.value.clone())).collect();
    assert_eq!(found, expected);

    for secret in &sealed {
        let record = audit(secret.org_id.as_deref(), "secret.reseal");
        let new = secret.value.iter().map(|b| b + 10).collect::<Vec<_>>();
        assert!(meta.reseal_secret(secret, &new, &record).await.unwrap());
        // The value moved on: a second rotation that read the old one
        // changes nothing.
        assert!(!meta.reseal_secret(secret, &[99], &record).await.unwrap());
    }
    let stale = SealedSecret { value: vec![7], ..sealed[0].clone() };
    assert!(!meta.reseal_secret(&stale, &[8], &audit(Some(&acme.id), "secret.reseal")).await.unwrap());

    assert_eq!(meta.sso_connection(&acme.id).await.unwrap().unwrap().client_secret, [11, 11]);
    let stored = meta.registry(&acme.id, "hub").await.unwrap().unwrap();
    assert_eq!(stored.upstream.unwrap().password, Some(vec![12, 12]));
    assert!(meta.registry(&acme.id, "plain").await.unwrap().unwrap().upstream.is_none());
    let stored = meta.cloud_link().await.unwrap().unwrap();
    assert_eq!((stored.client_secret, stored.private_key), (vec![13, 13], Some(vec![14, 14])));
    let org_events = events(meta, Some(&acme.id)).await;
    assert_eq!(actions(&org_events).iter().filter(|a| **a == "secret.reseal").count(), 2);
    let instance_events = events(meta, None).await;
    assert_eq!(actions(&instance_events).iter().filter(|a| **a == "secret.reseal").count(), 2);
}

/// Adding a key retires the signing ones until `previous_until` and drops
/// keys past theirs.
pub async fn session_keys_rotate(meta: &dyn MetaStore) {
    assert!(meta.session_keys().await.unwrap().is_empty());
    let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    let key =
        |id: &str| SessionKey { id: id.into(), secret: id.as_bytes().to_vec(), created_at: now, verify_until: None };
    let later = now + Duration::hours(1);
    meta.add_session_key(&key("a"), later, &audit(None, "session_key.rotate")).await.unwrap();
    meta.add_session_key(&key("b"), later, &audit(None, "session_key.rotate")).await.unwrap();
    meta.add_session_key(&key("c"), now - Duration::minutes(1), &audit(None, "session_key.rotate")).await.unwrap();
    meta.add_session_key(&key("d"), later, &audit(None, "session_key.rotate")).await.unwrap();
    let mut keys = meta.session_keys().await.unwrap();
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    let found: Vec<_> = keys.iter().map(|k| (k.id.as_str(), k.verify_until)).collect();
    // b verified until a minute ago, so adding d dropped it.
    assert_eq!(found, [("a", Some(later)), ("c", Some(later)), ("d", None)]);
    assert_eq!(keys[2], key("d"));
    let instance_events = events(meta, None).await;
    let rotations = actions(&instance_events).into_iter().filter(|a| *a == "session_key.rotate").count();
    assert_eq!(rotations, 4);
}
