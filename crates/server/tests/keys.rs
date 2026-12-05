//! Rotating the encryption keyring: secrets sealed with an old key keep
//! decrypting, and `keys rotate` (here its API form) re-encrypts every one
//! under the active key, audited. Runs on whichever backend the
//! environment selects (Turso, bucket-logged Turso, or Postgres).

use std::{net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    audit::{Actor, AuditQuery, AuditRecord},
    blob::{BlobStore, Bucket},
    encryption::{CLOUD_KEY_CONTEXT, CLOUD_SECRET_CONTEXT, EncryptionKey, Keyring},
    gc::Period,
    identity::{CloudLink, Role, SsoConnection},
    model::{Org, Registry, RegistryFormat, Upstream, Visibility, new_id},
    service::CarrackConfig,
};
use chrono::Utc;
use object_store::memory::InMemory;
use serde_json::{Value, json};

fn record(org_id: Option<&str>, action: &str) -> AuditRecord {
    AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: Actor::system(),
        action: action.into(),
        target: "t".into(),
        details: json!({}),
        ip: None,
        user_agent: None,
    }
}

fn ring(active: &str, keys: &[(&str, u8)]) -> Keyring {
    Keyring::new(active, keys.iter().map(|(id, byte)| (id.to_string(), [*byte; 32])).collect()).unwrap()
}

#[tokio::test]
async fn rotating_reseals_every_secret_under_the_active_key() {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    // What a server with only CARRACK_ENCRYPTION_KEY stored.
    let old: EncryptionKey = B64.encode([1u8; 32]).parse().unwrap();
    let now = Utc::now();
    let org = Org { id: new_id(), slug: "acme".into(), name: "Acme".into(), created_at: now };
    meta.create_org(&org, &record(None, "org.create")).await.unwrap();
    let sso = SsoConnection {
        org_id: org.id.clone(),
        issuer: "https://idp.example".into(),
        client_id: "carrack".into(),
        client_secret: old.encrypt(&org.id, b"idp secret").unwrap(),
        scopes: vec!["openid".into()],
        groups_claim: None,
        allowed_domains: vec![],
        default_role: Role::Member,
        created_at: now,
        updated_at: now,
    };
    meta.put_sso_connection(&sso, &record(Some(&org.id), "sso.put")).await.unwrap();
    let registry_id = new_id();
    let cache = Registry {
        id: registry_id.clone(),
        org_id: org.id.clone(),
        slug: "hub".into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: None,
        created_at: now,
        upstream: Some(Upstream {
            url: "https://registry-1.docker.io".into(),
            username: Some("u".into()),
            password: Some(old.encrypt(&registry_id, b"upstream password").unwrap()),
            ttl: Period(chrono::TimeDelta::minutes(5)),
        }),
    };
    meta.create_registry(&cache, &record(Some(&org.id), "registry.create")).await.unwrap();
    let link = CloudLink {
        cloud_url: "https://cloud.carrack.dev".into(),
        token_hash: "h".into(),
        public_url: "https://registry.acme.dev".into(),
        tenant: "acme".into(),
        issuer: "https://cloud.carrack.dev".into(),
        client_id: "c".into(),
        client_secret: old.encrypt(CLOUD_SECRET_CONTEXT, b"cloud secret").unwrap(),
        private_key: Some(old.encrypt(CLOUD_KEY_CONTEXT, b"private key").unwrap()),
        dashboard_origin: None,
        registered_at: now,
    };
    meta.put_cloud_link(&link, &record(None, "cloud.register")).await.unwrap();

    // The operator adds a new key and makes it active; the old one stays to
    // decrypt.
    let key = EncryptionKey::new(ring("2025", &[("2025", 2), ("default", 1)]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta.clone(), blobs, config).await.unwrap().with_encryption_key(key.clone()));
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = carrack_server::Settings { encryption_key: Some(key.clone()), ..Default::default() };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Old ciphertexts still decrypt before anything is rotated.
    let stored = meta.sso_connection(&org.id).await.unwrap().unwrap();
    assert_eq!(key.decrypt(&org.id, &stored.client_secret).unwrap(), b"idp secret");

    let http = reqwest::Client::new();
    let rotate = |token: &str| http.post(format!("{base}/api/v1/keys/rotate")).bearer_auth(token.to_owned()).send();
    let rotation: Value = rotate(&admin).await.unwrap().json().await.unwrap();
    assert_eq!(rotation, json!({ "active_key": "2025", "resealed": 4, "current": 0, "skipped": 0 }));

    // The old key can go now.
    let new_only = EncryptionKey::new(ring("2025", &[("2025", 2)]));
    let stored = meta.sso_connection(&org.id).await.unwrap().unwrap();
    assert_eq!(new_only.decrypt(&org.id, &stored.client_secret).unwrap(), b"idp secret");
    let stored = meta.registry(&org.id, "hub").await.unwrap().unwrap();
    let password = stored.upstream.unwrap().password.unwrap();
    assert_eq!(new_only.decrypt(&registry_id, &password).unwrap(), b"upstream password");
    let stored = meta.cloud_link().await.unwrap().unwrap();
    assert_eq!(new_only.decrypt(CLOUD_SECRET_CONTEXT, &stored.client_secret).unwrap(), b"cloud secret");
    assert_eq!(new_only.decrypt(CLOUD_KEY_CONTEXT, &stored.private_key.unwrap()).unwrap(), b"private key");
    assert!(old.decrypt(&org.id, &meta.sso_connection(&org.id).await.unwrap().unwrap().client_secret).is_err());

    // Rotating again finds nothing to do.
    let again = carrack_server::keys::rotate(meta.as_ref(), &key, &Actor::system()).await.unwrap();
    assert_eq!((again.resealed, again.current), (0, 4));

    let events = |org_id: Option<&str>| {
        let query = AuditQuery { org_id: org_id.map(str::to_owned), limit: 1000, ..Default::default() };
        let meta = meta.clone();
        async move { meta.list_audit(&query).await.unwrap() }
    };
    let reseals = events(Some(&org.id)).await.into_iter().filter(|e| e.action == "secret.reseal").count();
    assert_eq!(reseals, 2);
    let instance = events(None).await;
    assert_eq!(instance.iter().filter(|e| e.action == "secret.reseal").count(), 2);
    let rotations: Vec<_> = instance.iter().filter(|e| e.action == "keys.rotate").collect();
    assert_eq!(rotations.len(), 2);
    assert!(rotations.iter().any(|e| e.actor.id.is_some()), "the API run names the administrator's token");

    // Only instance administrators may rotate.
    let (_, member) = carrack
        .mint_token(
            carrack_core::service::NewToken {
                kind: carrack_core::auth::TokenKind::Api,
                org_id: Some(org.id.clone()),
                user_id: None,
                name: "ci".into(),
                description: None,
                grants: vec![],
                instance_admin: false,
                allowed_cidrs: vec![],
                expires_at: None,
            },
            None,
            record(Some(&org.id), "token.create"),
        )
        .await
        .unwrap();
    assert_eq!(rotate(&member).await.unwrap().status(), reqwest::StatusCode::FORBIDDEN);
    drop(carrack);
    drop(meta);
    drop(guard);
}
