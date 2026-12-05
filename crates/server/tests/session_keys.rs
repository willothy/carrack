//! Session signing keys rotate under the lease, and two replicas sharing a
//! database agree on them: a session signed with a replaced key verifies on
//! either replica until every session the key could have signed has
//! expired, then stops; a session signed with a key a replica has not loaded
//! yet makes it reload. Two separate connection pools on Postgres with
//! `CARRACK_TEST_POSTGRES_URL`; otherwise one shared Turso store.

use std::{sync::Arc, time::Duration};

use carrack_core::{
    Carrack, Error,
    audit::AuditQuery,
    blob::{BlobStore, Bucket},
    meta::MetaStore,
    service::CarrackConfig,
    session_keys::SessionKeyPolicy,
};
use carrack_meta_postgres::PostgresMeta;
use carrack_meta_tests::fixtures;
use chrono::TimeDelta;
use object_store::memory::InMemory;

async fn replica(meta: Arc<dyn MetaStore>) -> Carrack {
    let config = CarrackConfig { public_url: "http://localhost".parse().unwrap(), trust_proxy_headers: false };
    Carrack::new(meta, BlobStore::new(Bucket::new(Arc::new(InMemory::new()), "")), config).await.unwrap()
}

#[tokio::test]
async fn replicas_rotate_once_and_verify_until_sessions_expire() {
    let (guard, first, second): (Box<dyn std::any::Any>, Arc<dyn MetaStore>, Arc<dyn MetaStore>) =
        match fixtures::postgres().await {
            Some((schema, meta)) => {
                let other = PostgresMeta::connect(&schema.url(), 4).await.unwrap();
                (Box::new(schema), Arc::new(meta), Arc::new(other))
            }
            None => {
                let (dir, meta) = fixtures::turso().await.unwrap();
                let meta: Arc<dyn MetaStore> = Arc::new(meta);
                (Box::new(dir), meta.clone(), meta)
            }
        };
    let a = replica(first.clone()).await;
    let b = replica(second).await;
    assert_eq!(a.sessions.signing_key(), b.sessions.signing_key(), "the second replica uses the first's key");
    let admin = carrack_core::auth::generate_token().2;
    a.ensure_bootstrap_token(&admin).await.unwrap();
    let token_id = carrack_core::auth::parse_token(&admin).unwrap().0.to_owned();
    let verifies = async |replica: &Carrack, session: &str| match replica.authenticate_credential(session, None).await {
        Ok(principal) => principal.token().map(|t| t.id.clone()) == Some(token_id.clone()),
        Err(Error::Unauthenticated) => false,
        Err(err) => panic!("{err}"),
    };

    // Sessions last an hour; the policy says they last at most a second, so
    // a replaced key stops verifying long before they expire.
    let policy = SessionKeyPolicy {
        rotation: TimeDelta::seconds(1),
        refresh: Duration::from_millis(500),
        max_ttl: Duration::from_secs(1),
    };
    let old = a.sessions.issue(Some(&token_id), Duration::from_secs(3600));
    assert!(verifies(&a, &old).await && verifies(&b, &old).await);
    assert!(!a.rotate_session_key_if_due(&policy).await.unwrap(), "the key is fresh");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (ra, rb) = tokio::join!(a.rotate_session_key_if_due(&policy), b.rotate_session_key_if_due(&policy));
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert_eq!([ra, rb].iter().filter(|r| **r).count(), 1, "exactly one replica rotates: {ra} {rb}");
    // The loser may have read the keys before the winner committed; its next
    // refresh picks the new key up.
    for replica in [&a, &b] {
        assert!(!replica.rotate_session_key_if_due(&policy).await.unwrap());
    }
    assert_eq!(a.sessions.signing_key(), b.sessions.signing_key());

    // A third rotation on b alone: a has not seen the newest key. By now the
    // first key is past its grace (max_ttl plus refresh).
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(b.rotate_session_key_if_due(&policy).await.unwrap());
    let new = b.sessions.issue(Some(&token_id), Duration::from_secs(3600));
    assert_ne!(a.sessions.signing_key(), b.sessions.signing_key());
    assert!(verifies(&a, &new).await, "an unknown key makes a replica reload");
    assert_eq!(a.sessions.signing_key(), b.sessions.signing_key());

    // The first key was replaced more than the grace ago: its sessions no
    // longer verify anywhere, though they have not expired.
    assert!(!verifies(&a, &old).await && !verifies(&b, &old).await);
    let middle = {
        let keys = first.session_keys().await.unwrap();
        assert!(keys.len() <= 3, "keys past their grace are deleted: {keys:?}");
        keys
    };
    assert!(middle.iter().filter(|k| k.verify_until.is_none()).count() == 1);

    // A session signed just before a rotation keeps verifying through the
    // grace period, then stops.
    let before = a.sessions.issue(Some(&token_id), Duration::from_secs(3600));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(a.rotate_session_key_if_due(&policy).await.unwrap());
    b.rotate_session_key_if_due(&policy).await.unwrap();
    assert!(verifies(&a, &before).await && verifies(&b, &before).await);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(!verifies(&a, &before).await && !verifies(&b, &before).await);
    // And a session that expires stops verifying with the current key.
    let short = a.sessions.issue(Some(&token_id), Duration::from_secs(1));
    assert!(verifies(&b, &short).await);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(!verifies(&b, &short).await);

    let query = AuditQuery { org_id: None, limit: 100, ..Default::default() };
    let rotations =
        first.list_audit(&query).await.unwrap().into_iter().filter(|e| e.action == "session_key.rotate").count();
    assert_eq!(rotations, 4, "the first key and three rotations");
    drop((a, b, first));
    drop(guard);
}
