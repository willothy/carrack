//! The suite on Postgres, plus what only a shared server can show: several
//! Carrack replicas writing one database at once.

use carrack_core::{
    audit::{GENESIS_HASH, verify_events},
    meta::MetaStore,
};
use carrack_meta_postgres::PostgresMeta;
use carrack_meta_tests::fixtures::{self, Schema};

carrack_meta_tests::suite!(fixtures::postgres);

/// Two stores on one database stand in for two replicas: appends to one
/// chain from both still form a single verifiable chain.
#[tokio::test]
async fn replicas_share_one_audit_chain() {
    let Some((schema, first)) = fixtures::postgres().await else { return };
    let second = PostgresMeta::connect(&schema.url(), 8).await.unwrap();
    let org = carrack_core::model::Org {
        id: "org".into(),
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: chrono::Utc::now(),
    };
    first.create_org(&org, &record(None)).await.unwrap();
    let replicas: [&dyn MetaStore; 2] = [&first, &second];
    let record = record(Some("org"));
    let writes = (0..64).map(|i| replicas[i % 2].record_audit(&record));
    for result in futures::future::join_all(writes).await {
        result.unwrap();
    }
    for meta in replicas {
        let events = meta
            .list_audit(&carrack_core::audit::AuditQuery {
                org_id: Some("org".into()),
                limit: 1000,
                ascending: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(events.len(), 64);
        assert!(verify_events(&events, GENESIS_HASH.to_owned()).is_ok());
    }
}

/// Replicas starting together against an empty database migrate once.
#[tokio::test]
async fn replicas_migrate_once() {
    let Ok(url) = std::env::var(fixtures::POSTGRES_URL) else { return };
    let schema = Schema::create(&url).await;
    let url = schema.url();
    let starts = (0..4).map(|_| PostgresMeta::connect(&url, 2));
    for result in futures::future::join_all(starts).await {
        result.unwrap();
    }
}

fn record(org_id: Option<&str>) -> carrack_core::audit::AuditRecord {
    carrack_core::audit::AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: carrack_core::audit::Actor::system(),
        action: "audit.record".into(),
        target: "t".into(),
        details: serde_json::json!({}),
        ip: None,
        user_agent: None,
    }
}

/// A migration missing below the newest applied one would never run: the
/// store refuses to open instead of skipping it.
#[tokio::test]
async fn a_missing_migration_below_the_newest_refuses_to_open() {
    let Ok(url) = std::env::var(fixtures::POSTGRES_URL) else { return };
    let schema = Schema::create(&url).await;
    drop(PostgresMeta::connect(&schema.url(), 2).await.unwrap());
    let pool = sqlx::PgPool::connect(&schema.url()).await.unwrap();
    sqlx::query("DELETE FROM schema_migrations WHERE version = 3").execute(&pool).await.unwrap();
    pool.close().await;
    let err = PostgresMeta::connect(&schema.url(), 2).await.err().expect("refused");
    assert!(err.to_string().contains("metadata migration 3 was never applied"), "{err}");
}
