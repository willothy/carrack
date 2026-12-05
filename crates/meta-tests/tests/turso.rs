carrack_meta_tests::suite!(carrack_meta_tests::fixtures::turso);

/// A migration missing below the newest applied one would never run: the
/// store refuses to open instead of skipping it.
#[tokio::test]
async fn a_missing_migration_below_the_newest_refuses_to_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("meta.db");
    drop(carrack_meta_turso::TursoMeta::open(&path).await.unwrap());
    let db = turso::Builder::new_local(path.to_str().unwrap()).build().await.unwrap();
    db.connect().unwrap().execute("DELETE FROM schema_migrations WHERE version = 3", ()).await.unwrap();
    drop(db);
    let err = carrack_meta_turso::TursoMeta::open(&path).await.err().expect("refused");
    assert!(err.to_string().contains("metadata migration 3 was never applied"), "{err}");
}
