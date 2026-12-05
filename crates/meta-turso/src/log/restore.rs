//! Restoring an empty data directory from the bucket.

use std::path::Path;

use carrack_core::{Error, Result, blob::Bucket};
use turso::Connection;

use super::{
    BucketLog, create_state_table,
    format::{Body, Segment, Snapshot},
    get, list, log_err, put_new, read_database, segment_key, snapshot_key, state_upsert,
    tables::{RowWriter, load_snapshot, read_snapshot, schema_version},
};
use crate::{rows::db_err, store::apply_migrations};

const ATTEMPTS: usize = 5;

enum Outcome {
    /// The bucket holds no log.
    Empty,
    Restored,
    /// The log changed while reading it (a concurrent snapshot pruned what
    /// this restore was about to read, or a writer appended); start over.
    Raced,
}

/// Fills the missing database at `path` from the log, when the log holds
/// one, and starts the next generation. The database is built beside `path`
/// and moved into place only once complete.
pub(crate) async fn restore(path: &str, log: &BucketLog) -> Result<()> {
    for _ in 0..ATTEMPTS {
        match restore_once(path, &log.bucket).await? {
            Outcome::Empty | Outcome::Restored => return Ok(()),
            Outcome::Raced => tracing::info!("the metadata log changed while restoring; starting over"),
        }
    }
    Err(Error::Database(format!(
        "the metadata log kept changing during {ATTEMPTS} restore attempts; is another carrack writing to it?"
    )))
}

fn sibling(path: &str, suffix: &str) -> String {
    format!("{path}{suffix}")
}

fn remove_if_exists(path: &str) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::Database(format!("removing {path}: {err}"))),
    }
}

async fn restore_once(path: &str, bucket: &Bucket) -> Result<Outcome> {
    let logs = list(bucket, "log").await?;
    let snaps = list(bucket, "snap").await?;
    let Some(generation) = logs.keys().chain(snaps.keys()).max().copied() else { return Ok(Outcome::Empty) };
    let Some(base) = snaps.get(&generation).and_then(|s| s.last().copied()) else {
        return Err(Error::Database(format!("metadata log generation {generation} has segments but no snapshot")));
    };
    let Some(database) = read_database(bucket).await? else {
        return Err(Error::Database("the metadata log has no database id".into()));
    };

    let building = sibling(path, ".restore");
    for suffix in ["", "-wal", "-shm"] {
        remove_if_exists(&sibling(&building, suffix))?;
    }
    let db = turso::Builder::new_local(&building).build().await.map_err(db_err)?;
    let conn = db.connect().map_err(db_err)?;
    conn.execute("PRAGMA foreign_keys = OFF", ()).await.map_err(db_err)?;

    let snapshot = match get(bucket, &snapshot_key(generation, base)).await {
        Ok(bytes) => Snapshot::decode(&bytes)?,
        Err(object_store::Error::NotFound { .. }) => return Ok(Outcome::Raced),
        Err(err) => return Err(log_err("reading a metadata snapshot", err)),
    };
    if (snapshot.generation, snapshot.seq) != (generation, base) {
        return Err(Error::Database(format!(
            "metadata snapshot {} holds generation {} segment {}",
            snapshot_key(generation, base),
            snapshot.generation,
            snapshot.seq
        )));
    }
    in_transaction(&conn, async {
        apply_migrations(&conn, snapshot.schema_version).await?;
        load_snapshot(&conn, &snapshot).await
    })
    .await?;
    drop(snapshot);

    let mut seq = base;
    let mut sealed = false;
    let mut rows = RowWriter::default();
    loop {
        let segment = match get(bucket, &segment_key(generation, seq + 1)).await {
            Ok(bytes) => Segment::decode(&bytes)?,
            Err(object_store::Error::NotFound { .. }) => break,
            Err(err) => return Err(log_err("reading a metadata log segment", err)),
        };
        if (segment.generation, segment.seq) != (generation, seq + 1) {
            return Err(Error::Database(format!(
                "metadata log segment {} holds generation {} segment {}",
                segment_key(generation, seq + 1),
                segment.generation,
                segment.seq
            )));
        }
        let Body::Changes(changes) = segment.body else {
            sealed = true;
            break;
        };
        in_transaction(&conn, async {
            if schema_version(&conn).await? < segment.schema_version {
                apply_migrations(&conn, segment.schema_version).await?;
                rows.reset();
            }
            for change in changes {
                match change.row {
                    Some(row) => rows.upsert(&conn, &change.table, change.rowid, row).await?,
                    None => rows.delete(&conn, &change.table, change.rowid).await?,
                }
            }
            Ok(())
        })
        .await?;
        seq += 1;
    }

    if !sealed {
        let after: Vec<u64> = logs.get(&generation).map(|s| s.range(seq + 2..).copied().collect()).unwrap_or_default();
        let tip = after.last().copied().unwrap_or(seq);
        if !after.is_empty() {
            let newest = list(bucket, "snap").await?.get(&generation).and_then(|s| s.last().copied());
            if newest > Some(base) {
                return Ok(Outcome::Raced);
            }
            tracing::error!(
                generation,
                missing = seq + 1,
                ignored = ?after,
                "metadata log segment is missing: restored up to the gap; the segments after it are not applied"
            );
        }
        // Seal the generation after its last segment, even past a gap, so a
        // writer still on it is fenced at its next write.
        let seal = Segment {
            generation,
            seq: tip + 1,
            schema_version: schema_version(&conn).await?,
            body: Body::Seal { next_generation: generation + 1 },
        };
        match put_new(bucket, &segment_key(generation, tip + 1), seal.encode()).await {
            Ok(()) => {}
            Err(object_store::Error::AlreadyExists { .. }) => return Ok(Outcome::Raced),
            Err(err) => return Err(log_err("sealing the restored metadata log generation", err)),
        }
    }

    let next = generation + 1;
    create_state_table(&conn).await?;
    let (sql, params) = state_upsert(&database, next, 0);
    conn.execute(&sql, params).await.map_err(db_err)?;
    conn.execute("BEGIN", ()).await.map_err(db_err)?;
    let snapshot = read_snapshot(&conn, next, 0, schema_version(&conn).await?).await;
    conn.execute("COMMIT", ()).await.map_err(db_err)?;
    match put_new(bucket, &snapshot_key(next, 0), snapshot?.encode()).await {
        Ok(()) => {}
        Err(object_store::Error::AlreadyExists { .. }) => {
            return Err(Error::Database(format!(
                "another carrack restored the metadata log into generation {next} at the same time"
            )));
        }
        Err(err) => return Err(log_err("writing the restored metadata snapshot", err)),
    }
    drop(conn);
    drop(db);

    for suffix in ["-wal", "-shm"] {
        remove_if_exists(&sibling(path, suffix))?;
        if Path::new(&sibling(&building, suffix)).exists() {
            std::fs::rename(sibling(&building, suffix), sibling(path, suffix))
                .map_err(|e| Error::Database(format!("moving the restored database into place: {e}")))?;
        }
    }
    std::fs::rename(&building, path)
        .map_err(|e| Error::Database(format!("moving the restored database into place: {e}")))?;
    tracing::info!(generation, base, through = seq, sealed, next, "restored metadata from the bucket");
    Ok(Outcome::Restored)
}

async fn in_transaction(conn: &Connection, work: impl Future<Output = Result<()>>) -> Result<()> {
    conn.execute("BEGIN IMMEDIATE", ()).await.map_err(db_err)?;
    match work.await {
        Ok(()) => {
            conn.execute("COMMIT", ()).await.map_err(db_err)?;
            Ok(())
        }
        Err(err) => {
            conn.execute("ROLLBACK", ()).await.map_err(db_err)?;
            Err(err)
        }
    }
}
