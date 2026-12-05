//! Durability in a bucket: every write transaction's row changes, captured
//! with Turso's CDC, are written to object storage as one segment before the
//! write is acknowledged, and logical snapshots bound the log.
//!
//! Layout under the log's prefix:
//!
//! - `log/<generation>/<seq>.seg`: segment `seq` (from 1) of a generation,
//!   created only if absent. Dense sequence numbers make the bucket fence a
//!   second writer: two writers cannot both create segment `n`.
//! - `snap/<generation>/<seq>.snap`: every logged table after segment `seq`.
//!   Each generation starts with snapshot 0.
//! - `database`: the id of the database the log holds, which the local
//!   database must match, so two databases never write one log.
//!
//! An empty data directory restores from the newest generation's newest
//! snapshot plus its later segments, seals that generation (a seal segment
//! takes the next sequence number, fencing any writer still on it), and
//! starts the next generation.

mod format;
mod restore;
mod tables;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex as StdMutex, Weak},
};

use carrack_core::{Error, Result, blob::Bucket};
use futures::TryStreamExt;
use object_store::{ObjectStoreExt, PutMode, PutOptions, PutPayload};
use tokio::sync::{Mutex, Notify, watch};
use turso::Connection;

pub(crate) use self::restore::restore;
use self::{
    format::{Body, Change, Segment, decode_record},
    tables::{columns, logged, read_snapshot, schema_version},
};
use crate::{rows::db_err, store::query};

/// The local table holding this database's id, generation, and last
/// shipped segment. It is not logged.
/// The name is historical (from before the rename to Carrack): existing
/// databases hold the table under it, so it must not change.
pub(crate) const STATE_TABLE: &str = "gantry_meta_log";
const DATABASE_KEY: &str = "database";
/// Snapshot early when this many segment bytes accumulated since the last.
const SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
const CDC_ON: &str = "PRAGMA capture_data_changes_conn('full')";
const CDC_OFF: &str = "PRAGMA capture_data_changes_conn('off')";

/// Where a bucket-logged store keeps its log.
#[derive(Clone, Debug)]
pub struct BucketLog {
    /// The bucket and the prefix the log owns in it.
    pub bucket: Bucket,
    /// Write a snapshot (and prune what it covers) after this many segments.
    pub snapshot_every: u64,
}

#[derive(Debug, Default)]
struct State {
    generation: u64,
    /// The last segment written.
    seq: u64,
    /// The newest snapshot of this generation.
    snapshot_seq: u64,
    /// Committed changes that a failed write left in `turso_cdc`.
    unshipped: bool,
    bytes_since_snapshot: u64,
}

pub(crate) struct Log {
    bucket: Bucket,
    snapshot_every: u64,
    /// For snapshot connections.
    db: turso::Database,
    state: StdMutex<State>,
    /// Why writes stopped, once another writer took the log over.
    fenced: watch::Sender<Option<String>>,
    snapshot_wanted: Arc<Notify>,
}

fn segment_key(generation: u64, seq: u64) -> String {
    format!("log/{generation:010}/{seq:020}.seg")
}

fn snapshot_key(generation: u64, seq: u64) -> String {
    format!("snap/{generation:010}/{seq:020}.snap")
}

/// The generations under `log/` or `snap/` and the sequence numbers in each.
async fn list(bucket: &Bucket, dir: &str) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    let keys: Vec<_> = bucket.list(dir).try_collect().await?;
    let mut out: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (key, _) in keys {
        let mut parts = key.split('/').skip(1);
        let (Some(generation), Some(file), None) = (parts.next(), parts.next(), parts.next()) else { continue };
        let seq = file.split_once('.').map(|(seq, _)| seq);
        if let (Ok(generation), Some(Ok(seq))) = (generation.parse(), seq.map(str::parse)) {
            out.entry(generation).or_default().insert(seq);
        }
    }
    Ok(out)
}

/// Creates `key` only if nothing is there yet.
async fn put_new(bucket: &Bucket, key: &str, bytes: Vec<u8>) -> std::result::Result<(), object_store::Error> {
    let opts = PutOptions { mode: PutMode::Create, ..Default::default() };
    bucket.store.put_opts(&bucket.path(key), PutPayload::from(bytes), opts).await.map(|_| ())
}

async fn get(bucket: &Bucket, key: &str) -> std::result::Result<bytes::Bytes, object_store::Error> {
    bucket.store.get(&bucket.path(key)).await?.bytes().await
}

fn log_err(what: &str, err: impl std::fmt::Display) -> Error {
    Error::Database(format!("{what}: {err}"))
}

/// Pending CDC rows on `conn`: the newest change id, and each logged row
/// change with its change id.
async fn pending(conn: &Connection) -> Result<(Option<i64>, Vec<(i64, Change)>)> {
    let rows =
        query(conn, "SELECT change_id, change_type, table_name, id, after FROM turso_cdc ORDER BY change_id", vec![])
            .await?;
    let mut last = None;
    let mut changes = Vec::new();
    let mut known = BTreeMap::new();
    for row in rows {
        let change_id: i64 = row.get(0).map_err(db_err)?;
        last = Some(change_id);
        let change_type: i64 = row.get(1).map_err(db_err)?;
        let Ok(table) = row.get::<String>(2) else { continue };
        // 2 is a transaction's COMMIT record.
        if change_type == 2 || !logged(&table) {
            continue;
        }
        let rowid: i64 = row.get(3).map_err(db_err)?;
        let after = match change_type {
            -1 => None,
            0 | 1 => match row.get_value(4).map_err(db_err)? {
                turso::Value::Blob(record) => Some(decode_record(&record)?),
                other => return Err(Error::Database(format!("CDC change {change_id} has no after image: {other:?}"))),
            },
            other => return Err(Error::Database(format!("unknown CDC change type {other}"))),
        };
        let row = match after {
            None => None,
            Some(values) => {
                if !known.contains_key(&table) {
                    known.insert(table.clone(), columns(conn, &table).await?.names);
                }
                Some(known[&table].iter().cloned().zip(values).collect())
            }
        };
        changes.push((change_id, Change { table, rowid, row }));
    }
    Ok((last, changes))
}

/// Runs `sql` with CDC off, in its own transaction, so the log's bookkeeping
/// is not itself logged.
async fn uncaptured(conn: &Connection, statements: &[(&str, Vec<turso::Value>)]) -> Result<()> {
    conn.execute(CDC_OFF, ()).await.map_err(db_err)?;
    let result = async {
        conn.execute("BEGIN IMMEDIATE", ()).await.map_err(db_err)?;
        for (sql, params) in statements {
            conn.execute(*sql, params.clone()).await.map_err(db_err)?;
        }
        conn.execute("COMMIT", ()).await.map_err(db_err)
    }
    .await;
    if result.is_err() && !conn.is_autocommit().map_err(db_err)? {
        conn.execute("ROLLBACK", ()).await.map_err(db_err)?;
    }
    conn.execute(CDC_ON, ()).await.map_err(db_err)?;
    result.map(|_| ())
}

/// Creates the state table; run before CDC is on.
pub(crate) async fn create_state_table(conn: &Connection) -> Result<()> {
    conn.execute(
        &format!(
            "CREATE TABLE IF NOT EXISTS {STATE_TABLE} (id INTEGER PRIMARY KEY CHECK (id = 1), \
             database TEXT NOT NULL, generation INTEGER NOT NULL, seq INTEGER NOT NULL)"
        ),
        (),
    )
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Where the local database stands in its log.
pub(crate) struct Local {
    database: String,
    generation: u64,
    seq: u64,
}

pub(crate) async fn read_state(conn: &Connection) -> Result<Option<Local>> {
    let sql = format!("SELECT database, generation, seq FROM {STATE_TABLE} WHERE id = 1");
    match query(conn, &sql, vec![]).await?.first() {
        Some(row) => Ok(Some(Local {
            database: row.get(0).map_err(db_err)?,
            generation: row.get::<i64>(1).map_err(db_err)? as u64,
            seq: row.get::<i64>(2).map_err(db_err)? as u64,
        })),
        None => Ok(None),
    }
}

fn state_upsert(database: &str, generation: u64, seq: u64) -> (String, Vec<turso::Value>) {
    (
        format!("INSERT OR REPLACE INTO {STATE_TABLE} (id, database, generation, seq) VALUES (1, ?, ?, ?)"),
        vec![database.into(), turso::Value::Integer(generation as i64), turso::Value::Integer(seq as i64)],
    )
}

/// The id of the database the log holds, if it holds one.
async fn read_database(bucket: &Bucket) -> Result<Option<String>> {
    match get(bucket, DATABASE_KEY).await {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).trim().to_owned())),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(err) => Err(log_err("reading the metadata log's database id", err)),
    }
}

impl Log {
    pub(crate) fn new(config: &BucketLog, db: turso::Database) -> Self {
        Self {
            bucket: config.bucket.clone(),
            snapshot_every: config.snapshot_every.max(1),
            db,
            state: StdMutex::default(),
            fenced: watch::Sender::new(None),
            snapshot_wanted: Arc::default(),
        }
    }

    /// Watches for fencing: the reason once writes stopped.
    pub(crate) fn fencing(&self) -> watch::Receiver<Option<String>> {
        self.fenced.subscribe()
    }

    pub(crate) fn check_fenced(&self) -> Result<()> {
        match &*self.fenced.borrow() {
            Some(reason) => Err(Error::Database(format!("metadata writes are stopped: {reason}"))),
            None => Ok(()),
        }
    }

    fn fence(&self, reason: String) -> Error {
        tracing::error!(reason, "fenced: this carrack no longer accepts metadata writes");
        let error = Error::Database(format!("metadata writes are stopped: {reason}"));
        self.fenced.send_replace(Some(reason));
        error
    }

    /// Records shipped changes locally. If that fails the connection may be
    /// left capturing nothing, so writes stop until a restart, which
    /// reconciles with the bucket (a segment that landed is recognized there).
    async fn bookkeep(&self, conn: &Connection, statements: &[(&str, Vec<turso::Value>)]) -> Result<()> {
        uncaptured(conn, statements)
            .await
            .map_err(|e| self.fence(format!("recording shipped metadata changes failed ({e}); restart carrack")))
    }

    /// Ships what the last commit on `conn` (the writer, still locked)
    /// captured, plus anything a failed write left behind, as the next
    /// segment. Returns only once the segment is in the bucket.
    pub(crate) async fn ship(&self, conn: &Connection) -> Result<()> {
        self.check_fenced()?;
        let (Some(last_id), changes) = pending(conn).await? else { return Ok(()) };
        if changes.is_empty() {
            return self.bookkeep(conn, &[("DELETE FROM turso_cdc WHERE change_id <= ?", vec![last_id.into()])]).await;
        }
        let (generation, seq) = {
            let state = self.state.lock().expect("state lock");
            (state.generation, state.seq + 1)
        };
        let (ids, changes): (Vec<i64>, Vec<Change>) = changes.into_iter().unzip();
        let segment =
            Segment { generation, seq, schema_version: schema_version(conn).await?, body: Body::Changes(changes) };
        let bytes = segment.encode();
        let size = bytes.len() as u64;
        let covered = match put_new(&self.bucket, &segment_key(generation, seq), bytes).await {
            Ok(()) => last_id,
            Err(object_store::Error::AlreadyExists { .. }) => {
                // Either an earlier attempt that reported failure but landed,
                // or another writer.
                let existing = get(&self.bucket, &segment_key(generation, seq))
                    .await
                    .map_err(|e| log_err("reading a conflicting metadata log segment", e))?;
                let existing = Segment::decode(&existing)?;
                let Body::Changes(ours) = &segment.body else { unreachable!("built above") };
                match existing.body {
                    Body::Changes(theirs)
                        if existing.schema_version == segment.schema_version
                            && ours.starts_with(&theirs)
                            && !theirs.is_empty() =>
                    {
                        ids[theirs.len() - 1]
                    }
                    Body::Seal { next_generation } => {
                        return Err(self.fence(format!(
                            "generation {generation} of the metadata log was sealed by a restore that continued in \
                             generation {next_generation}; another carrack owns the log"
                        )));
                    }
                    Body::Changes(_) => {
                        return Err(self.fence(format!(
                            "segment {seq} of generation {generation} was written by another carrack"
                        )));
                    }
                }
            }
            Err(err) => {
                self.state.lock().expect("state lock").unshipped = true;
                return Err(log_err(
                    "committed locally but not written to the metadata log (it ships with the next write)",
                    err,
                ));
            }
        };
        let snapshot_due = {
            let mut state = self.state.lock().expect("state lock");
            state.seq = seq;
            state.unshipped = covered != last_id;
            state.bytes_since_snapshot += size;
            seq - state.snapshot_seq >= self.snapshot_every || state.bytes_since_snapshot >= SNAPSHOT_BYTES
        };
        let update = format!("UPDATE {STATE_TABLE} SET seq = ? WHERE id = 1");
        self.bookkeep(
            conn,
            &[
                ("DELETE FROM turso_cdc WHERE change_id <= ?", vec![covered.into()]),
                (update.as_str(), vec![turso::Value::Integer(seq as i64)]),
            ],
        )
        .await?;
        if snapshot_due {
            self.snapshot_wanted.notify_one();
        }
        if covered != last_id {
            return Box::pin(self.ship(conn)).await;
        }
        Ok(())
    }

    /// Checks the local database against the bucket on startup and ships
    /// what a crash left unshipped. `local` is the state table's row.
    pub(crate) async fn reconcile(&self, conn: &Connection, local: Option<Local>) -> Result<()> {
        let logs = list(&self.bucket, "log").await?;
        let snaps = list(&self.bucket, "snap").await?;
        let newest = logs.keys().chain(snaps.keys()).max().copied();
        let database = read_database(&self.bucket).await?;
        let Some(Local { database: ours, generation, seq }) = local else {
            if newest.is_some() || database.is_some() {
                return Err(Error::Database(
                    "the metadata log already holds a database that this data directory did not write; remove \
                     meta.db to restore from the log, or point CARRACK_META_LOG elsewhere"
                        .into(),
                ));
            }
            return self.start_generation(conn, &carrack_core::model::new_id(), 1).await;
        };
        if let Some(theirs) = database.as_ref().filter(|theirs| **theirs != ours) {
            return Err(Error::Database(format!(
                "the metadata log holds database {theirs}, not this data directory's {ours}; is CARRACK_META_LOG \
                 pointing at the right bucket?"
            )));
        }
        let Some(newest) = newest else {
            tracing::warn!(
                generation = generation + 1,
                "the metadata log is empty; starting it from the local database"
            );
            return self.start_generation(conn, &ours, generation + 1).await;
        };
        if database.is_none()
            || newest < generation
            || !(logs.contains_key(&generation) || snaps.contains_key(&generation))
        {
            return Err(Error::Database(format!(
                "the metadata log does not hold this database's generation {generation} (its newest is {newest}); \
                 is CARRACK_META_LOG pointing at the right bucket?"
            )));
        }
        let superseded = |by: String| {
            Error::Database(format!(
                "this data directory's metadata (generation {generation}, segment {seq}) was superseded: {by}. \
                 Its unshipped changes were never acknowledged. Remove meta.db from the data directory (or move it \
                 aside) and start again to restore from the log"
            ))
        };
        if newest > generation {
            return Err(superseded(format!("the log continued in generation {newest}")));
        }
        let snapshot_seq = snaps.get(&generation).and_then(|s| s.last().copied()).unwrap_or(0);
        if snapshot_seq > seq {
            return Err(superseded(format!("the log has a snapshot at segment {snapshot_seq}")));
        }
        *self.state.lock().expect("state lock") = State { generation, seq, snapshot_seq, ..Default::default() };
        self.ship(conn)
            .await
            .map_err(|e| if self.fenced.borrow().is_some() { superseded(e.to_string()) } else { e })?;
        let seq = self.state.lock().expect("state lock").seq;
        if let Some(last) = logs.get(&generation).and_then(|s| s.last()).filter(|last| **last > seq) {
            return Err(superseded(format!("the log has segment {last}")));
        }
        tracing::info!(generation, seq, "metadata log is current");
        Ok(())
    }

    /// Makes the local database the base of `generation`: snapshot 0.
    async fn start_generation(&self, conn: &Connection, database: &str, generation: u64) -> Result<()> {
        match put_new(&self.bucket, DATABASE_KEY, database.as_bytes().to_vec()).await {
            Ok(()) | Err(object_store::Error::AlreadyExists { .. }) => {}
            Err(err) => return Err(log_err("writing the metadata log's database id", err)),
        }
        if read_database(&self.bucket).await?.as_deref() != Some(database) {
            return Err(Error::Database(
                "another database started a metadata log in this bucket at the same time".into(),
            ));
        }
        let (sql, params) = state_upsert(database, generation, 0);
        uncaptured(conn, &[("DELETE FROM turso_cdc", vec![]), (sql.as_str(), params)]).await?;
        conn.execute("BEGIN", ()).await.map_err(db_err)?;
        let snapshot = read_snapshot(conn, generation, 0, schema_version(conn).await?).await;
        conn.execute("COMMIT", ()).await.map_err(db_err)?;
        match put_new(&self.bucket, &snapshot_key(generation, 0), snapshot?.encode()).await {
            Ok(()) => {}
            Err(object_store::Error::AlreadyExists { .. }) => {
                return Err(Error::Database(format!(
                    "another carrack started generation {generation} of the metadata log at the same time"
                )));
            }
            Err(err) => return Err(log_err("writing the first metadata snapshot", err)),
        }
        *self.state.lock().expect("state lock") = State { generation, ..Default::default() };
        tracing::info!(generation, "started a metadata log generation");
        Ok(())
    }

    /// Writes a snapshot of the last shipped segment and prunes what it
    /// covers. Writers wait only while the snapshot's read transaction is
    /// pinned, never while it is read or uploaded. Returns the segment it
    /// covers, or `None` when there was nothing new or changes are unshipped.
    pub(crate) async fn snapshot(&self, writer: &Mutex<Connection>) -> Result<Option<u64>> {
        let conn = self.db.connect().map_err(db_err)?;
        let (generation, seq, schema) = {
            let _writer = writer.lock().await;
            self.check_fenced()?;
            let (generation, seq) = {
                let state = self.state.lock().expect("state lock");
                if state.unshipped || state.seq == state.snapshot_seq {
                    return Ok(None);
                }
                (state.generation, state.seq)
            };
            conn.execute("BEGIN", ()).await.map_err(db_err)?;
            // The first read pins the transaction's view: everything shipped
            // up to `seq`, and nothing after it.
            (generation, seq, schema_version(&conn).await?)
        };
        let snapshot = read_snapshot(&conn, generation, seq, schema).await;
        conn.execute("COMMIT", ()).await.map_err(db_err)?;
        let bytes = snapshot?.encode();
        let opts = PutOptions::default();
        self.bucket
            .store
            .put_opts(&self.bucket.path(&snapshot_key(generation, seq)), PutPayload::from(bytes), opts)
            .await
            .map_err(|e| log_err("writing a metadata snapshot", e))?;
        {
            let mut state = self.state.lock().expect("state lock");
            if state.generation == generation && state.snapshot_seq < seq {
                state.snapshot_seq = seq;
                state.bytes_since_snapshot = 0;
            }
        }
        tracing::info!(generation, seq, "wrote a metadata snapshot");
        if let Err(err) = self.prune(generation, seq).await {
            tracing::warn!(error = %err, "pruning the metadata log");
        }
        Ok(Some(seq))
    }

    /// Deletes what the snapshot at `seq` of `generation` covers: this
    /// generation's earlier segments and snapshots, and older generations
    /// except each one's last segment, which keeps fencing a writer that
    /// still thinks it owns that generation.
    async fn prune(&self, generation: u64, seq: u64) -> Result<()> {
        let mut doomed = Vec::new();
        for (g, seqs) in list(&self.bucket, "log").await? {
            let last = seqs.last().copied();
            doomed.extend(
                seqs.into_iter()
                    .filter(|s| if g == generation { *s <= seq } else { g < generation && Some(*s) != last })
                    .map(|s| segment_key(g, s)),
            );
        }
        for (g, seqs) in list(&self.bucket, "snap").await? {
            doomed.extend(
                seqs.into_iter()
                    .filter(|s| g < generation || (g == generation && *s < seq))
                    .map(|s| snapshot_key(g, s)),
            );
        }
        for key in doomed {
            self.bucket.delete_if_exists(&self.bucket.path(&key)).await?;
        }
        Ok(())
    }
}

/// Snapshots in the background whenever the log asks for one, until the
/// store is dropped.
pub(crate) fn spawn_snapshots(log: &Arc<Log>, writer: &Arc<Mutex<Connection>>) -> tokio::task::AbortHandle {
    let wanted = log.snapshot_wanted.clone();
    let (log, writer): (Weak<Log>, Weak<Mutex<Connection>>) = (Arc::downgrade(log), Arc::downgrade(writer));
    tokio::spawn(async move {
        loop {
            wanted.notified().await;
            let (Some(log), Some(writer)) = (log.upgrade(), writer.upgrade()) else { return };
            if let Err(err) = log.snapshot(&writer).await {
                tracing::warn!(error = %err, "metadata snapshot failed; retrying after the next segment");
            }
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sort_in_sequence_order() {
        assert!(segment_key(1, 9) < segment_key(1, 10));
        assert!(segment_key(9, 1) < segment_key(10, 1));
        assert_eq!(snapshot_key(2, 3), "snap/0000000002/00000000000000000003.snap");
    }
}
