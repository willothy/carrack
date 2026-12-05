//! Reading and writing logged tables by name, for snapshots and replay.

use std::collections::HashMap;

use carrack_core::{Error, Result};
use turso::Connection;

use super::{
    STATE_TABLE,
    format::{Snapshot, Table, Value},
};
use crate::{rows::db_err, store::query};

/// Whether `table` is Carrack data that the log carries: not SQLite's or
/// Turso's own bookkeeping (`sqlite_sequence` travels separately), and not
/// the log's local state.
pub fn logged(table: &str) -> bool {
    !(table.starts_with("sqlite_")
        || table.starts_with("turso_cdc")
        || table.starts_with("__turso_internal")
        || table == STATE_TABLE)
}

/// `"name"`, refusing anything but a plain identifier: table and column names
/// also come from bucket objects.
pub fn quoted(name: &str) -> Result<String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(Error::Database(format!("unexpected identifier {name:?} in the metadata log")));
    }
    Ok(format!("\"{name}\""))
}

/// A table's stored columns in order, and its rowid alias (an `INTEGER
/// PRIMARY KEY` column), if any.
#[derive(Clone, Debug)]
pub struct Columns {
    pub names: Vec<String>,
    pub alias: Option<usize>,
}

pub async fn columns(conn: &Connection, table: &str) -> Result<Columns> {
    let info = query(conn, &format!("PRAGMA table_info({})", quoted(table)?), vec![]).await?;
    if info.is_empty() {
        return Err(Error::Database(format!("the metadata log names table {table}, which does not exist")));
    }
    let mut names = Vec::with_capacity(info.len());
    let mut keys = Vec::new();
    for row in &info {
        let name: String = row.get(1).map_err(db_err)?;
        let ty: String = row.get(2).map_err(db_err)?;
        if row.get::<i64>(5).map_err(db_err)? > 0 {
            keys.push((names.len(), ty));
        }
        names.push(name);
    }
    let alias = match keys.as_slice() {
        [(position, ty)] if ty.eq_ignore_ascii_case("INTEGER") => Some(*position),
        _ => None,
    };
    Ok(Columns { names, alias })
}

/// The newest migration applied, or 0 before the first.
pub async fn schema_version(conn: &Connection) -> Result<i64> {
    let exists =
        query(conn, "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations'", vec![]).await?;
    if exists.is_empty() {
        return Ok(0);
    }
    let rows = query(conn, "SELECT coalesce(max(version), 0) FROM schema_migrations", vec![]).await?;
    rows.first().map(|row| row.get::<i64>(0).map_err(db_err)).unwrap_or(Ok(0))
}

async fn table_names(conn: &Connection) -> Result<Vec<String>> {
    let rows = query(conn, "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name", vec![]).await?;
    let mut names = Vec::new();
    for row in rows {
        let name: String = row.get(0).map_err(db_err)?;
        if logged(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// Reads every logged table. Run it inside a read transaction whose
/// snapshot is already pinned, so the result is one consistent cut.
pub async fn read_snapshot(conn: &Connection, generation: u64, seq: u64, schema_version: i64) -> Result<Snapshot> {
    let mut tables = Vec::new();
    for name in table_names(conn).await? {
        let columns = columns(conn, &name).await?.names;
        let list = columns.iter().map(|c| quoted(c)).collect::<Result<Vec<_>>>()?.join(", ");
        let sql = format!("SELECT rowid, {list} FROM {} ORDER BY rowid", quoted(&name)?);
        let mut rows = conn.query(&sql, ()).await.map_err(db_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(db_err)? {
            let rowid: i64 = row.get(0).map_err(db_err)?;
            let values = (1..=columns.len()).map(|i| row.get_value(i).map(Value::from)).collect::<Result<Vec<_>, _>>();
            out.push((rowid, values.map_err(db_err)?));
        }
        tables.push(Table { name, columns, rows: out });
    }
    let mut sequences = Vec::new();
    if !query(conn, "SELECT 1 FROM sqlite_schema WHERE name = 'sqlite_sequence'", vec![]).await?.is_empty() {
        for row in query(conn, "SELECT name, seq FROM sqlite_sequence ORDER BY name", vec![]).await? {
            sequences.push((row.get::<String>(0).map_err(db_err)?, row.get::<i64>(1).map_err(db_err)?));
        }
    }
    Ok(Snapshot { generation, seq, schema_version, tables, sequences })
}

/// Writes rows by rowid, replacing whatever held that rowid, for replay and
/// snapshot loading (with foreign keys off: cascades are logged as their own
/// deletes). Caches each table's columns.
#[derive(Default)]
pub struct RowWriter {
    columns: HashMap<String, Columns>,
}

impl RowWriter {
    /// Forgets cached columns, after a migration changed the schema.
    pub fn reset(&mut self) {
        self.columns.clear();
    }

    pub async fn upsert(
        &mut self,
        conn: &Connection,
        table: &str,
        rowid: i64,
        row: impl IntoIterator<Item = (String, Value)>,
    ) -> Result<()> {
        if !self.columns.contains_key(table) {
            self.columns.insert(table.to_owned(), columns(conn, table).await?);
        }
        let alias = self.columns[table].alias.map(|i| self.columns[table].names[i].clone());
        let mut names = Vec::new();
        let mut values = Vec::new();
        if alias.is_none() {
            names.push("rowid".to_owned());
            values.push(turso::Value::Integer(rowid));
        }
        for (name, value) in row {
            let value = if alias.as_deref() == Some(name.as_str()) { Value::Integer(rowid) } else { value };
            names.push(quoted(&name)?);
            values.push(value.into());
        }
        let sql = format!(
            "INSERT OR REPLACE INTO {} ({}) VALUES ({})",
            quoted(table)?,
            names.join(", "),
            vec!["?"; names.len()].join(", ")
        );
        conn.execute(&sql, values).await.map_err(db_err)?;
        Ok(())
    }

    pub async fn delete(&self, conn: &Connection, table: &str, rowid: i64) -> Result<()> {
        conn.execute(&format!("DELETE FROM {} WHERE rowid = ?", quoted(table)?), vec![turso::Value::Integer(rowid)])
            .await
            .map_err(db_err)?;
        Ok(())
    }
}

/// Replaces every logged table's rows, and `sqlite_sequence`, with the
/// snapshot's. The schema must already be at the snapshot's version.
pub async fn load_snapshot(conn: &Connection, snapshot: &Snapshot) -> Result<()> {
    for name in table_names(conn).await? {
        conn.execute(&format!("DELETE FROM {}", quoted(&name)?), ()).await.map_err(db_err)?;
    }
    let mut writer = RowWriter::default();
    for table in &snapshot.tables {
        for (rowid, values) in &table.rows {
            writer.upsert(conn, &table.name, *rowid, table.columns.iter().cloned().zip(values.iter().cloned())).await?;
        }
    }
    if !query(conn, "SELECT 1 FROM sqlite_schema WHERE name = 'sqlite_sequence'", vec![]).await?.is_empty() {
        conn.execute("DELETE FROM sqlite_sequence", ()).await.map_err(db_err)?;
        for (name, seq) in &snapshot.sequences {
            conn.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)",
                vec![turso::Value::Text(name.clone()), turso::Value::Integer(*seq)],
            )
            .await
            .map_err(db_err)?;
        }
    }
    Ok(())
}
