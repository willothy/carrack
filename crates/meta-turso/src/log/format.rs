//! The bucket log's object formats: segments (one per shipped write
//! transaction, or a seal that closes a generation) and logical snapshots.
//!
//! Both are little-endian binary with an 8-byte magic, a format version, and
//! a trailing SHA-256 of everything before it. A reader refuses any format
//! version it does not know, so a newer Carrack never misreads an older one's
//! log and an older one stops instead of misreading a newer one's.

use carrack_core::{Error, Result};
use sha2::{Digest as _, Sha256};

// The magics are historical (from before the rename to Carrack): stored log
// objects begin with them, so they must not change.
const SEGMENT_MAGIC: &[u8; 8] = b"GNTYLSEG";
const SNAPSHOT_MAGIC: &[u8; 8] = b"GNTYLSNP";
pub const SEGMENT_FORMAT: u16 = 1;
pub const SNAPSHOT_FORMAT: u16 = 1;

/// A column value, as SQLite stores it.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<Value> for turso::Value {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => turso::Value::Null,
            Value::Integer(i) => turso::Value::Integer(i),
            Value::Real(f) => turso::Value::Real(f),
            Value::Text(s) => turso::Value::Text(s),
            Value::Blob(b) => turso::Value::Blob(b),
        }
    }
}

impl From<turso::Value> for Value {
    fn from(value: turso::Value) -> Self {
        match value {
            turso::Value::Null => Value::Null,
            turso::Value::Integer(i) => Value::Integer(i),
            turso::Value::Real(f) => Value::Real(f),
            turso::Value::Text(s) => Value::Text(s),
            turso::Value::Blob(b) => Value::Blob(b),
        }
    }
}

/// One row change: the row's state after the change, or its deletion.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub table: String,
    pub rowid: i64,
    /// Column names and values after the change; `None` for a delete.
    pub row: Option<Vec<(String, Value)>>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    /// Row changes of one or more committed write transactions, in commit order.
    Changes(Vec<Change>),
    /// Closes the generation: a restore replayed it up to here and continued
    /// in `next_generation`. Its writer is fenced by this object's name.
    Seal { next_generation: u64 },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Segment {
    pub generation: u64,
    pub seq: u64,
    /// The newest migration applied when the segment was written.
    pub schema_version: i64,
    pub body: Body,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    /// Each row's rowid and its values, in `columns` order.
    pub rows: Vec<(i64, Vec<Value>)>,
}

/// Every logged table at the end of segment `seq` of `generation`.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub generation: u64,
    pub seq: u64,
    pub schema_version: i64,
    pub tables: Vec<Table>,
    /// `sqlite_sequence`: the AUTOINCREMENT high-water mark of each table.
    pub sequences: Vec<(String, i64)>,
}

impl Segment {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(SEGMENT_MAGIC, SEGMENT_FORMAT);
        w.u64(self.generation);
        w.u64(self.seq);
        w.i64(self.schema_version);
        match &self.body {
            Body::Changes(changes) => {
                w.u8(0);
                w.len(changes.len());
                for change in changes {
                    w.str(&change.table);
                    w.i64(change.rowid);
                    match &change.row {
                        None => w.u8(0),
                        Some(row) => {
                            w.u8(1);
                            w.len(row.len());
                            for (column, value) in row {
                                w.str(column);
                                w.value(value);
                            }
                        }
                    }
                }
            }
            Body::Seal { next_generation } => {
                w.u8(1);
                w.u64(*next_generation);
            }
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, SEGMENT_MAGIC, SEGMENT_FORMAT, "segment")?;
        let generation = r.u64()?;
        let seq = r.u64()?;
        let schema_version = r.i64()?;
        let body = match r.u8()? {
            0 => {
                let mut changes = Vec::new();
                for _ in 0..r.len()? {
                    let table = r.str()?;
                    let rowid = r.i64()?;
                    let row = match r.u8()? {
                        0 => None,
                        1 => {
                            let mut row = Vec::new();
                            for _ in 0..r.len()? {
                                row.push((r.str()?, r.value()?));
                            }
                            Some(row)
                        }
                        other => return Err(corrupt("segment", format!("unknown change kind {other}"))),
                    };
                    changes.push(Change { table, rowid, row });
                }
                Body::Changes(changes)
            }
            1 => Body::Seal { next_generation: r.u64()? },
            other => return Err(corrupt("segment", format!("unknown body kind {other}"))),
        };
        r.end()?;
        Ok(Self { generation, seq, schema_version, body })
    }
}

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(SNAPSHOT_MAGIC, SNAPSHOT_FORMAT);
        w.u64(self.generation);
        w.u64(self.seq);
        w.i64(self.schema_version);
        w.len(self.tables.len());
        for table in &self.tables {
            w.str(&table.name);
            w.len(table.columns.len());
            for column in &table.columns {
                w.str(column);
            }
            w.u64(table.rows.len() as u64);
            for (rowid, values) in &table.rows {
                w.i64(*rowid);
                for value in values {
                    w.value(value);
                }
            }
        }
        w.len(self.sequences.len());
        for (name, seq) in &self.sequences {
            w.str(name);
            w.i64(*seq);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, SNAPSHOT_MAGIC, SNAPSHOT_FORMAT, "snapshot")?;
        let generation = r.u64()?;
        let seq = r.u64()?;
        let schema_version = r.i64()?;
        let mut tables = Vec::new();
        for _ in 0..r.len()? {
            let name = r.str()?;
            let columns = (0..r.len()?).map(|_| r.str()).collect::<Result<Vec<_>>>()?;
            let count = r.u64()?;
            let mut rows = Vec::new();
            for _ in 0..count {
                let rowid = r.i64()?;
                let values = columns.iter().map(|_| r.value()).collect::<Result<Vec<_>>>()?;
                rows.push((rowid, values));
            }
            tables.push(Table { name, columns, rows });
        }
        let sequences = (0..r.len()?).map(|_| Ok((r.str()?, r.i64()?))).collect::<Result<Vec<_>>>()?;
        r.end()?;
        Ok(Self { generation, seq, schema_version, tables, sequences })
    }
}

/// Decodes a SQLite record (the format of CDC's before and after images):
/// a varint header length, one varint serial type per column, then the
/// column bodies, big-endian.
pub fn decode_record(record: &[u8]) -> Result<Vec<Value>> {
    let bad = |what: &str| Error::Database(format!("undecodable change record: {what}"));
    let (header_len, mut header_at) = varint(record).ok_or_else(|| bad("header length"))?;
    let header_len = usize::try_from(header_len).map_err(|_| bad("header length"))?;
    if header_len > record.len() {
        return Err(bad("header length"));
    }
    let mut body_at = header_len;
    let mut values = Vec::new();
    while header_at < header_len {
        let (serial, used) = varint(&record[header_at..header_len]).ok_or_else(|| bad("serial type"))?;
        header_at += used;
        let size = match serial {
            0 | 8 | 9 => 0,
            1..=4 => serial as usize,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err(bad("reserved serial type")),
            n => ((n - 12) / 2) as usize,
        };
        let body = record.get(body_at..body_at + size).ok_or_else(|| bad("truncated value"))?;
        body_at += size;
        values.push(match serial {
            0 => Value::Null,
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            1..=6 => {
                let mut be = [if body[0] & 0x80 != 0 { 0xff } else { 0 }; 8];
                be[8 - size..].copy_from_slice(body);
                Value::Integer(i64::from_be_bytes(be))
            }
            7 => Value::Real(f64::from_be_bytes(body.try_into().expect("8 bytes"))),
            n if n % 2 == 0 => Value::Blob(body.to_vec()),
            _ => Value::Text(String::from_utf8(body.to_vec()).map_err(|_| bad("text is not UTF-8"))?),
        });
    }
    Ok(values)
}

/// A SQLite varint: up to nine bytes, big-endian, seven bits per byte with
/// the high bit as continuation, and all eight bits of the ninth byte.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().take(9).enumerate() {
        if i == 8 {
            return Some(((value << 8) | u64::from(*byte), 9));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn corrupt(what: &str, detail: impl std::fmt::Display) -> Error {
    Error::Database(format!("unreadable metadata log {what}: {detail}"))
}

struct Writer(Vec<u8>);

impl Writer {
    fn new(magic: &[u8; 8], format: u16) -> Self {
        let mut w = Self(magic.to_vec());
        w.0.extend_from_slice(&format.to_le_bytes());
        w
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn len(&mut self, n: usize) {
        self.u64(n as u64);
    }

    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.0.extend_from_slice(b);
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn value(&mut self, value: &Value) {
        match value {
            Value::Null => self.u8(0),
            Value::Integer(i) => {
                self.u8(1);
                self.i64(*i);
            }
            Value::Real(f) => {
                self.u8(2);
                self.u64(f.to_bits());
            }
            Value::Text(s) => {
                self.u8(3);
                self.str(s);
            }
            Value::Blob(b) => {
                self.u8(4);
                self.bytes(b);
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let sum = Sha256::digest(&self.0);
        self.0.extend_from_slice(&sum);
        self.0
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], magic: &[u8; 8], known: u16, what: &'static str) -> Result<Self> {
        if bytes.len() < magic.len() + 2 + 32 || &bytes[..8] != magic {
            return Err(corrupt(what, "not a Carrack metadata log object"));
        }
        let (content, sum) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(content).as_slice() != sum {
            return Err(corrupt(what, "checksum mismatch"));
        }
        let format = u16::from_le_bytes([bytes[8], bytes[9]]);
        if format != known {
            return Err(corrupt(
                what,
                format!("format version {format}; this Carrack reads version {known}, so upgrade Carrack"),
            ));
        }
        Ok(Self { bytes: content, at: 10, what })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|end| *end <= self.bytes.len());
        let end = end.ok_or_else(|| corrupt(self.what, "truncated"))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.u64()?).map_err(|_| corrupt(self.what, "length overflow"))
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.len()?;
        Ok(self.take(n)?.to_vec())
    }

    fn str(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?).map_err(|_| corrupt(self.what, "text is not UTF-8"))
    }

    fn value(&mut self) -> Result<Value> {
        Ok(match self.u8()? {
            0 => Value::Null,
            1 => Value::Integer(self.i64()?),
            2 => Value::Real(f64::from_bits(self.u64()?)),
            3 => Value::Text(self.str()?),
            4 => Value::Blob(self.bytes()?),
            other => return Err(corrupt(self.what, format!("unknown value tag {other}"))),
        })
    }

    fn end(&self) -> Result<()> {
        if self.at == self.bytes.len() { Ok(()) } else { Err(corrupt(self.what, "trailing bytes")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_decode_every_serial_type() {
        // From turso_cdc: ('p1', 'one', 1, 1.5, x'00ff', 'd').
        let record = hex("0711130907100F70316F6E653FF800000000000000FF64");
        assert_eq!(
            decode_record(&record).unwrap(),
            [
                Value::Text("p1".into()),
                Value::Text("one".into()),
                Value::Integer(1),
                Value::Real(1.5),
                Value::Blob(vec![0, 0xff]),
                Value::Text("d".into()),
            ]
        );
        for (n, serial, body) in [
            (-1i64, 1u8, &[0xffu8][..]),
            (300, 2, &[0x01, 0x2c]),
            (-8_388_608, 3, &[0x80, 0, 0]),
            (1 << 40, 5, &[1, 0, 0, 0, 0, 0]),
            (i64::MIN, 6, &[0x80, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let mut record = vec![2, serial];
            record.extend_from_slice(body);
            assert_eq!(decode_record(&record).unwrap(), [Value::Integer(n)], "serial {serial}");
        }
        assert_eq!(decode_record(&[3, 0, 8]).unwrap(), [Value::Null, Value::Integer(0)]);
    }

    #[test]
    fn long_values_use_multibyte_varints() {
        let text = "x".repeat(200);
        let serial = 13 + 2 * 200u64;
        let mut record = vec![3, 0x80 | (serial >> 7) as u8, (serial & 0x7f) as u8];
        record.extend_from_slice(text.as_bytes());
        assert_eq!(decode_record(&record).unwrap(), [Value::Text(text)]);
        assert_eq!(varint(&[0xff; 9]), Some((u64::MAX, 9)));
    }

    #[test]
    fn segments_and_snapshots_round_trip_and_check_their_sums() {
        let segment = Segment {
            generation: 3,
            seq: 17,
            schema_version: 3,
            body: Body::Changes(vec![
                Change {
                    table: "t".into(),
                    rowid: 5,
                    row: Some(vec![
                        ("a".into(), Value::Real(0.1)),
                        ("b".into(), Value::Blob(vec![1, 2])),
                        ("c".into(), Value::Null),
                    ]),
                },
                Change { table: "t".into(), rowid: 6, row: None },
            ]),
        };
        let mut bytes = segment.encode();
        assert_eq!(Segment::decode(&bytes).unwrap(), segment);
        let seal = Segment { generation: 3, seq: 18, schema_version: 3, body: Body::Seal { next_generation: 4 } };
        assert_eq!(Segment::decode(&seal.encode()).unwrap(), seal);
        bytes[20] ^= 1;
        assert!(Segment::decode(&bytes).unwrap_err().to_string().contains("checksum"));

        let snapshot = Snapshot {
            generation: 1,
            seq: 0,
            schema_version: 3,
            tables: vec![Table {
                name: "t".into(),
                columns: vec!["a".into(), "b".into()],
                rows: vec![(1, vec![Value::Integer(i64::MAX), Value::Text("é".into())])],
            }],
            sequences: vec![("t".into(), 9)],
        };
        assert_eq!(Snapshot::decode(&snapshot.encode()).unwrap(), snapshot);
        assert!(Segment::decode(&snapshot.encode()).is_err());
    }

    #[test]
    fn unknown_format_versions_are_refused() {
        let seal = Segment { generation: 1, seq: 1, schema_version: 0, body: Body::Seal { next_generation: 2 } };
        let mut bytes = seal.encode();
        bytes.truncate(bytes.len() - 32);
        bytes[8] = 2;
        let sum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&sum);
        assert!(Segment::decode(&bytes).unwrap_err().to_string().contains("format version 2"));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
