//! Reading a wheel's METADATA from the blob store with ranged reads: the end
//! of the zip, its central directory, then the one entry, so a large wheel
//! is never read whole.

use std::ops::Range;

use bytes::Bytes;
use carrack_core::{Digest, blob::BlobStore};
use futures::TryStreamExt;

const EOCD: u32 = 0x0605_4b50;
const ZIP64_LOCATOR: u32 = 0x0706_4b50;
const ZIP64_EOCD: u32 = 0x0606_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// A central directory larger than this is refused.
const MAX_DIRECTORY: u64 = 64 << 20;
/// A METADATA file larger than this is refused.
pub(crate) const MAX_METADATA: u64 = 16 << 20;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// One central directory entry, with ZIP64 sizes and offset resolved.
struct Entry {
    name: String,
    method: u16,
    encrypted: bool,
    compressed: u64,
    uncompressed: u64,
    offset: u64,
}

fn entries(directory: &[u8], count: u64) -> Result<Vec<Entry>, String> {
    let truncated = || "its central directory is truncated".to_owned();
    let mut entries = Vec::new();
    let mut at = 0;
    for _ in 0..count {
        if u32_at(directory, at) != Some(CENTRAL) {
            return Err("its central directory is corrupt".into());
        }
        let flags = u16_at(directory, at + 8).ok_or_else(truncated)?;
        let method = u16_at(directory, at + 10).ok_or_else(truncated)?;
        let mut compressed = u64::from(u32_at(directory, at + 20).ok_or_else(truncated)?);
        let mut uncompressed = u64::from(u32_at(directory, at + 24).ok_or_else(truncated)?);
        let name_len = usize::from(u16_at(directory, at + 28).ok_or_else(truncated)?);
        let extra_len = usize::from(u16_at(directory, at + 30).ok_or_else(truncated)?);
        let comment_len = usize::from(u16_at(directory, at + 32).ok_or_else(truncated)?);
        let mut offset = u64::from(u32_at(directory, at + 42).ok_or_else(truncated)?);
        let name = directory.get(at + 46..at + 46 + name_len).ok_or_else(truncated)?;
        let extra = directory.get(at + 46 + name_len..at + 46 + name_len + extra_len).ok_or_else(truncated)?;
        let mut field = 0;
        while let (Some(id), Some(size)) = (u16_at(extra, field), u16_at(extra, field + 2)) {
            let data = extra.get(field + 4..field + 4 + usize::from(size)).ok_or_else(truncated)?;
            if id == 1 {
                let mut values = data.as_chunks::<8>().0.iter().map(|b| u64::from_le_bytes(*b));
                for value in [&mut uncompressed, &mut compressed, &mut offset] {
                    if *value == u64::from(u32::MAX) {
                        *value = values.next().ok_or_else(truncated)?;
                    }
                }
            }
            field += 4 + usize::from(size);
        }
        entries.push(Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            method,
            encrypted: flags & 1 != 0,
            compressed,
            uncompressed,
            offset,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

/// Finds `{dist_info}/METADATA` in a zip of `size` bytes that `read`
/// reads ranges of, or failing that the only `*.dist-info/METADATA` at the
/// top level (tools disagree on how to spell the directory).
async fn read_metadata(zip: &impl Ranges, size: u64, dist_info: &str) -> Result<Bytes, String> {
    let read = |range: Range<u64>| zip.read(range);
    let tail_start = size.saturating_sub(22 + 65_535);
    let tail = read(tail_start..size).await?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&at| u32_at(&tail, at) == Some(EOCD))
        .ok_or("it is not a zip file")?;
    let mut count = u64::from(u16_at(&tail, eocd + 10).ok_or("it is not a zip file")?);
    let mut directory_size = u64::from(u32_at(&tail, eocd + 12).ok_or("it is not a zip file")?);
    let mut directory_offset = u64::from(u32_at(&tail, eocd + 16).ok_or("it is not a zip file")?);
    if count == u64::from(u16::MAX) || directory_offset == u64::from(u32::MAX) {
        let locator = eocd.checked_sub(20).filter(|&at| u32_at(&tail, at) == Some(ZIP64_LOCATOR));
        let at = locator.and_then(|at| u64_at(&tail, at + 8)).ok_or("its ZIP64 directory is missing")?;
        let end = at.checked_add(56).filter(|end| *end <= size).ok_or("its ZIP64 directory is out of bounds")?;
        let record = read(at..end).await?;
        if u32_at(&record, 0) != Some(ZIP64_EOCD) {
            return Err("its ZIP64 directory is corrupt".into());
        }
        count = u64_at(&record, 32).ok_or("its ZIP64 directory is truncated")?;
        directory_size = u64_at(&record, 40).ok_or("its ZIP64 directory is truncated")?;
        directory_offset = u64_at(&record, 48).ok_or("its ZIP64 directory is truncated")?;
    }
    let directory_end = directory_offset
        .checked_add(directory_size)
        .filter(|end| directory_size <= MAX_DIRECTORY && *end <= size)
        .ok_or("its central directory is too large or out of bounds")?;
    let directory = read(directory_offset..directory_end).await?;
    let entries = entries(&directory, count)?;
    let wanted = format!("{dist_info}/METADATA");
    let mut named = entries.iter().filter(|e| e.name == wanted);
    let entry = match (named.next(), named.next()) {
        (Some(_), Some(_)) => return Err(format!("it has several {wanted} entries")),
        (Some(entry), None) => entry,
        (None, _) => {
            let mut found = entries.iter().filter(|e| {
                e.name.strip_suffix(".dist-info/METADATA").is_some_and(|dir| !dir.is_empty() && !dir.contains('/'))
            });
            match (found.next(), found.next()) {
                (Some(entry), None) => entry,
                (None, _) => return Err(format!("it has no {wanted}")),
                (Some(_), Some(_)) => {
                    return Err(format!("it has no {wanted} and several other .dist-info directories"));
                }
            }
        }
    };
    if entry.encrypted {
        return Err(format!("its {} is encrypted", entry.name));
    }
    if entry.uncompressed > MAX_METADATA || entry.compressed > MAX_METADATA {
        return Err(format!("its {} is larger than {} MiB", entry.name, MAX_METADATA >> 20));
    }
    let out_of_bounds = || format!("{} is out of bounds", entry.name);
    let header_end = entry.offset.checked_add(30).filter(|end| *end <= size).ok_or_else(out_of_bounds)?;
    let header = read(entry.offset..header_end).await?;
    if u32_at(&header, 0) != Some(LOCAL) {
        return Err(format!("the local header of {} is corrupt", entry.name));
    }
    let name_len = u64::from(u16_at(&header, 26).ok_or("a local header is truncated")?);
    let extra_len = u64::from(u16_at(&header, 28).ok_or("a local header is truncated")?);
    let start = header_end.checked_add(name_len + extra_len).ok_or_else(out_of_bounds)?;
    let end = start.checked_add(entry.compressed).filter(|end| *end <= size).ok_or_else(out_of_bounds)?;
    let data = read(start..end).await?;
    let content = match entry.method {
        0 => data,
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(&data, MAX_METADATA as usize)
            .map(Bytes::from)
            .map_err(|err| format!("its {} does not inflate: {err:?}", entry.name))?,
        method => return Err(format!("its {} uses compression method {method}", entry.name)),
    };
    if content.len() as u64 != entry.uncompressed {
        return Err(format!("its {} is not the size its directory says", entry.name));
    }
    Ok(content)
}

/// Something a zip can be read from by byte range.
trait Ranges: Sync {
    fn read(&self, range: Range<u64>) -> impl Future<Output = Result<Bytes, String>> + Send;
}

struct Blob<'a> {
    blobs: &'a BlobStore,
    digest: &'a Digest,
}

impl Ranges for Blob<'_> {
    async fn read(&self, range: Range<u64>) -> Result<Bytes, String> {
        if range.is_empty() {
            return Ok(Bytes::new());
        }
        let read = self.blobs.get(self.digest, Some(range)).await.map_err(|err| err.to_string())?;
        let chunks: Vec<Bytes> = read.stream.try_collect().await.map_err(|err| err.to_string())?;
        Ok(chunks.concat().into())
    }
}

/// The METADATA of the wheel stored as `digest`.
pub async fn metadata(blobs: &BlobStore, digest: &Digest, size: u64, dist_info: &str) -> Result<Bytes, String> {
    read_metadata(&Blob { blobs, digest }, size, dist_info).await
}

/// The fields of core metadata Carrack checks.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CoreMetadata {
    pub name: Option<String>,
    pub version: Option<String>,
    pub requires_python: Option<String>,
}

/// Reads the email-style headers of a METADATA file, up to its body.
pub fn parse(metadata: &[u8]) -> Result<CoreMetadata, String> {
    let text = std::str::from_utf8(metadata).map_err(|_| "its METADATA is not UTF-8".to_owned())?;
    let mut fields = CoreMetadata::default();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = Some(value.trim().to_owned()).filter(|v| !v.is_empty());
        match key.to_ascii_lowercase().as_str() {
            "name" => fields.name = value,
            "version" => fields.version = value,
            "requires-python" => fields.requires_python = value,
            _ => {}
        }
    }
    Ok(fields)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A zip of `(name, content, deflate)` entries, as a wheel builder would write it.
    pub fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut directory = Vec::new();
        for (name, content, deflate) in entries {
            let data = if *deflate { miniz_oxide::deflate::compress_to_vec(content, 6) } else { content.to_vec() };
            let method: u16 = if *deflate { 8 } else { 0 };
            let offset = out.len() as u32;
            out.extend_from_slice(&LOCAL.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);
            directory.extend_from_slice(&CENTRAL.to_le_bytes());
            directory.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            directory.extend_from_slice(&method.to_le_bytes());
            directory.extend_from_slice(&[0; 8]);
            directory.extend_from_slice(&(data.len() as u32).to_le_bytes());
            directory.extend_from_slice(&(content.len() as u32).to_le_bytes());
            directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
            directory.extend_from_slice(&[0; 12]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let directory_offset = out.len() as u32;
        out.extend_from_slice(&directory);
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
        out.extend_from_slice(&directory_offset.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    impl Ranges for Bytes {
        async fn read(&self, range: Range<u64>) -> Result<Bytes, String> {
            Ok(self.slice(range.start as usize..range.end as usize))
        }
    }

    async fn find(zip: &[u8], dist_info: &str) -> Result<Bytes, String> {
        let zip = Bytes::copy_from_slice(zip);
        read_metadata(&zip, zip.len() as u64, dist_info).await
    }

    #[tokio::test]
    async fn finds_metadata() {
        let metadata = b"Metadata-Version: 2.1\nName: Demo\nVersion: 1.0\n\nbody";
        let wheel = zip(&[
            ("demo/__init__.py", b"x = 1\n", true),
            ("demo-1.0.dist-info/METADATA", metadata, true),
            ("demo-1.0.dist-info/RECORD", b"", false),
        ]);
        assert_eq!(find(&wheel, "demo-1.0.dist-info").await.unwrap(), &metadata[..]);
        assert_eq!(find(&wheel, "Demo-1.0.dist-info").await.unwrap(), &metadata[..], "falls back to the only one");
        let stored = zip(&[("demo-1.0.dist-info/METADATA", metadata, false)]);
        assert_eq!(find(&stored, "demo-1.0.dist-info").await.unwrap(), &metadata[..]);

        let none = zip(&[("demo/__init__.py", b"", false)]);
        assert!(find(&none, "demo-1.0.dist-info").await.unwrap_err().contains("no demo-1.0.dist-info/METADATA"));
        let two = zip(&[("a-1.dist-info/METADATA", b"", false), ("b-1.dist-info/METADATA", b"", false)]);
        assert!(find(&two, "demo-1.0.dist-info").await.is_err());
        let twice = zip(&[
            ("demo-1.0.dist-info/METADATA", b"Name: a", false),
            ("demo-1.0.dist-info/METADATA", b"Name: b", false),
        ]);
        assert!(find(&twice, "demo-1.0.dist-info").await.unwrap_err().contains("several"));
        let nested = zip(&[("x/demo-1.0.dist-info/METADATA", b"", false)]);
        assert!(find(&nested, "demo-1.0.dist-info").await.is_err());
        assert_eq!(find(b"not a zip at all, not even close", "x").await.unwrap_err(), "it is not a zip file");
        let mut far = stored.clone();
        let directory = u32::from_le_bytes(far[far.len() - 6..far.len() - 2].try_into().unwrap()) as usize;
        far[directory + 42..directory + 46].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
        assert!(find(&far, "demo-1.0.dist-info").await.is_err(), "an entry offset past the end is refused");
        let mut cut = wheel.clone();
        cut.drain(10..40);
        assert!(find(&cut, "demo-1.0.dist-info").await.is_err());
    }

    #[test]
    fn parses_headers() {
        let parsed =
            parse(b"Metadata-Version: 2.3\nName: demo\nVersion: 1.0\nRequires-Python: >=3.9\n\nName: body").unwrap();
        let expected = CoreMetadata {
            name: Some("demo".into()),
            version: Some("1.0".into()),
            requires_python: Some(">=3.9".into()),
        };
        assert_eq!(parsed, expected);
        assert!(parse(&[0xff, 0xfe]).is_err());
    }
}
