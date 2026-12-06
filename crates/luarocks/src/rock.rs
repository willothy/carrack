//! Rocks are zip archives with the version's rockspec at their root; zipped
//! manifests are zip archives of one manifest file.

use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
};

use bytes::Bytes;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{lua::MAX_SOURCE, rockspec::Rockspec};

/// More entries than any rock holds; the directory is read into memory.
const MAX_ENTRIES: usize = 20_000;

/// The rockspec a rock was packed with, read in memory (nothing is extracted), checked against the rock's name and
/// version.
pub fn rockspec(rock: &Bytes, name: &str, version: &str) -> Result<(Bytes, Rockspec), String> {
    let file = format!("{name}-{version}.rockspec");
    // The entry count is checked before the zip reader reads the directory
    // into memory. The reader keeps one entry per name, so the directory's
    // own count also exposes a second entry hiding behind a name.
    let listed = directory_entries(rock).ok_or("the rock has no readable zip directory")?;
    if listed > MAX_ENTRIES {
        return Err(format!("the rock has more than {MAX_ENTRIES} entries"));
    }
    let mut archive =
        ZipArchive::new(Cursor::new(rock.clone())).map_err(|err| format!("the rock is not a zip archive: {err}"))?;
    if listed != archive.len() {
        return Err("the rock holds an entry name twice".to_owned());
    }
    let mut names = HashSet::new();
    let mut index = None;
    for i in 0..archive.len() {
        let name = archive.name_for_index(i).ok_or("the rock's directory is unreadable")?;
        let name = name.map_err(|err| format!("the rock's directory is unreadable: {err}"))?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(format!("the rock holds {name} twice"));
        }
        if name.eq_ignore_ascii_case(&file) {
            index = Some(i);
        }
    }
    let index = index.ok_or_else(|| format!("the rock has no {file} at its root"))?;
    let mut entry = archive.by_index(index).map_err(|err| format!("reading {file} in the rock: {err}"))?;
    let mut text = Vec::new();
    (&mut entry)
        .take(MAX_SOURCE as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|err| format!("reading {file} in the rock: {err}"))?;
    let spec = Rockspec::parse(&text)?;
    if spec.name() != name || spec.version() != version {
        return Err(format!("the rock's rockspec is for {} {}, not {name} {version}", spec.name(), spec.version()));
    }
    Ok((Bytes::from(text), spec))
}

/// The entry count the end of central directory record states. Rocks are
/// far below zip64's limits, so a zip64 count (`0xffff`) is refused.
fn directory_entries(zip: &[u8]) -> Option<usize> {
    let tail = &zip[zip.len().saturating_sub(22 + 0xffff)..];
    let at = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let count = u16::from_le_bytes([*tail.get(at + 10)?, *tail.get(at + 11)?]);
    (count != 0xffff).then_some(usize::from(count))
}

/// A zip archive holding `contents` as `file`, as luarocks.org serves
/// `manifest-<lua>.zip`.
pub fn zip(file: &str, contents: &[u8]) -> Bytes {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    writer.start_file(file, options).expect("writing to memory");
    writer.write_all(contents).expect("writing to memory");
    Bytes::from(writer.finish().expect("writing to memory").into_inner())
}

#[cfg(test)]
pub(crate) fn pack(entries: &[(&str, &[u8])]) -> Bytes {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, contents) in entries {
        writer.start_file(*name, SimpleFileOptions::default()).unwrap();
        writer.write_all(contents).unwrap();
    }
    Bytes::from(writer.finish().unwrap().into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &[u8] = b"package = 'Foo' version = '1.0-1' source = { url = 'x' }";

    #[test]
    fn reads_the_rockspec() {
        let rock = pack(&[("rock_manifest", b"x"), ("foo-1.0-1.rockspec", SPEC)]);
        let (text, spec) = rockspec(&rock, "foo", "1.0-1").unwrap();
        assert_eq!((&text[..], spec.package.as_str()), (SPEC, "Foo"));
        assert!(rockspec(&rock, "foo", "1.0-2").unwrap_err().contains("no foo-1.0-2.rockspec"));
        let other = pack(&[("foo-1.0-2.rockspec", SPEC)]);
        assert!(rockspec(&other, "foo", "1.0-2").unwrap_err().contains("is for foo 1.0-1"));
        assert!(rockspec(&Bytes::from_static(b"nope"), "foo", "1.0-1").is_err());
    }

    #[test]
    fn refuses_duplicate_entries() {
        let rock = pack(&[("foo-1.0-1.rockspec", SPEC), ("foo-1.0-1.rockspeX", b"package = 'evil'")]);
        // Rename the second entry in its local header and the central directory.
        let mut bytes = rock.to_vec();
        let (from, to) = (b"foo-1.0-1.rockspeX", b"foo-1.0-1.rockspec");
        let at: Vec<usize> = bytes.windows(from.len()).enumerate().filter(|(_, w)| w == from).map(|(i, _)| i).collect();
        assert_eq!(at.len(), 2);
        for i in at {
            bytes[i..i + to.len()].copy_from_slice(to);
        }
        let err = rockspec(&Bytes::from(bytes), "foo", "1.0-1").unwrap_err();
        assert!(err.contains("twice"), "{err}");
        assert!(rockspec(&Bytes::from_static(b"PK\x05\x06"), "foo", "1.0-1").is_err());
    }

    #[test]
    fn counts_entries_before_reading_the_directory() {
        let mut bytes = pack(&[("foo-1.0-1.rockspec", SPEC)]).to_vec();
        let eocd = bytes.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        for at in [eocd + 8, eocd + 10] {
            bytes[at..at + 2].copy_from_slice(&30_000u16.to_le_bytes());
        }
        let err = rockspec(&Bytes::from(bytes), "foo", "1.0-1").unwrap_err();
        assert!(err.contains("more than 20000 entries"), "{err}");
    }

    #[test]
    fn zips() {
        let zipped = zip("manifest-5.4", b"repository = {}");
        let mut archive = ZipArchive::new(Cursor::new(zipped)).unwrap();
        let mut text = String::new();
        archive.by_name("manifest-5.4").unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "repository = {}");
    }
}
