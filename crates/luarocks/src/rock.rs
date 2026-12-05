//! Rocks are zip archives with the version's rockspec at their root; zipped
//! manifests are zip archives of one manifest file.

use std::io::{Cursor, Read, Write};

use bytes::Bytes;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{lua::MAX_SOURCE, rockspec::Rockspec};

/// The rockspec a rock was packed with, checked against the rock's name and
/// version.
pub fn rockspec(rock: &Bytes, name: &str, version: &str) -> Result<(Bytes, Rockspec), String> {
    let file = format!("{name}-{version}.rockspec");
    let mut archive =
        ZipArchive::new(Cursor::new(rock.clone())).map_err(|err| format!("the rock is not a zip archive: {err}"))?;
    let index = (0..archive.len())
        .find(|i| archive.name_for_index(*i).is_some_and(|n| n.is_ok_and(|n| n.eq_ignore_ascii_case(&file))))
        .ok_or_else(|| format!("the rock has no {file} at its root"))?;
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
    fn zips() {
        let zipped = zip("manifest-5.4", b"repository = {}");
        let mut archive = ZipArchive::new(Cursor::new(zipped)).unwrap();
        let mut text = String::new();
        archive.by_name("manifest-5.4").unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "repository = {}");
    }
}
