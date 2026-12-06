//! The parts of the zip format module zips use: reading entries from the
//! central directory (stored or deflated, without encryption or zip64) and
//! writing deflated archives the way Go's `archive/zip` does.

use miniz_oxide::inflate::decompress_to_vec_with_limit;

const LOCAL_HEADER: u32 = 0x0403_4b50;
const CENTRAL_HEADER: u32 = 0x0201_4b50;
const END_OF_DIRECTORY: u32 = 0x0605_4b50;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;

/// One file or directory entry, as the central directory describes it.
pub struct Entry {
    pub name: String,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    pub size: u64,
    local_offset: u64,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The entries of a zip archive, in central directory order.
pub fn entries(data: &[u8]) -> Result<Vec<Entry>, String> {
    let malformed = |what: &str| format!("not a valid zip file: {what}");
    // The end record is 22 bytes plus a comment of up to 64 KiB.
    let search_from = data.len().saturating_sub(22 + 0xffff);
    let end = (search_from..=data.len().saturating_sub(22))
        .rev()
        .find(|&at| u32_at(data, at) == Some(END_OF_DIRECTORY))
        .ok_or_else(|| malformed("no end of central directory record"))?;
    let count = u16_at(data, end + 10).ok_or_else(|| malformed("truncated end record"))?;
    let directory_size = u32_at(data, end + 12).ok_or_else(|| malformed("truncated end record"))?;
    let directory_offset = u32_at(data, end + 16).ok_or_else(|| malformed("truncated end record"))?;
    if u16_at(data, end + 4) != Some(0) || u16_at(data, end + 6) != Some(0) {
        return Err(malformed("multi-disk archives are not supported"));
    }
    if count == 0xffff || directory_size == u32::MAX || directory_offset == u32::MAX {
        return Err(malformed("zip64 archives are not supported"));
    }
    let mut at = directory_offset as usize;
    let mut entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if u32_at(data, at) != Some(CENTRAL_HEADER) {
            return Err(malformed("bad central directory entry"));
        }
        let field16 = |offset| u16_at(data, at + offset).ok_or_else(|| malformed("truncated central directory"));
        let field32 = |offset| u32_at(data, at + offset).ok_or_else(|| malformed("truncated central directory"));
        let flags = field16(8)?;
        let method = field16(10)?;
        let (crc32, compressed_size, size) = (field32(16)?, field32(20)?, field32(24)?);
        let (name_len, extra_len, comment_len) = (field16(28)? as usize, field16(30)? as usize, field16(32)? as usize);
        let local_offset = field32(42)?;
        let name = data.get(at + 46..at + 46 + name_len).ok_or_else(|| malformed("truncated file name"))?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| malformed("a file name is not UTF-8"))?;
        if flags & 1 != 0 {
            return Err(format!("{name}: encrypted entries are not supported"));
        }
        if compressed_size == u32::MAX || size == u32::MAX || local_offset == u32::MAX {
            return Err(malformed("zip64 archives are not supported"));
        }
        if method != STORED && method != DEFLATED {
            return Err(format!("{name}: compression method {method} is not supported (use store or deflate)"));
        }
        entries.push(Entry {
            name,
            method,
            crc32,
            compressed_size: compressed_size.into(),
            size: size.into(),
            local_offset: local_offset.into(),
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

impl Entry {
    /// The entry's contents, checked against its declared size and CRC-32.
    pub fn read(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let truncated = || format!("{}: truncated entry", self.name);
        let at = usize::try_from(self.local_offset).map_err(|_| truncated())?;
        if u32_at(data, at) != Some(LOCAL_HEADER) {
            return Err(format!("{}: bad local file header", self.name));
        }
        let name_len = u16_at(data, at + 26).ok_or_else(truncated)? as usize;
        let extra_len = u16_at(data, at + 28).ok_or_else(truncated)? as usize;
        let start = at + 30 + name_len + extra_len;
        let raw = data.get(start..start + self.compressed_size as usize).ok_or_else(truncated)?;
        let contents = match self.method {
            STORED => raw.to_vec(),
            _ => decompress_to_vec_with_limit(raw, self.size as usize)
                .map_err(|err| format!("{}: cannot inflate: {err:?}", self.name))?,
        };
        if contents.len() as u64 != self.size {
            return Err(format!("{}: {} bytes, not the declared {}", self.name, contents.len(), self.size));
        }
        if crc32fast::hash(&contents) != self.crc32 {
            return Err(format!("{}: CRC-32 mismatch", self.name));
        }
        Ok(contents)
    }
}

/// Writes a zip archive of deflated files, in the given order.
pub fn write(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, contents) in files {
        let compressed = miniz_oxide::deflate::compress_to_vec(contents, 6);
        let crc = crc32fast::hash(contents);
        let offset = out.len() as u32;
        let header = |signature: u32, buf: &mut Vec<u8>| {
            buf.extend_from_slice(&signature.to_le_bytes());
            if signature == CENTRAL_HEADER {
                buf.extend_from_slice(&20u16.to_le_bytes());
            }
            buf.extend_from_slice(&20u16.to_le_bytes());
            // Bit 11: the name is UTF-8.
            buf.extend_from_slice(&0x0800u16.to_le_bytes());
            buf.extend_from_slice(&DEFLATED.to_le_bytes());
            // 1980-01-01 00:00, as the zip epoch.
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0x21u16.to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(contents.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
        };
        header(LOCAL_HEADER, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&compressed);
        header(CENTRAL_HEADER, &mut directory);
        // Comment length, disk, internal and external attributes (0644).
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let directory_offset = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(&END_OF_DIRECTORY.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let files = vec![
            ("m@v1.0.0/go.mod".to_owned(), b"module m\n".to_vec()),
            ("m@v1.0.0/big.txt".to_owned(), vec![b'x'; 100_000]),
            ("m@v1.0.0/empty".to_owned(), Vec::new()),
        ];
        let archive = write(&files);
        let entries = entries(&archive).unwrap();
        assert_eq!(entries.len(), 3);
        for (entry, (name, contents)) in entries.iter().zip(&files) {
            assert_eq!(&entry.name, name);
            assert_eq!(&entry.read(&archive).unwrap(), contents);
        }
        assert!(archive.len() < 2000, "deflated");
    }

    #[test]
    fn refuses_damage() {
        let archive = write(&[("a".to_owned(), b"hello".to_vec())]);
        assert!(entries(&archive[..archive.len() - 1]).is_err());
        assert!(entries(b"not a zip").is_err());
        let mut corrupt = archive.clone();
        // Flip a byte of the CRC-32 in the central directory.
        let central = archive.windows(4).rposition(|w| w == CENTRAL_HEADER.to_le_bytes()).unwrap();
        corrupt[central + 16] ^= 0xff;
        let entry = &entries(&corrupt).unwrap()[0];
        assert!(entry.read(&corrupt).unwrap_err().contains("CRC-32"));
    }
}
