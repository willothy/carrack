//! The Go checksum database (`sum.golang.org`): verifying what a
//! pull-through cache fetches against the go.sum lines the database
//! publishes, and passing the database through for go clients.
//!
//! A lookup answers with a record (the module version's go.sum lines) and a
//! signed tree head: a note, signed by the database's Ed25519 key, naming
//! the size and root hash of a Merkle tree (RFC 6962) over every record. The
//! record is trusted only once its hash, combined with hashes read from the
//! database's tiles, gives that root. That binds the lines to a tree the
//! database signed, but a database could still sign a second, forked tree for
//! one victim; so each cache also remembers the newest tree it verified and
//! accepts a different one only with a consistency proof (one tree a prefix of
//! the other), as the go command does with its cached `latest`.

use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// `sum.golang.org`'s verifier key, as the go command knows it.
pub const SUM_GOLANG_ORG: &str = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8";
const TILE_HEIGHT: u32 = 8;

type Hash = [u8; 32];

/// A note verifier key: `<name>+<hex key hash>+<base64 of 0x01 and the
/// Ed25519 public key>`.
#[derive(Clone, Debug)]
pub struct Verifier {
    pub name: String,
    hash: u32,
    key: VerifyingKey,
}

fn key_hash(name: &str, key: &[u8]) -> u32 {
    let digest = Sha256::new().chain_update(name).chain_update(b"\n").chain_update(key).finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

impl Verifier {
    pub fn parse(vkey: &str) -> Result<Self, String> {
        let invalid = || format!("{vkey:?} is not a checksum database key (name+hash+key)");
        let mut parts = vkey.splitn(3, '+');
        let (name, hash, key) = (parts.next().ok_or_else(invalid)?, parts.next().ok_or_else(invalid)?, parts.next());
        let key = B64.decode(key.ok_or_else(invalid)?).map_err(|_| invalid())?;
        let hash = u32::from_str_radix(hash, 16).map_err(|_| invalid())?;
        if name.is_empty() || name.contains(char::is_whitespace) || key.len() != 33 || key[0] != 1 {
            return Err(invalid());
        }
        if key_hash(name, &key) != hash {
            return Err(format!("{vkey:?}: the key hash does not match the key"));
        }
        let key = VerifyingKey::from_bytes(key[1..].try_into().expect("32 bytes")).map_err(|_| invalid())?;
        Ok(Self { name: name.to_owned(), hash, key })
    }

    /// Opens a signed note, returning its text if this key signed it.
    pub fn open<'a>(&self, note: &'a [u8]) -> Result<&'a [u8], String> {
        let malformed = || "malformed signed note".to_owned();
        let split = note.windows(2).rposition(|w| w == b"\n\n").ok_or_else(malformed)?;
        let (text, signatures) = (&note[..split + 1], &note[split + 2..]);
        let signatures = std::str::from_utf8(signatures).map_err(|_| malformed())?;
        for line in signatures.lines() {
            let Some((name, signature)) = line.strip_prefix("\u{2014} ").and_then(|l| l.split_once(' ')) else {
                return Err(malformed());
            };
            let signature = B64.decode(signature).map_err(|_| malformed())?;
            if name != self.name || signature.len() != 68 || signature[..4] != self.hash.to_be_bytes() {
                continue;
            }
            let signature = Signature::from_bytes(signature[4..].try_into().expect("64 bytes"));
            return match self.key.verify_strict(text, &signature) {
                Ok(()) => Ok(text),
                Err(_) => Err(format!("invalid signature from {}", self.name)),
            };
        }
        Err(format!("the note is not signed by {}", self.name))
    }
}

/// A signed tree head: how many records the tree holds, and its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tree {
    pub size: u64,
    pub hash: Hash,
}

impl Tree {
    pub fn parse(text: &[u8]) -> Result<Self, String> {
        let malformed = || "malformed tree note".to_owned();
        let text = std::str::from_utf8(text).map_err(|_| malformed())?;
        let mut lines = text.strip_prefix("go.sum database tree\n").ok_or_else(malformed)?.lines();
        let size = lines.next().ok_or_else(malformed)?;
        let hash = B64.decode(lines.next().ok_or_else(malformed)?).map_err(|_| malformed())?;
        let size: u64 = size.parse().map_err(|_| malformed())?;
        Ok(Self { size, hash: hash.try_into().map_err(|_| malformed())? })
    }
}

/// A lookup's answer: the record id and its go.sum lines, then the signed
/// tree head they belong to.
pub fn parse_lookup(body: &[u8]) -> Result<(u64, &[u8], &[u8]), String> {
    let malformed = || "malformed checksum database record".to_owned();
    let newline = body.iter().position(|b| *b == b'\n').ok_or_else(malformed)?;
    let id = std::str::from_utf8(&body[..newline]).ok().and_then(|id| id.parse().ok()).ok_or_else(malformed)?;
    let rest = &body[newline + 1..];
    let end = rest.windows(2).position(|w| w == b"\n\n").ok_or_else(malformed)?;
    Ok((id, &rest[..end + 1], &rest[end + 2..]))
}

fn record_hash(data: &[u8]) -> Hash {
    Sha256::new().chain_update([0]).chain_update(data).finalize().into()
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    Sha256::new().chain_update([1]).chain_update(left).chain_update(right).finalize().into()
}

/// A tile: `width` hashes at level `level * 8` of the tree, starting at
/// hash `index * 256`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tile {
    pub level: u32,
    pub index: u64,
    pub width: u64,
}

impl Tile {
    /// The tile's path below the database URL: `tile/8/0/x001/234.p/5`.
    pub fn path(&self) -> String {
        let mut n = self.index;
        let mut index = format!("{:03}", n % 1000);
        while n >= 1000 {
            n /= 1000;
            index = format!("x{:03}/{index}", n % 1000);
        }
        let partial = if self.width == 1 << TILE_HEIGHT { String::new() } else { format!(".p/{}", self.width) };
        format!("tile/{TILE_HEIGHT}/{}/{index}{partial}", self.level)
    }
}

/// How the root of the tree is computed from the record and stored hashes.
enum Node {
    Record,
    /// The hash of the complete subtree of `2^level` records at `index`.
    Stored {
        level: u32,
        index: u64,
    },
    Pair(Box<Node>, Box<Node>),
}

/// The root of records `lo..hi` with `id` among them, recursing as RFC 6962
/// splits a tree: at the largest power of two below its size.
fn plan(lo: u64, hi: u64, id: u64) -> Node {
    let size = hi - lo;
    if size == 1 && lo == id {
        return Node::Record;
    }
    if size.is_power_of_two() && !(lo..hi).contains(&id) {
        return Node::Stored { level: size.trailing_zeros(), index: lo >> size.trailing_zeros() };
    }
    let split = 1u64 << (63 - (size - 1).leading_zeros());
    Node::Pair(Box::new(plan(lo, lo + split, id)), Box::new(plan(lo + split, hi, id)))
}

fn stored(node: &Node, out: &mut Vec<(u32, u64)>) {
    match node {
        Node::Record => {}
        Node::Stored { level, index } => out.push((*level, *index)),
        Node::Pair(left, right) => {
            stored(left, out);
            stored(right, out);
        }
    }
}

fn evaluate(node: &Node, record: &Hash, hashes: &HashMap<(u32, u64), Hash>) -> Hash {
    match node {
        Node::Record => *record,
        Node::Stored { level, index } => hashes[&(*level, *index)],
        Node::Pair(left, right) => node_hash(&evaluate(left, record, hashes), &evaluate(right, record, hashes)),
    }
}

/// Reads the stored hashes `needed` (level and index) of a tree of `size`
/// records from the database's tiles with `fetch`. Nothing read here is
/// trusted until what it computes matches a signed root.
async fn stored_hashes<F, Fut>(
    size: u64,
    needed: Vec<(u32, u64)>,
    fetch: &F,
) -> Result<HashMap<(u32, u64), Hash>, String>
where
    F: Fn(Tile) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let mut tiles: HashMap<Tile, Vec<u8>> = HashMap::new();
    let mut hashes = HashMap::new();
    for (level, index) in needed {
        let tile_level = level / TILE_HEIGHT;
        let height = level % TILE_HEIGHT;
        let first = index << height;
        let tile_index = first >> TILE_HEIGHT;
        let width = ((size >> (tile_level * TILE_HEIGHT)) - (tile_index << TILE_HEIGHT)).min(1 << TILE_HEIGHT);
        let tile = Tile { level: tile_level, index: tile_index, width };
        let data = match tiles.entry(tile) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let data = fetch(tile).await?;
                if (data.len() as u64) < width * 32 {
                    return Err(format!("{} holds {} bytes, not {}", tile.path(), data.len(), width * 32));
                }
                entry.insert(data)
            }
        };
        let start = (first - (tile_index << TILE_HEIGHT)) as usize;
        let mut row: Vec<Hash> =
            (start..start + (1 << height)).map(|i| data[i * 32..(i + 1) * 32].try_into().expect("32 bytes")).collect();
        while row.len() > 1 {
            row = row.chunks(2).map(|pair| node_hash(&pair[0], &pair[1])).collect();
        }
        hashes.insert((level, index), row[0]);
    }
    Ok(hashes)
}

/// Checks that record `id` with `data` is in `tree`, reading the hashes it
/// needs from the database's tiles with `fetch`.
pub async fn prove_record<F, Fut>(tree: &Tree, id: u64, data: &[u8], fetch: F) -> Result<(), String>
where
    F: Fn(Tile) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    if id >= tree.size {
        return Err(format!("record {id} is not in a tree of {} records", tree.size));
    }
    let plan = plan(0, tree.size, id);
    let mut needed = Vec::new();
    stored(&plan, &mut needed);
    let hashes = stored_hashes(tree.size, needed, &fetch).await?;
    if evaluate(&plan, &record_hash(data), &hashes) == tree.hash {
        Ok(())
    } else {
        Err(format!("record {id} does not match the signed tree of {} records", tree.size))
    }
}

/// The nodes of an RFC 6962 consistency proof that the first `m` records of
/// records `lo..hi` are a prefix of them (`SUBPROOF(m, D[lo:hi], b)`).
fn subproof(m: u64, lo: u64, hi: u64, whole: bool, out: &mut Vec<Node>) {
    let n = hi - lo;
    if m == n {
        if !whole {
            out.push(plan(lo, hi, u64::MAX));
        }
        return;
    }
    let k = 1u64 << (63 - (n - 1).leading_zeros());
    if m <= k {
        subproof(m, lo, lo + k, whole, out);
        out.push(plan(lo + k, hi, u64::MAX));
    } else {
        subproof(m - k, lo + k, hi, false, out);
        out.push(plan(lo, lo + k, u64::MAX));
    }
}

/// Verifies a consistency proof between trees of `m` and `n` records
/// (RFC 9162, 2.1.4.2).
fn check_consistency(m: u64, n: u64, first: &Hash, second: &Hash, proof: &[Hash]) -> bool {
    let mut path = proof.to_vec();
    if m.is_power_of_two() {
        path.insert(0, *first);
    }
    let Some((head, rest)) = path.split_first() else { return false };
    let (mut fnode, mut snode) = (m - 1, n - 1);
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut fr, mut sr) = (*head, *head);
    for c in rest {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && fr == *first && sr == *second
}

/// Checks that `older` is a prefix of `newer`: a consistency proof built from
/// the tiles of `newer` must verify against both signed roots. A database
/// that showed two views of its log could not pass this for both.
pub async fn prove_consistency<F, Fut>(older: &Tree, newer: &Tree, fetch: F) -> Result<(), String>
where
    F: Fn(Tile) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let inconsistent = || {
        format!(
            "the tree of {} records ({}) is not a prefix of the tree of {} records ({})",
            older.size,
            B64.encode(older.hash),
            newer.size,
            B64.encode(newer.hash)
        )
    };
    if older.size > newer.size {
        return Err(inconsistent());
    }
    if older.size == newer.size || older.size == 0 {
        return if older.size == 0 || older.hash == newer.hash { Ok(()) } else { Err(inconsistent()) };
    }
    let mut nodes = Vec::new();
    subproof(older.size, 0, newer.size, true, &mut nodes);
    let mut needed = Vec::new();
    nodes.iter().for_each(|node| stored(node, &mut needed));
    let hashes = stored_hashes(newer.size, needed, &fetch).await?;
    let proof: Vec<Hash> = nodes.iter().map(|node| evaluate(node, &[0; 32], &hashes)).collect();
    match check_consistency(older.size, newer.size, &older.hash, &newer.hash, &proof) {
        true => Ok(()),
        false => Err(inconsistent()),
    }
}

/// The hashes go.sum holds for one module version, from its record.
pub fn sums(record: &[u8], module: &str, version: &str) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(record);
    let find = |suffix: &str| {
        text.lines().find_map(|line| {
            let mut fields = line.split(' ');
            match (fields.next(), fields.next(), fields.next()) {
                (Some(m), Some(v), Some(hash)) if m == module && v == format!("{version}{suffix}") => {
                    Some(hash.to_owned())
                }
                _ => None,
            }
        })
    };
    (find(""), find("/go.mod"))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn signer() -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut public = vec![1];
        public.extend_from_slice(key.verifying_key().as_bytes());
        let vkey = format!("test.example+{:08x}+{}", key_hash("test.example", &public), B64.encode(&public));
        (key, vkey)
    }

    fn sign(key: &SigningKey, verifier: &Verifier, text: &str) -> Vec<u8> {
        let mut signature = verifier.hash.to_be_bytes().to_vec();
        signature.extend_from_slice(&key.sign(text.as_bytes()).to_bytes());
        format!("{text}\n\u{2014} {} {}\n", verifier.name, B64.encode(signature)).into_bytes()
    }

    #[test]
    fn parses_the_go_command_key() {
        let verifier = Verifier::parse(SUM_GOLANG_ORG).unwrap();
        assert_eq!(verifier.name, "sum.golang.org");
        assert!(Verifier::parse("sum.golang.org+033de0af+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8").is_err());
        assert!(Verifier::parse("nonsense").is_err());
    }

    #[test]
    fn opens_signed_notes() {
        let (key, vkey) = signer();
        let verifier = Verifier::parse(&vkey).unwrap();
        let note = sign(&key, &verifier, "go.sum database tree\n3\nAAAA\n");
        assert_eq!(verifier.open(&note).unwrap(), b"go.sum database tree\n3\nAAAA\n");
        let mut forged = note.clone();
        forged[22] = b'4';
        assert!(verifier.open(&forged).unwrap_err().contains("invalid signature"));
        let other = Verifier::parse(SUM_GOLANG_ORG).unwrap();
        assert!(other.open(&note).unwrap_err().contains("not signed by sum.golang.org"));
    }

    #[test]
    fn tile_paths() {
        assert_eq!(Tile { level: 0, index: 0, width: 256 }.path(), "tile/8/0/000");
        assert_eq!(Tile { level: 1, index: 1234067, width: 5 }.path(), "tile/8/1/x001/x234/067.p/5");
        assert_eq!(Tile { level: 2, index: 1000, width: 256 }.path(), "tile/8/2/x001/000");
    }

    /// Builds a tree of `n` records the way the database stores it, then
    /// proves records from tiles cut from it.
    #[tokio::test]
    async fn proves_records_from_tiles() {
        for n in [1u64, 2, 3, 255, 256, 257, 700, 65_536 + 300] {
            let records: Vec<Vec<u8>> =
                (0..n).map(|i| format!("example.com/m{i} v1.0.0 h1:x\n").into_bytes()).collect();
            let mut levels: Vec<Vec<Hash>> = vec![records.iter().map(|r| record_hash(r)).collect()];
            while levels.last().unwrap().len() > 1 {
                let below = levels.last().unwrap();
                levels.push(below.as_chunks::<2>().0.iter().map(|[l, r]| node_hash(l, r)).collect());
            }
            fn root(levels: &[Vec<Hash>], lo: u64, hi: u64) -> Hash {
                let size = hi - lo;
                if size.is_power_of_two() {
                    return levels[size.trailing_zeros() as usize][(lo >> size.trailing_zeros()) as usize];
                }
                let split = 1u64 << (63 - (size - 1).leading_zeros());
                node_hash(&root(levels, lo, lo + split), &root(levels, lo + split, hi))
            }
            let tree = Tree { size: n, hash: root(&levels, 0, n) };
            let fetch = |tile: Tile| {
                let level = &levels[(tile.level * TILE_HEIGHT) as usize];
                let start = (tile.index << TILE_HEIGHT) as usize;
                let data: Vec<u8> = level[start..start + tile.width as usize].concat();
                async move { Ok(data) }
            };
            for id in [0, n / 2, n - 1] {
                prove_record(&tree, id, &records[id as usize], fetch).await.unwrap();
                let forged = prove_record(&tree, id, b"example.com/evil v1.0.0 h1:y\n", fetch).await;
                assert!(forged.unwrap_err().contains("does not match"), "n={n} id={id}");
            }
            assert!(prove_record(&tree, n, b"x", fetch).await.is_err());
        }
    }

    /// Every prefix of trees up to 40 records, and some of a larger one, is
    /// proven consistent; a forged root on either side is not.
    #[tokio::test]
    async fn proves_consistency_from_tiles() {
        for n in (1u64..=40).chain([255, 256, 257, 1000]) {
            let leaves: Vec<Hash> = (0..n).map(|i| record_hash(format!("r{i}\n").as_bytes())).collect();
            let mut levels: Vec<Vec<Hash>> = vec![leaves];
            while levels.last().unwrap().len() > 1 {
                let below = levels.last().unwrap();
                levels.push(below.as_chunks::<2>().0.iter().map(|[l, r]| node_hash(l, r)).collect());
            }
            fn root(levels: &[Vec<Hash>], lo: u64, hi: u64) -> Hash {
                let size = hi - lo;
                if size.is_power_of_two() {
                    return levels[size.trailing_zeros() as usize][(lo >> size.trailing_zeros()) as usize];
                }
                let split = 1u64 << (63 - (size - 1).leading_zeros());
                node_hash(&root(levels, lo, lo + split), &root(levels, lo + split, hi))
            }
            let fetch = |tile: Tile| {
                let level = &levels[(tile.level * TILE_HEIGHT) as usize];
                let start = (tile.index << TILE_HEIGHT) as usize;
                let data: Vec<u8> = level[start..start + tile.width as usize].concat();
                async move { Ok(data) }
            };
            let newer = Tree { size: n, hash: root(&levels, 0, n) };
            let sizes: Vec<u64> = if n <= 40 {
                (1..=n).collect()
            } else {
                vec![1, 2, 3, 7, 8, 9, 255, 256, n - 1, n].into_iter().filter(|m| *m <= n).collect()
            };
            for m in sizes {
                let older = Tree { size: m, hash: root(&levels, 0, m) };
                prove_consistency(&older, &newer, fetch).await.unwrap_or_else(|err| panic!("m={m} n={n}: {err}"));
                let forged = Tree { hash: [7; 32], ..older };
                assert!(prove_consistency(&forged, &newer, fetch).await.is_err(), "forged older m={m} n={n}");
                if m < n {
                    let forged = Tree { hash: [7; 32], ..newer };
                    assert!(prove_consistency(&older, &forged, fetch).await.is_err(), "forged newer m={m} n={n}");
                    assert!(prove_consistency(&newer, &older, fetch).await.is_err(), "a larger tree is no prefix");
                }
            }
        }
    }

    #[test]
    fn lookups_and_sums() {
        let body = b"42\nexample.com/m v1.0.0 h1:zip=\nexample.com/m v1.0.0/go.mod h1:mod=\n\ngo.sum database tree\n";
        let (id, record, note) = parse_lookup(body).unwrap();
        assert_eq!(id, 42);
        assert_eq!(note, b"go.sum database tree\n");
        let (zip, go_mod) = sums(record, "example.com/m", "v1.0.0");
        assert_eq!((zip.as_deref(), go_mod.as_deref()), (Some("h1:zip="), Some("h1:mod=")));
        assert_eq!(sums(record, "example.com/m", "v1.0.1"), (None, None));
    }
}
