//! `carrack audit verify-export`: exported audit objects (`<chain>/<date>/<first>-<last>.jsonl`) read from a
//! directory someone copied out of a bucket, each object's name, date, sequence range, and every hash in it.
//!
//! Input: one mode byte. Mode 0: the rest is objects separated by `0xff`, each its relative path, a newline, and
//! its content. Otherwise the rest describes a valid chain (actions, targets, and details from the input, hashed
//! here) split into objects, and the mode corrupts one byte of it, so the verifier's deeper checks are reached.

#![no_main]

use chrono::{DateTime, Duration, Utc};
use carrack_core::audit::{Actor, AuditEvent, AuditRecord, GENESIS_HASH, chain_hash};
use libfuzzer_sys::fuzz_target;
use serde_json::json;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let dir = tempfile::tempdir().unwrap();
    let objects = if mode == 0 { raw(rest) } else { chain(mode, rest) };
    for (path, content) in objects {
        let components: Vec<&str> = path.split('/').collect();
        let safe = |c: &&str| {
            !c.is_empty()
                && c.len() <= 100
                && *c != "."
                && *c != ".."
                && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if components.len() != 3 || !components.iter().all(safe) {
            continue;
        }
        let path = dir.path().join(&path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let _ = carrack_server::audit_export::verify_export(dir.path());
});

fn raw(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    data.split(|b| *b == 0xff)
        .filter_map(|object| {
            let newline = object.iter().position(|b| *b == b'\n')?;
            Some((String::from_utf8(object[..newline].to_vec()).ok()?, object[newline + 1..].to_vec()))
        })
        .collect()
}

fn chain(mode: u8, data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let start: DateTime<Utc> = "2026-01-01T23:59:58Z".parse().unwrap();
    let mut events = Vec::new();
    let mut prev = GENESIS_HASH.to_owned();
    for (i, word) in data.split(|b| *b == b' ').take(64).enumerate() {
        let seq = i as i64 + 1;
        let at = start + Duration::seconds(seq);
        let text = String::from_utf8_lossy(word).into_owned();
        let record = AuditRecord {
            org_id: Some("org".to_owned()),
            actor: Actor::system(),
            action: text.clone(),
            target: format!("acme/{text}"),
            details: json!({ "n": seq, "word": text }),
            ip: None,
            user_agent: None,
        };
        let id = format!("e{seq}");
        let hash = chain_hash(&prev, &id, at, &record);
        events.push(AuditEvent {
            seq,
            id,
            at,
            org_id: record.org_id,
            actor: record.actor,
            action: record.action,
            target: record.target,
            details: record.details,
            ip: None,
            user_agent: None,
            prev_hash: std::mem::replace(&mut prev, hash.clone()),
            hash,
        });
    }
    let per_object = usize::from(mode % 7) + 1;
    let mut objects: Vec<(String, Vec<u8>)> = events
        .chunks(per_object)
        .map(|chunk| {
            let (first, last) = (&chunk[0], &chunk[chunk.len() - 1]);
            let path = format!("org/{}/{:020}-{:020}.jsonl", first.at.date_naive(), first.seq, last.seq);
            let lines: String = chunk.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect();
            (path, lines.into_bytes())
        })
        .collect();
    if mode & 0x80 == 0x80 && !objects.is_empty() {
        let total: usize = objects.iter().map(|(_, c)| c.len()).sum();
        let mut at = usize::from(mode & 0x7f) * 7919 % total.max(1);
        for (_, content) in &mut objects {
            if at < content.len() {
                content[at] ^= 1 << (mode % 8);
                break;
            }
            at -= content.len();
        }
    }
    objects
}
