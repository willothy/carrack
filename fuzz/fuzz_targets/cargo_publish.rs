//! `cargo publish` (`PUT /api/v1/crates/new`): the length-prefixed framing of the JSON metadata and the
//! `.crate` file, the metadata itself (names, versions, dependencies, features, which become the index line), then
//! the index file and the download that serve what was stored.
//!
//! Input: one mode byte. With bit 0 set the rest is `<metadata>\\0<.crate>`, framed here so mutations stay inside
//! the JSON; otherwise the rest is the raw request body.

#![no_main]

use axum::{body::Body, http::Method};
use carrack_fuzz::{frame, harness, index_path};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let body = if mode & 1 == 1 {
        match rest.iter().position(|b| *b == 0) {
            Some(i) => frame(&rest[..i], &rest[i + 1..]),
            None => frame(rest, b""),
        }
    } else {
        rest.to_vec()
    };
    let metadata = (mode & 1 == 1).then(|| rest.split(|b| *b == 0).next().unwrap_or_default());
    let h = harness();
    let request = h.request(Method::PUT, "/cargo/acme/crates/api/v1/crates/new").body(Body::from(body)).unwrap();
    h.send(request);
    let Some(doc) = metadata.and_then(|m| serde_json::from_slice::<serde_json::Value>(m).ok()) else { return };
    let (Some(name), Some(version)) = (doc["name"].as_str(), doc["vers"].as_str()) else { return };
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return;
    }
    let paths = [
        format!("/cargo/acme/crates/index/{}", index_path(name)),
        format!("/cargo/acme/crates/api/v1/crates/{name}/{version}/download"),
        format!("/cargo/acme/crates/api/v1/crates?q={name}"),
    ];
    for path in paths {
        if let Ok(request) = h.request(Method::GET, &path).body(Body::empty()) {
            h.send(request);
        }
    }
});
