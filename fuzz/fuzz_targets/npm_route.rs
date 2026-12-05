//! Every path below an npm registry mount (`/npm/<org>/<registry>/`): packuments, versions and dist-tags by name,
//! tarballs with and without `/-rev/`, scoped names with raw or encoded slashes, search, audits, and the endpoints
//! Carrack answers with an explanation, with a body for the methods that take one.
//!
//! Input: one method byte, then the path (with any query), then optionally a newline and the body.

#![no_main]

use axum::{
    body::Body,
    http::{Method, header},
};
use carrack_fuzz::harness;
use libfuzzer_sys::fuzz_target;

const METHODS: [Method; 5] = [Method::GET, Method::PUT, Method::POST, Method::DELETE, Method::HEAD];

fuzz_target!(|data: &[u8]| {
    let Some((&method, rest)) = data.split_first() else { return };
    let (path, body) = match rest.iter().position(|b| *b == b'\n') {
        Some(i) => (&rest[..i], rest[i + 1..].to_vec()),
        None => (rest, Vec::new()),
    };
    let Ok(path) = std::str::from_utf8(path) else { return };
    let h = harness();
    let method = METHODS[usize::from(method) % METHODS.len()].clone();
    let Ok(request) = h
        .request(method, &format!("/npm/acme/js/{path}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
    else {
        return;
    };
    h.send(request);
});
