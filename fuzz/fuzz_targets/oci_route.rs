//! The OCI distribution routes as a client could address them: the path after `/v2/` (repository names, tags,
//! digests, upload sessions, `?n=&last=` pagination) and a `Range` header, on a hosted registry with a seeded
//! image. Digests in the path also go through `Digest::from_str`, which must round-trip.
//!
//! Input: one method byte, then the path, then optionally a newline and the `Range` value.

#![no_main]

use axum::{
    body::Body,
    http::{Method, header},
};
use carrack_core::Digest;
use carrack_fuzz::harness;
use libfuzzer_sys::fuzz_target;

const METHODS: [Method; 6] = [Method::GET, Method::HEAD, Method::GET, Method::DELETE, Method::PATCH, Method::PUT];

fuzz_target!(|data: &[u8]| {
    let Some((&method, rest)) = data.split_first() else { return };
    let Ok(rest) = std::str::from_utf8(rest) else { return };
    let (path, range) = match rest.split_once('\n') {
        Some((path, range)) => (path, Some(range)),
        None => (rest, None),
    };
    for candidate in path.rsplit('/') {
        if let Ok(digest) = candidate.parse::<Digest>() {
            assert_eq!(digest.as_str(), candidate);
            assert_eq!(format!("{}:{}", digest.algorithm().name(), digest.hex()), candidate);
        }
    }
    let h = harness();
    let method = METHODS[usize::from(method) % METHODS.len()].clone();
    let Ok(mut request) = h.request(method, &format!("/v2/{path}")).body(Body::empty()) else { return };
    if let Some(range) = range.and_then(|r| r.parse().ok()) {
        request.headers_mut().insert(header::RANGE, range);
    }
    h.send(request);
});
