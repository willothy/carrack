//! `PUT /npm/<org>/<registry>/<name>`: `npm publish` documents (one version, a base64 tarball attachment checked
//! against the declared `integrity` and `shasum`) and the edited packuments `npm deprecate`, `npm unpublish`,
//! and dist-tag changes send, against a seeded package, a new one, and a scoped one. Each is followed by reading
//! the packument back, full and abbreviated, which re-serves what was stored.
//!
//! Input: one mode byte (the package, and whether the path names a revision), then the document.

#![no_main]

use axum::{
    body::Body,
    http::{Method, header},
};
use carrack_fuzz::harness;
use libfuzzer_sys::fuzz_target;

const NAMES: [&str; 4] = ["seeded", "fresh", "@acme%2fui", "Not_Valid"];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, document)) = data.split_first() else { return };
    let h = harness();
    let name = NAMES[usize::from(mode & 3)];
    let path = if mode & 4 == 4 { format!("/npm/acme/js/{name}/-rev/1-0") } else { format!("/npm/acme/js/{name}") };
    let request = h
        .request(Method::PUT, &path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(document.to_vec()))
        .unwrap();
    h.send(request);
    for accept in ["application/json", "application/vnd.npm.install-v1+json"] {
        let request =
            h.request(Method::GET, &format!("/npm/acme/js/{name}")).header(header::ACCEPT, accept).body(Body::empty());
        h.send(request.unwrap());
    }
});
