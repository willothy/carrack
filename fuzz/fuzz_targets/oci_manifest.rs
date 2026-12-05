//! `PUT /v2/<name>/manifests/<reference>` on a hosted registry: manifests, indexes, and artifacts as pushed, by
//! tag or by their own digest, then what reads them back (the manifest, its referrers, and the management API's
//! contents, which parses the stored manifest again).
//!
//! Input: one mode byte (bit 0: push by digest; the rest picks the `Content-Type`), then the manifest.

#![no_main]

use axum::{
    body::Body,
    http::{Method, StatusCode, header},
};
use gantry_fuzz::{harness, sha256};
use libfuzzer_sys::fuzz_target;

const MEDIA_TYPES: [&str; 6] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.empty.v1+json",
    "",
];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, manifest)) = data.split_first() else { return };
    let h = harness();
    let reference = if mode & 1 == 1 { sha256(manifest) } else { "fuzz".to_owned() };
    let media_type = MEDIA_TYPES[usize::from(mode >> 1) % MEDIA_TYPES.len()];
    let mut request = h.request(Method::PUT, &format!("/v2/acme/containers/app/manifests/{reference}"));
    if !media_type.is_empty() {
        request = request.header(header::CONTENT_TYPE, media_type);
    }
    let (status, headers, _) = h.send(request.body(Body::from(manifest.to_vec())).unwrap());
    if status != StatusCode::CREATED {
        return;
    }
    let digest = headers["docker-content-digest"].to_str().unwrap().to_owned();
    for path in [
        format!("/v2/acme/containers/app/manifests/{digest}"),
        format!("/v2/acme/containers/app/referrers/{digest}"),
        format!("/api/v1/orgs/acme/registries/containers/packages/app/versions/{digest}"),
        "/api/v1/orgs/acme/registries/containers/packages/app/versions".to_owned(),
    ] {
        h.send(h.request(Method::GET, &path).body(Body::empty()).unwrap());
    }
    if let Some(subject) = serde_json::from_slice::<serde_json::Value>(manifest)
        .ok()
        .and_then(|doc| doc.pointer("/subject/digest")?.as_str().map(str::to_owned))
    {
        let path = format!("/v2/acme/containers/app/referrers/{subject}");
        h.send(h.request(Method::GET, &path).body(Body::empty()).unwrap());
    }
});
