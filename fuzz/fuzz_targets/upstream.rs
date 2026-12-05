//! What pull-through caches parse from their upstream, which is outside Carrack's control: OCI manifests and
//! indexes (and the bearer challenge a registry answers with), npm packuments and search answers, and cargo's
//! `config.json` and sparse index files, followed by the tarball or `.crate` they lead to, which must verify
//! against what the document declared.
//!
//! Input: one mode byte (which document the rest is), then the document. `http://UPSTREAM` in it becomes the
//! stub upstream's URL, so documents can point at downloads the stub serves.

#![no_main]

use axum::{
    body::Body,
    http::{Method, StatusCode, header},
};
use carrack_fuzz::{harness, sha256};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const OCI_TYPES: [&str; 4] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const TARBALL: &[u8] = b"upstream tarball";

fuzz_target!(|data: &[u8]| {
    let Some((&mode, document)) = data.split_first() else { return };
    let h = harness();
    let document = String::from_utf8_lossy(document).replace("http://UPSTREAM", &h.upstream_base);
    h.clear_upstream();
    let get = |path: &str| h.send(h.request(Method::GET, path).body(Body::empty()).unwrap());
    match mode % 6 {
        0 => {
            let media_type = OCI_TYPES[usize::from(mode >> 3) % OCI_TYPES.len()];
            h.upstream("/v2/library/img/manifests/latest", StatusCode::OK, media_type, document.clone());
            h.upstream(
                &format!("/v2/library/img/manifests/{}", sha256(document.as_bytes())),
                StatusCode::OK,
                media_type,
                document.clone(),
            );
            let (status, ..) = get("/v2/acme/hub/img/manifests/latest");
            if status == StatusCode::OK {
                get(&format!("/v2/acme/hub/img/manifests/{}", sha256(document.as_bytes())));
                get("/api/v1/orgs/acme/registries/hub/packages/library%2Fimg/versions");
            }
        }
        1 => {
            h.upstream("/v2/library/img/manifests/latest", StatusCode::UNAUTHORIZED, &document, "");
            get("/v2/acme/hub/img/manifests/latest");
        }
        2 => {
            h.upstream("/pkg", StatusCode::OK, "application/json", document.clone());
            h.upstream("/pkg/-/pkg-1.0.0.tgz", StatusCode::OK, "application/octet-stream", TARBALL);
            get("/npm/acme/npmjs/pkg");
            let request = h
                .request(Method::GET, "/npm/acme/npmjs/pkg")
                .header(header::ACCEPT, "application/vnd.npm.install-v1+json")
                .body(Body::empty())
                .unwrap();
            h.send(request);
            let versions: Vec<String> = serde_json::from_str::<Value>(&document)
                .ok()
                .and_then(|doc| doc.get("versions")?.as_object().map(|v| v.keys().take(2).cloned().collect()))
                .unwrap_or_default();
            for version in versions {
                if version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)) {
                    get(&format!("/npm/acme/npmjs/pkg/{version}"));
                    get(&format!("/npm/acme/npmjs/pkg/-/pkg-{version}.tgz"));
                }
            }
        }
        3 => {
            h.upstream("/-/v1/search", StatusCode::OK, "application/json", document);
            get("/npm/acme/npmjs/-/v1/search?text=pkg&size=5");
        }
        4 => {
            h.upstream("/config.json", StatusCode::OK, "application/json", document);
            let line = format!(
                r#"{{"name":"foo","vers":"1.0.0","deps":[],"cksum":"{}","features":{{}}}}"#,
                &sha256(TARBALL)[7..]
            );
            h.upstream("/3/f/foo", StatusCode::OK, "text/plain", line);
            h.upstream("/dl/foo/1.0.0/download", StatusCode::OK, "application/gzip", TARBALL);
            get("/cargo/acme/cratesio/index/config.json");
            get("/cargo/acme/cratesio/index/3/f/foo");
            get("/cargo/acme/cratesio/api/v1/crates/foo/1.0.0/download");
        }
        _ => {
            let config = format!(r#"{{"dl":"{}/dl"}}"#, h.upstream_base);
            h.upstream("/config.json", StatusCode::OK, "application/json", config);
            h.upstream("/3/f/foo", StatusCode::OK, "text/plain", document.clone());
            h.upstream("/dl/foo/1.0.0/download", StatusCode::OK, "application/gzip", TARBALL);
            get("/cargo/acme/cratesio/index/3/f/foo");
            let versions: Vec<String> = document
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok()?.get("vers")?.as_str().map(str::to_owned))
                .take(2)
                .collect();
            for version in versions {
                if version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)) {
                    get(&format!("/cargo/acme/cratesio/api/v1/crates/foo/{version}/download"));
                }
            }
        }
    }
});
