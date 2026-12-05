//! Which manifests are signatures or attestations of another manifest in the
//! repository, and so stay pullable under a policy for clients to verify.
//! Being exempt must never let a pusher serve something runnable or
//! extractable: every layer has an exact signature type and parses as that
//! kind of document, and the manifest names a manifest of the repository.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{Carrack, Digest, Result, model::Package};
use serde_json::Value;

use super::{LAYER_LIMIT, SIMPLE_SIGNING, read_bounded};

const DSSE: &str = "application/vnd.dsse.envelope.v1+json";
const EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";
const IMAGE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
/// Sigstore bundle media types (layers and artifact types).
const BUNDLES: &[&str] = &[
    "application/vnd.dev.sigstore.bundle.v0.3+json",
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
];
/// Artifact types of referrers that are signatures or attestations.
const ARTIFACT_TYPES: &[&str] = &[
    "application/vnd.dev.sigstore.bundle.v0.3+json",
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
    "application/vnd.dev.cosign.artifact.sig.v1+json",
    DSSE,
    "application/vnd.in-toto+json",
];
/// The largest config read when checking cosign's placeholder config.
const CONFIG_LIMIT: usize = 4096;

/// Why `document` (a manifest of `package`) is exempt, or `None`. Two
/// forms qualify:
/// - an OCI 1.1 referrer: an empty config, an allowlisted artifact type, and
///   a `subject` that is a manifest of the package;
/// - cosign's legacy `.sig`/`.att` layout: cosign's placeholder image
///   config (no OS, architecture, or settings) and documents that name a
///   manifest of the package.
///
/// In both, every layer must be exactly a simple-signing payload, a DSSE
/// envelope, or a Sigstore bundle, no larger than 1 MiB, that parses as one.
pub(crate) async fn exemption(carrack: &Carrack, package: &Package, document: &Value) -> Result<Option<&'static str>> {
    if document.get("manifests").is_some() {
        return Ok(None);
    }
    let layers = document.get("layers").and_then(Value::as_array).cloned().unwrap_or_default();
    if layers.is_empty() {
        return Ok(None);
    }
    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let config = document.get("config").cloned().unwrap_or_default();
    let config_type = text(&config, "mediaType").unwrap_or_default();
    let artifact_type = text(document, "artifactType");
    let mut named = Vec::new();
    for layer in &layers {
        let media_type = text(layer, "mediaType").unwrap_or_default();
        let known = media_type == SIMPLE_SIGNING || media_type == DSSE || BUNDLES.contains(&media_type.as_str());
        let Some(digest) = text(layer, "digest").and_then(|d| d.parse::<Digest>().ok()) else { return Ok(None) };
        if !known {
            return Ok(None);
        }
        let Ok(bytes) = read_bounded(carrack, &digest, LAYER_LIMIT).await? else { return Ok(None) };
        let Ok(content) = serde_json::from_slice::<Value>(&bytes) else { return Ok(None) };
        match names(&media_type, &content) {
            Some(digests) => named.extend(digests),
            None => return Ok(None),
        }
    }
    let exists = |digest: &str| {
        let digest = digest.to_owned();
        async move { carrack.meta.version(&package.id, &digest).await.map(|v| v.is_some()) }
    };
    let subject = document.pointer("/subject/digest").and_then(Value::as_str);
    if config_type == EMPTY_CONFIG && artifact_type.as_deref().is_some_and(|t| ARTIFACT_TYPES.contains(&t)) {
        return match subject {
            Some(subject) if exists(subject).await? => {
                Ok(Some("a signature or attestation of a manifest in this repository"))
            }
            _ => Ok(None),
        };
    }
    let legacy_type = artifact_type.as_deref().is_none_or(|t| ARTIFACT_TYPES.contains(&t));
    if config_type != IMAGE_CONFIG || !legacy_type || !placeholder_config(carrack, &config).await? {
        return Ok(None);
    }
    for digest in subject.into_iter().map(str::to_owned).chain(named) {
        if exists(&digest).await? {
            return Ok(Some("a cosign signature or attestation of a manifest in this repository"));
        }
    }
    Ok(None)
}

/// The manifests a signature document names, if it is a well-formed one of
/// its media type.
fn names(media_type: &str, content: &Value) -> Option<Vec<String>> {
    let statement_subjects = |envelope: &Value| -> Option<Vec<String>> {
        envelope.get("payloadType").and_then(Value::as_str)?;
        envelope.get("signatures").and_then(Value::as_array)?;
        let payload = B64.decode(envelope.get("payload").and_then(Value::as_str)?).ok()?;
        let statement: Value = serde_json::from_slice(&payload).ok()?;
        let subjects = statement.get("subject").and_then(Value::as_array)?;
        Some(
            subjects
                .iter()
                .filter_map(|s| s.pointer("/digest/sha256").and_then(Value::as_str))
                .map(|hex| format!("sha256:{hex}"))
                .collect(),
        )
    };
    if media_type == SIMPLE_SIGNING {
        let digest = content.pointer("/critical/image/docker-manifest-digest").and_then(Value::as_str)?;
        return Some(vec![digest.to_owned()]);
    }
    if media_type == DSSE {
        return statement_subjects(content);
    }
    content
        .get("mediaType")
        .and_then(Value::as_str)
        .filter(|t| t.starts_with("application/vnd.dev.sigstore.bundle"))?;
    content.get("verificationMaterial")?;
    if let Some(envelope) = content.get("dsseEnvelope") {
        return statement_subjects(envelope);
    }
    let digest = content.pointer("/messageSignature/messageDigest/digest").and_then(Value::as_str)?;
    Some(vec![format!("sha256:{}", hex::encode(B64.decode(digest).ok()?))])
}

/// Whether a config is cosign's placeholder for signature manifests: no OS,
/// architecture, or container settings, so nothing can run from it.
async fn placeholder_config(carrack: &Carrack, config: &Value) -> Result<bool> {
    let Some(digest) = config.get("digest").and_then(Value::as_str).and_then(|d| d.parse::<Digest>().ok()) else {
        return Ok(false);
    };
    let Ok(bytes) = read_bounded(carrack, &digest, CONFIG_LIMIT).await? else { return Ok(false) };
    let Ok(config) = serde_json::from_slice::<Value>(&bytes) else { return Ok(false) };
    let empty = |key: &str| {
        config.get(key).is_none_or(|v| v.as_str() == Some("") || v.as_object().is_some_and(|o| o.is_empty()))
    };
    Ok(empty("architecture") && empty("os") && empty("config"))
}
