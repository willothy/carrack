//! Signature policies on pull: a registry's policy decides whether a manifest
//! needs a trusted cosign signature before it is served. Verification runs
//! once per manifest and policy revision (on a signature push, or lazily on
//! the first pull) and its verdict is cached in the metadata store, so a pull
//! costs two indexed reads. Nothing here calls Rekor, Fulcio, or a timestamp
//! authority: logs and timestamps are checked offline from what the signature
//! carries, against a Sigstore trusted root.

mod artifacts;
mod crypto;
mod gate;
mod rekor;
mod trust;
mod tsa;
mod verify;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use carrack_core::{
    Carrack, Digest, Error, Result,
    model::{Package, Registry, Version},
    signing::{SignaturePolicy, SignatureVerdict, VerdictStatus},
};
use chrono::Utc;
use futures::future::BoxFuture;
use serde_json::{Value, json};

pub(crate) use self::gate::artifact_tag_subject;
use self::{
    trust::TrustedRoot,
    verify::{Candidate, Trust},
};

pub(crate) const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
pub(crate) const BUNDLE_PREFIX: &str = "application/vnd.dev.sigstore.bundle";
/// The largest signature layer read; cosign's are a few KiB.
pub(crate) const LAYER_LIMIT: usize = 1024 * 1024;
/// The most violations remembered for rate-limiting their audit events.
const AUDIT_MEMO: usize = 10_000;
/// How long a denied or violating pull is not audited again for the same
/// caller, manifest, and policy revision, so retry loops do not flood the log.
const AUDIT_EVERY: Duration = Duration::from_secs(60);

/// What checking signatures needs beyond the metadata store: the default
/// trusted root, and which violations were audited recently.
pub struct Signatures {
    root: Option<Arc<TrustedRoot>>,
    audited: Mutex<HashMap<String, Instant>>,
}

impl Default for Signatures {
    fn default() -> Self {
        Self { root: Some(TrustedRoot::public_good()), audited: Mutex::default() }
    }
}

impl Signatures {
    /// `trusted_root` is a Sigstore `trusted_root.json` that replaces the
    /// built-in public-good root for keyless identities.
    pub fn new(trusted_root: Option<&[u8]>) -> Result<Self> {
        let root = match trusted_root {
            Some(json) => Arc::new(TrustedRoot::parse(json).map_err(Error::invalid)?),
            None => TrustedRoot::public_good(),
        };
        Ok(Self { root: Some(root), audited: Mutex::default() })
    }

    /// Checks a policy before it is saved: its shape, keys, regexes, and
    /// trusted root.
    pub fn validate(&self, policy: &SignaturePolicy) -> Result<()> {
        policy.validate()?;
        Trust::new(policy, self.root.as_ref()).map(drop).map_err(Error::invalid)
    }

    /// Whether a violation with this key should be audited now.
    pub(crate) fn audit_due(&self, key: String) -> bool {
        let now = Instant::now();
        let mut audited = self.audited.lock().expect("audit memo poisoned");
        if audited.len() >= AUDIT_MEMO {
            audited.retain(|_, at| now.duration_since(*at) < AUDIT_EVERY);
        }
        if audited.len() >= AUDIT_MEMO {
            // A flood of distinct callers or manifests: forget the older
            // half, so memory stays bounded and they are audited again.
            let mut times: Vec<Instant> = audited.values().copied().collect();
            times.sort_unstable();
            let cutoff = times[times.len() / 2];
            audited.retain(|_, at| *at > cutoff);
        }
        match audited.get(&key) {
            Some(at) if now.duration_since(*at) < AUDIT_EVERY => false,
            _ => {
                audited.insert(key, now);
                true
            }
        }
    }

    /// The verdict for `version` of `package` under `policy`: the cached one
    /// when it is for the policy's revision (and, in a pull-through cache, a
    /// verdict short of signed is younger than the registry's TTL), or a new
    /// one, which is cached.
    pub async fn verdict(
        &self,
        carrack: &Arc<Carrack>,
        registry: &Registry,
        policy: &SignaturePolicy,
        package: &Package,
        version: &Version,
    ) -> Result<SignatureVerdict> {
        self.verdict_at(carrack, registry, policy, package, version, true).await
    }

    /// Verdicts for `versions` of one package, by version id: cached ones,
    /// and new ones for up to `compute` versions that have none (the rest are
    /// left out), for listings.
    pub async fn verdicts(
        &self,
        carrack: &Arc<Carrack>,
        registry: &Registry,
        policy: &SignaturePolicy,
        package: &Package,
        versions: &[Version],
        compute: usize,
    ) -> Result<HashMap<String, SignatureVerdict>> {
        let mut verdicts: HashMap<String, SignatureVerdict> = carrack
            .meta
            .signature_verdicts(&package.id)
            .await?
            .into_iter()
            .filter(|v| v.revision == policy.revision)
            .map(|v| (v.version_id.clone(), v))
            .collect();
        let missing: Vec<&Version> = versions.iter().filter(|v| !verdicts.contains_key(&v.id)).take(compute).collect();
        for version in missing {
            let verdict = self.verdict(carrack, registry, policy, package, version).await?;
            verdicts.insert(version.id.clone(), verdict);
        }
        Ok(verdicts)
    }

    fn verdict_at<'a>(
        &'a self,
        carrack: &'a Arc<Carrack>,
        registry: &'a Registry,
        policy: &'a SignaturePolicy,
        package: &'a Package,
        version: &'a Version,
        through_indexes: bool,
    ) -> BoxFuture<'a, Result<SignatureVerdict>> {
        Box::pin(async move {
            let digest = version.digest.clone().ok_or_else(|| Error::internal("an OCI version has no digest"))?;
            if let Some(cached) = carrack.meta.signature_verdict(&package.id, &digest).await?
                && cached.revision == policy.revision
                && cached.version_id == version.id
                && (cached.status.allowed()
                    || registry.upstream.as_ref().is_none_or(|u| Utc::now() - cached.checked_at < u.ttl.0))
            {
                return Ok(cached);
            }
            let (status, details) = self.evaluate(carrack, registry, policy, package, &digest, through_indexes).await?;
            let verdict = SignatureVerdict {
                registry_id: registry.id.clone(),
                package_id: package.id.clone(),
                version_id: version.id.clone(),
                digest,
                revision: policy.revision.clone(),
                status,
                details,
                checked_at: Utc::now(),
            };
            if let Err(err) = carrack.meta.put_signature_verdict(&verdict).await {
                tracing::warn!(error = %err, digest = %verdict.digest, "could not cache a signature verdict");
            }
            Ok(verdict)
        })
    }

    async fn evaluate(
        &self,
        carrack: &Arc<Carrack>,
        registry: &Registry,
        policy: &SignaturePolicy,
        package: &Package,
        digest: &Digest,
        through_indexes: bool,
    ) -> Result<(VerdictStatus, Value)> {
        let document =
            read_bounded(carrack, digest, crate::manifests::MANIFEST_LIMIT).await?.map_err(Error::internal)?;
        let document: Value = serde_json::from_slice(&document)
            .map_err(|e| Error::internal(format!("stored manifest {digest} is not JSON: {e}")))?;
        if let Some(reason) = artifacts::exemption(carrack, package, &document).await? {
            return Ok((VerdictStatus::Exempt, json!({ "reason": reason })));
        }
        let repositories = repositories(carrack, registry, package).await?;
        let trust = match Trust::new(policy, self.root.as_ref()) {
            Ok(trust) => trust,
            Err(err) => {
                let error = format!("the policy is unusable: {err}");
                return Ok((VerdictStatus::Invalid, json!({ "errors": [{ "error": error }] })));
            }
        };
        let mut notes = Vec::new();
        if registry.upstream.is_some()
            && let Err(err) = crate::upstream::sync_signatures(carrack, registry, &package.name, digest).await
        {
            tracing::warn!(error = %err, %digest, "could not fetch signatures from the upstream");
            notes.push(format!("fetching signatures from the upstream failed: {err}"));
        }
        let mut errors = Vec::new();
        for (source, candidate) in candidates(carrack, &package.id, digest).await? {
            let candidate = match candidate {
                Ok(candidate) => candidate,
                Err(err) => {
                    errors.push(json!({ "source": source, "error": err }));
                    continue;
                }
            };
            match verify::verify(&candidate, digest, &repositories, &trust) {
                Ok(signer) => return Ok((VerdictStatus::Signed, json!({ "source": source, "signer": signer }))),
                Err(err) => errors.push(json!({ "source": source, "error": err })),
            }
        }
        if through_indexes {
            for index in parents(carrack, registry, package, digest).await? {
                let verdict = self.verdict_at(carrack, registry, policy, package, &index, false).await?;
                if verdict.status == VerdictStatus::Signed {
                    let details = json!({ "index": verdict.digest, "source": verdict.details.get("source"),
                        "signer": verdict.details.get("signer") });
                    return Ok((VerdictStatus::Signed, details));
                }
            }
        }
        let status = if errors.is_empty() { VerdictStatus::Unsigned } else { VerdictStatus::Invalid };
        let mut details = json!({ "errors": errors });
        if !notes.is_empty() {
            details["notes"] = json!(notes);
        }
        Ok((status, details))
    }
}

/// The image indexes of the package that list `digest`. A pull-through
/// cache records an index before the platform manifests clients go on to
/// pull, so its indexes do not refer to them; there the newest cached indexes
/// are read instead.
async fn parents(carrack: &Carrack, registry: &Registry, package: &Package, digest: &Digest) -> Result<Vec<Version>> {
    let mut parents = carrack.meta.manifest_parents(&package.id, digest).await?;
    if registry.upstream.is_none() {
        return Ok(parents);
    }
    let mut versions = carrack.meta.list_versions(&package.id).await?;
    versions.sort_by_key(|v| std::cmp::Reverse(v.created_at));
    let indexes = versions.into_iter().filter(|v| {
        let media_type = v.metadata.get("mediaType").and_then(Value::as_str).unwrap_or_default();
        (media_type.contains("image.index") || media_type.contains("manifest.list"))
            && !parents.iter().any(|p| p.id == v.id)
    });
    for index in indexes.take(INDEXES_READ).collect::<Vec<_>>() {
        let Some(index_digest) = &index.digest else { continue };
        let Ok(document) = carrack.blobs.read(index_digest).await.map(|b| serde_json::from_slice::<Value>(&b)) else {
            continue;
        };
        let lists = document.ok().and_then(|d| d.get("manifests").cloned()).and_then(|m| m.as_array().cloned());
        if lists.into_iter().flatten().any(|m| m.get("digest").and_then(Value::as_str) == Some(digest.as_str())) {
            parents.push(index);
        }
    }
    Ok(parents)
}

/// How many of a pull-through cache's newest indexes are read for one that
/// lists a manifest.
const INDEXES_READ: usize = 20;

/// The names a signature's `docker-reference` may give the repository: its
/// name in Carrack, and for a pull-through cache, its name upstream.
async fn repositories(carrack: &Carrack, registry: &Registry, package: &Package) -> Result<Vec<String>> {
    let org = carrack.meta.org_by_id(&registry.org_id).await?.ok_or_else(|| Error::not_found("org"))?;
    let mut names = vec![format!("{}/{}/{}", org.slug, registry.slug, package.name)];
    if let Some(upstream) = &registry.upstream {
        names.push(crate::upstream::locate(&upstream.url, &package.name)?.1);
    }
    Ok(names)
}

/// The legacy tag cosign stores an image's signatures under.
pub(crate) fn signature_tag(digest: &Digest) -> String {
    format!("{}-{}.sig", digest.algorithm().name(), digest.hex())
}

/// Every signature stored for `digest` in the package: referrers holding a
/// bundle or simple-signing layers, and the legacy `.sig` tag. Each comes
/// with where it was found.
async fn candidates(
    carrack: &Arc<Carrack>,
    package_id: &str,
    digest: &Digest,
) -> Result<Vec<(Value, std::result::Result<Candidate, String>)>> {
    let mut manifests: Vec<(Version, &str)> =
        carrack.meta.referrers(package_id, digest).await?.into_iter().map(|v| (v, "referrer")).collect();
    if let Some(tag) = carrack.meta.tag(package_id, &signature_tag(digest)).await?
        && let Some(version) = carrack.meta.version(package_id, &tag.version).await?
        && !manifests.iter().any(|(v, _)| v.id == version.id)
    {
        manifests.push((version, "tag"));
    }
    let mut found = Vec::new();
    for (version, via) in manifests {
        let Some(manifest) = version.digest else { continue };
        let document: Value = match carrack.blobs.read(&manifest).await.map(|b| serde_json::from_slice(&b)) {
            Ok(Ok(document)) => document,
            Ok(Err(_)) | Err(Error::NotFound(_)) => continue,
            Err(err) => return Err(err),
        };
        for layer in document.get("layers").and_then(Value::as_array).into_iter().flatten() {
            let media_type = layer.get("mediaType").and_then(Value::as_str).unwrap_or_default();
            if media_type != SIMPLE_SIGNING && !media_type.starts_with(BUNDLE_PREFIX) {
                continue;
            }
            let source = json!({ "via": via, "manifest": manifest, "media_type": media_type });
            let candidate = read_layer(carrack, layer).await?.and_then(|bytes| {
                if media_type == SIMPLE_SIGNING {
                    let annotations = layer.get("annotations").cloned().unwrap_or_default();
                    Ok(Candidate::Simple { payload: bytes, annotations })
                } else {
                    serde_json::from_slice(&bytes)
                        .map(Candidate::Bundle)
                        .map_err(|e| format!("the bundle is not JSON: {e}"))
                }
            });
            if candidate.as_ref().is_ok_and(|c| !c.is_signature()) {
                continue;
            }
            found.push((source, candidate));
        }
    }
    Ok(found)
}

/// A signature layer's content, or why it cannot be read.
async fn read_layer(carrack: &Carrack, layer: &Value) -> Result<std::result::Result<Vec<u8>, String>> {
    let Some(digest) = layer.get("digest").and_then(Value::as_str).and_then(|d| d.parse::<Digest>().ok()) else {
        return Ok(Err("the signature layer has no valid digest".to_owned()));
    };
    read_bounded(carrack, &digest, LAYER_LIMIT).await
}

/// A stored blob of at most `limit` bytes, or why not: refused by the size
/// the store reports before anything is read, and the read stops at the
/// limit whatever the store sends.
pub(crate) async fn read_bounded(
    carrack: &Carrack,
    digest: &Digest,
    limit: usize,
) -> Result<std::result::Result<Vec<u8>, String>> {
    use futures::TryStreamExt;
    let read = match carrack.blobs.get(digest, None).await {
        Ok(read) => read,
        Err(Error::NotFound(_)) => return Ok(Err(format!("{digest} is not stored"))),
        Err(err) => return Err(err),
    };
    let too_large = || Ok(Err(format!("{digest} is larger than {limit} bytes")));
    if read.size > limit as u64 {
        return too_large();
    }
    let mut stream = read.stream;
    let mut bytes = Vec::with_capacity(read.size as usize);
    while let Some(chunk) = stream.try_next().await? {
        if bytes.len() + chunk.len() > limit {
            return too_large();
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Ok(bytes))
}

impl Candidate {
    /// Bundles also carry attestations; only cosign's signing predicate (or a
    /// plain message signature) counts as a signature.
    fn is_signature(&self) -> bool {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let Candidate::Bundle(bundle) = self else { return true };
        let Some(payload) = bundle.pointer("/dsseEnvelope/payload").and_then(Value::as_str) else { return true };
        let statement: Option<Value> = B64.decode(payload).ok().and_then(|p| serde_json::from_slice(&p).ok());
        statement.and_then(|s| s.get("predicateType").cloned()).and_then(|p| p.as_str().map(str::to_owned)).as_deref()
            == Some("https://sigstore.dev/cosign/sign/v1")
    }
}
