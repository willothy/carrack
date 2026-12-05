//! The registry's signature policy on the manifest routes: refusing (or
//! recording) pulls of manifests without a trusted signature, and dropping
//! cached verdicts when a repository's signatures change.

use axum::http::StatusCode;
use carrack_core::{
    Digest,
    auth::Action,
    model::{Package, Version},
    signing::{SignatureMode, VerdictStatus},
};
use serde_json::{Value, json};

use crate::{Handler, OciError, Result};

/// Whether `tag` is cosign's legacy tag for an artifact of another
/// manifest (`sha256-<hex>.sig`, `.att`, `.sbom`); returns that manifest.
pub(crate) fn artifact_tag_subject(tag: &str) -> Option<Digest> {
    let (name, _) = tag.rsplit_once('.').filter(|(_, kind)| matches!(*kind, "sig" | "att" | "sbom"))?;
    let (algorithm, hex) = name.split_once('-')?;
    format!("{algorithm}:{hex}").parse().ok()
}

impl Handler<'_> {
    /// Applies the registry's signature policy to serving `version`: in
    /// enforce mode a manifest without a trusted signature is refused with
    /// `DENIED`; in audit mode it is served. Either way the violation is
    /// audited (once a minute per caller, manifest, and policy revision).
    ///
    /// One exception: under enforce, a caller that may push to the repository
    /// gets a manifest it asks for by digest (`by_digest`), because
    /// `cosign sign` fetches the manifest it signs that way. Each such pull
    /// is audited as `signature.bypass`. Pulls by tag are held to the policy
    /// whoever makes them.
    pub(crate) async fn check_signature(&self, package: &Package, version: &Version, by_digest: bool) -> Result<()> {
        let Some(policy) = self.carrack.meta.signature_policy(&self.repo.registry.id).await? else {
            return Ok(());
        };
        if !policy.covers(self.repo.name.package) {
            return Ok(());
        }
        let verdict = self.signatures.verdict(self.carrack, &self.repo.registry, &policy, package, version).await?;
        if verdict.status.allowed() {
            return Ok(());
        }
        let bypass = policy.mode == SignatureMode::Enforce
            && by_digest
            && self.repo.registry.upstream.is_none()
            && self.ctx.principal.can(&self.repo.registry, Some(self.repo.name.package), Action::Write);
        let action = match policy.mode {
            _ if bypass => "signature.bypass",
            SignatureMode::Enforce => "signature.deny",
            SignatureMode::Audit => "signature.violation",
        };
        let caller = self.ctx.actor_id().or_else(|| self.ctx.ip.map(|ip| ip.to_string())).unwrap_or_default();
        let memo = format!("{action}|{caller}|{}|{}|{}", package.id, verdict.digest, policy.revision);
        if self.signatures.audit_due(memo) {
            let details = json!({
                "mode": policy.mode.as_str(),
                "status": verdict.status.as_str(),
                "revision": policy.revision,
                "verdict": verdict.details,
            });
            let audit = self.audit(action, &format!("@{}", verdict.digest), details);
            if let Err(err) = self.carrack.meta.record_audit(&audit).await {
                tracing::warn!(error = %err, "could not audit a signature policy violation");
            }
        }
        if policy.mode == SignatureMode::Audit || bypass {
            return Ok(());
        }
        let registry = format!("{}/{}", self.repo.name.org, self.repo.name.registry);
        let target = format!("{}@{}", self.repo.name.full, verdict.digest);
        let message = match verdict.status {
            VerdictStatus::Unsigned => format!(
                "{target} is not signed: the signature policy of {registry} (enforce mode) requires a cosign \
                 signature from a trusted key or identity"
            ),
            _ => {
                let reason = verdict
                    .details
                    .pointer("/errors/0/error")
                    .and_then(Value::as_str)
                    .unwrap_or("no signature verifies");
                format!("{target} has no signature the signature policy of {registry} (enforce mode) trusts: {reason}")
            }
        };
        Err(OciError::new(StatusCode::FORBIDDEN, "DENIED", message))
    }

    /// After a push that added a signature for `subject`, or a delete: drops
    /// the package's cached verdicts (an index's signature covers its
    /// manifests too) and verifies `subject` again now, so its first pull is
    /// as cheap as any other.
    pub(crate) async fn signatures_changed(&self, package: &Package, subject: Option<&Digest>) {
        let result = async {
            let Some(policy) = self.carrack.meta.signature_policy(&self.repo.registry.id).await? else {
                return Ok(());
            };
            self.carrack.meta.delete_signature_verdicts(&package.id, None).await?;
            if let Some(subject) = subject
                && policy.covers(&package.name)
                && let Some(version) = self.carrack.meta.version(&package.id, subject.as_str()).await?
            {
                let verdict =
                    self.signatures.verdict(self.carrack, &self.repo.registry, &policy, package, &version).await?;
                tracing::info!(repository = self.repo.name.full, %subject, status = verdict.status.as_str(),
                    "verified a manifest after a signature push");
            }
            Ok::<_, carrack_core::Error>(())
        }
        .await;
        if let Err(err) = result {
            tracing::warn!(error = %err, repository = self.repo.name.full, "could not refresh signature verdicts");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_tags() {
        let hex = "a".repeat(64);
        let subject = artifact_tag_subject(&format!("sha256-{hex}.sig")).unwrap();
        assert_eq!(subject.as_str(), format!("sha256:{hex}"));
        assert!(artifact_tag_subject(&format!("sha256-{hex}.att")).is_some());
        assert!(artifact_tag_subject(&format!("sha256-{hex}")).is_none());
        assert!(artifact_tag_subject("v1.2.sig").is_none());
        assert!(artifact_tag_subject("latest").is_none());
    }
}
