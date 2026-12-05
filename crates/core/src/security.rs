//! Who administers the instance, and orgs' sign-in rules.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{SignIn, User};

/// A user holding the instance administrator role. Their sessions act as
/// instance administrators, like instance administrator tokens.
#[derive(Clone, Debug, Serialize)]
pub struct InstanceAdmin {
    pub user: User,
    pub granted_at: DateTime<Utc>,
    /// The user or token that granted it; `None` for first-run setup.
    pub granted_by: Option<String>,
}

/// What revoking an instance administrator came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRevoke {
    Revoked,
    /// The user did not hold the role.
    NotAdmin,
    /// The user is the last one holding it, and keeps it.
    Last,
}

/// How people must have signed in to Carrack Cloud to act in an org. Only
/// sessions from Carrack Cloud are held to it: a self-hosted org's own SSO
/// owns these decisions, and API tokens are not sign-ins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSecurity {
    pub org_id: String,
    /// Sessions signed in with GitHub, Google, or an email link must have
    /// passed a second factor. Company SSO sign-ins count as passing: the
    /// company's IdP owns the second factor.
    pub require_two_factor: bool,
    /// The sign-in methods (`github`, `google`, `email`, `sso`) sessions may
    /// have used; `None` allows every one.
    pub allowed_methods: Option<Vec<String>>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<String>,
}

/// Why an org's sign-in rules keep a session out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityBlock {
    /// The org requires a second factor and the session did not pass one.
    TwoFactorRequired,
    /// The session signed in a way the org does not allow.
    SignInMethod,
}

impl OrgSecurity {
    /// What keeps out a Carrack Cloud session recorded as `sign_in` under these
    /// rules. A session with no record of how it signed in passes neither
    /// rule.
    pub fn blocks(&self, sign_in: Option<&SignIn>) -> Option<SecurityBlock> {
        let amr = sign_in.map_or(&[][..], |s| s.amr.as_slice());
        let method = amr.first().map(String::as_str);
        if let Some(allowed) = &self.allowed_methods
            && !method.is_some_and(|method| allowed.iter().any(|a| a == method))
        {
            return Some(SecurityBlock::SignInMethod);
        }
        if self.require_two_factor && method != Some("sso") && !amr.iter().any(|m| m == "mfa") {
            return Some(SecurityBlock::TwoFactorRequired);
        }
        None
    }
}

/// The Carrack Cloud a server is linked to, asked whether the cloud sessions
/// that opened sessions here are still signed in, so signing one out at the
/// cloud ends what it signed in to.
#[async_trait]
pub trait CloudSessions: Send + Sync {
    /// Whether the cloud session `sid` is still signed in. The answer may be
    /// up to a minute old; when the cloud cannot be asked, it is `true`.
    async fn live(&self, sid: &str) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(require_two_factor: bool, allowed: Option<&[&str]>) -> OrgSecurity {
        OrgSecurity {
            org_id: "o".into(),
            require_two_factor,
            allowed_methods: allowed.map(|m| m.iter().map(|s| s.to_string()).collect()),
            updated_at: Utc::now(),
            updated_by: None,
        }
    }

    fn signed_in(amr: &[&str]) -> SignIn {
        SignIn { method: "cloud".into(), amr: amr.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn rules_check_the_method_then_the_second_factor() {
        let two_factor = rules(true, None);
        assert_eq!(two_factor.blocks(Some(&signed_in(&["github"]))), Some(SecurityBlock::TwoFactorRequired));
        assert_eq!(two_factor.blocks(Some(&signed_in(&["github", "mfa", "otp"]))), None);
        assert_eq!(two_factor.blocks(Some(&signed_in(&["sso"]))), None, "company SSO owns the second factor");
        assert_eq!(two_factor.blocks(None), Some(SecurityBlock::TwoFactorRequired));

        let sso_only = rules(true, Some(&["sso"]));
        assert_eq!(sso_only.blocks(Some(&signed_in(&["email", "mfa", "hwk"]))), Some(SecurityBlock::SignInMethod));
        assert_eq!(sso_only.blocks(Some(&signed_in(&["sso"]))), None);
        assert_eq!(sso_only.blocks(None), Some(SecurityBlock::SignInMethod));

        assert_eq!(rules(false, None).blocks(None), None);
    }
}
