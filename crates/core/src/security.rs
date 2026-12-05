//! Who administers the instance, and orgs' sign-in rules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::User;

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

/// How people must have signed in to Gantry Cloud to act in an org. Only
/// sessions from Gantry Cloud are held to it: a self-hosted org's own SSO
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
