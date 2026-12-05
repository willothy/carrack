//! What the metadata store keeps for SCIM provisioning: the attributes an
//! org's SCIM client set on its members and teams. Membership, suspension,
//! and team membership themselves live in the identity tables; the protocol
//! is the server's.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::identity::{Membership, Role, User};

/// A member as the org's SCIM client described them.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ScimUser {
    /// The resource id the org's SCIM client knows the member by: the
    /// user's id when SCIM first wrote the record. It stays when a pending
    /// user is merged into the person at their first sign-in, so each org's
    /// client keeps addressing the member by the id it was given.
    pub id: String,
    pub org_id: String,
    pub user_id: String,
    /// Unique in the org, compared ignoring ASCII case.
    pub user_name: String,
    pub external_id: Option<String>,
    /// The rest of the resource the client sent (name, emails, title, the
    /// enterprise extension), without `id`, `meta`, `active`, `groups`, or
    /// a password.
    pub attributes: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// An org member with what SCIM knows about them.
#[derive(Clone, Debug)]
pub struct ScimMember {
    pub membership: Membership,
    pub user: User,
    /// `None` for members the SCIM client never wrote (added by hand, by an
    /// invitation, or at sign-in).
    pub scim: Option<ScimUser>,
    /// Whether the user has signed in anywhere (has an identity). A user
    /// provisioned by SCIM is pending until their first sign-in.
    pub linked: bool,
}

/// Which members `MetaStore::scim_members` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScimMemberFilter {
    All,
    UserId(String),
    /// The SCIM resource id: the record's `id`, or the user id of a member
    /// without a record.
    ResourceId(String),
    /// The SCIM `userName`, ignoring ASCII case; for members without a SCIM
    /// record, their email.
    UserName(String),
    ExternalId(String),
    /// The user's (lowercased) email.
    Email(String),
}

/// A member to provision in one transaction.
#[derive(Clone, Debug)]
pub struct NewScimMember {
    pub user: User,
    /// Insert `user`, with no identity: they are linked at their first
    /// sign-in. Otherwise `user` already exists.
    pub create_user: bool,
    pub role: Role,
    pub suspended: bool,
    pub scim: ScimUser,
}

/// A team as the org's SCIM client described it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ScimGroup {
    pub team_id: String,
    pub org_id: String,
    pub external_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
