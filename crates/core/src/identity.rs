//! People and where their permissions come from: users who sign in through an
//! org's OIDC provider, their org roles and teams, and the org's SSO and
//! trusted publishing configuration.

use std::{collections::BTreeMap, fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    auth::Grant,
    encryption::{SealedKind, SealedSecret},
};

#[derive(Clone, Debug, Serialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    /// Set while an instance administrator has suspended the user: none of
    /// their credentials work and they cannot sign in.
    pub suspended_at: Option<DateTime<Utc>>,
}

/// The seed of the generated avatar of someone who signs in through Gantry
/// Cloud: a digest of their cloud subject (the cloud's id for them), so the
/// cloud and every server linked to it draw the same face, and the subject
/// itself is not shown. Anyone else's seed is their user id on the server.
pub fn avatar_seed(cloud_subject: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(format!("gantry avatar seed\0{cloud_subject}").as_bytes());
    hex::encode(&digest[..16])
}

/// Who a user is at one identity provider: the ID token's `iss` and `sub`.
#[derive(Clone, Debug, Serialize)]
pub struct UserIdentity {
    pub issuer: String,
    pub subject: String,
    pub user_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Administers the whole org.
    Admin,
    /// Gets only what their teams grant.
    Member,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }
}

impl FromStr for Role {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "admin" => Ok(Self::Admin),
            "member" => Ok(Self::Member),
            other => Err(Error::invalid(format!("unknown role {other:?}"))),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Membership {
    pub org_id: String,
    pub user_id: String,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    /// Set while the member is suspended in this org: they keep their role
    /// and teams but have no access until reactivated.
    pub suspended_at: Option<DateTime<Utc>>,
}

/// A group of org members sharing grants. With `idp_group` set, membership
/// follows the IdP's groups claim at every sign-in.
#[derive(Clone, Debug, Serialize)]
pub struct Team {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub name: String,
    pub idp_group: Option<String>,
    pub grants: Vec<Grant>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamSource {
    /// Added by an org administrator; sign-ins never remove it.
    Manual,
    /// Added from the IdP's groups claim; removed when the group goes away.
    Idp,
    /// Added by the org's SCIM client; sign-ins never remove it.
    Scim,
}

impl TeamSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Idp => "idp",
            Self::Scim => "scim",
        }
    }
}

impl FromStr for TeamSource {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "manual" => Ok(Self::Manual),
            "idp" => Ok(Self::Idp),
            "scim" => Ok(Self::Scim),
            other => Err(Error::invalid(format!("unknown team membership source {other:?}"))),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TeamMember {
    pub team_id: String,
    pub user: User,
    pub source: TeamSource,
    pub created_at: DateTime<Utc>,
}

/// An org's OIDC provider. `client_secret` is ciphertext; the server holds
/// the key.
#[derive(Clone, Debug)]
pub struct SsoConnection {
    pub org_id: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Vec<u8>,
    pub scopes: Vec<String>,
    pub groups_claim: Option<String>,
    pub allowed_domains: Vec<String>,
    pub default_role: Role,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A sign-in waiting for the IdP's callback. `id` is a hash of the `state`
/// parameter sent to the IdP.
#[derive(Clone, Debug)]
pub struct SsoState {
    pub id: String,
    /// The org whose SSO connection runs the sign-in; `None` for a sign-in
    /// through Gantry Cloud, which yields a session in every membership.
    pub org_id: Option<String>,
    pub nonce: String,
    /// The PKCE verifier toward the IdP.
    pub idp_verifier: String,
    /// Where the dashboard wants the result, with its own `state`.
    pub redirect_uri: String,
    pub client_state: String,
    /// The dashboard's PKCE challenge, checked when it redeems the code.
    pub code_challenge: String,
    pub expires_at: DateTime<Utc>,
}

/// A one-time code the dashboard redeems for a session. `id` is a hash of
/// the code.
#[derive(Clone, Debug)]
pub struct SsoCode {
    pub id: String,
    /// The org the session will act in; `None` for a server-wide session
    /// (cloud mode).
    pub org_id: Option<String>,
    pub user_id: String,
    pub code_challenge: String,
    pub expires_at: DateTime<Utc>,
}

/// Which CI workloads may exchange their OIDC token for a short-lived Gantry
/// token, and what that token may do.
#[derive(Clone, Debug, Serialize)]
pub struct TrustPolicy {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub issuer: String,
    /// Expected `aud`; `None` means the server's public URL.
    pub audience: Option<String>,
    /// Claim name to glob; every one must match.
    pub claims: BTreeMap<String, String>,
    pub grants: Vec<Grant>,
    pub ttl_seconds: i64,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<String>,
}

/// An offer of org membership to an email address. Accepting it needs a
/// sign-in whose verified email matches.
#[derive(Clone, Debug, Serialize)]
pub struct Invitation {
    pub id: String,
    pub org_id: String,
    /// Lowercased.
    pub email: String,
    pub role: Role,
    /// Slugs of teams to join on acceptance; teams deleted since are skipped.
    pub teams: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// The user who sent it, when a user did.
    pub invited_by: Option<String>,
}

/// An email domain whose verified addresses join an org at sign-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoJoinDomain {
    /// Lowercased, without a leading `@`.
    pub domain: String,
    pub role: Role,
}

/// This server's registration with Gantry Cloud. `client_secret` is
/// ciphertext; the server holds the key.
#[derive(Clone, Debug)]
pub struct CloudLink {
    pub cloud_url: String,
    /// The SHA-256 of the registration token that produced it, so a new
    /// token registers again.
    pub token_hash: String,
    pub public_url: String,
    pub tenant: String,
    pub issuer: String,
    pub client_id: String,
    /// The client secret, sealed; empty for a server that authenticates with
    /// its key.
    pub client_secret: Vec<u8>,
    /// The PKCS#8 private key the server signs client assertions with
    /// (`private_key_jwt`), sealed. `None` for servers registered with a
    /// client secret before keys.
    pub private_key: Option<Vec<u8>>,
    pub dashboard_origin: Option<String>,
    pub registered_at: DateTime<Utc>,
}

impl CloudLink {
    /// The values it holds sealed with the keyring.
    pub fn sealed_secrets(&self) -> Vec<SealedSecret> {
        let sealed = |kind, value: &Vec<u8>| SealedSecret {
            kind,
            id: "cloud_link".to_owned(),
            org_id: None,
            value: value.clone(),
        };
        let secret =
            (!self.client_secret.is_empty()).then(|| sealed(SealedKind::CloudClientSecret, &self.client_secret));
        secret
            .into_iter()
            .chain(self.private_key.as_ref().map(|key| sealed(SealedKind::CloudPrivateKey, key)))
            .collect()
    }
}
