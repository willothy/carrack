//! People and where their permissions come from: users who sign in through an
//! org's OIDC provider, their org roles and teams, and the org's SSO and
//! trusted publishing configuration.

use std::{collections::BTreeMap, fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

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

/// The seed of the generated avatar of someone who signs in through Carrack
/// Cloud: a digest of their cloud subject (the cloud's id for them), so the
/// cloud and every server linked to it draw the same face, and the subject
/// itself is not shown. Anyone else's seed is their user id on the server.
pub fn avatar_seed(cloud_subject: &str) -> String {
    use sha2::Digest;
    // The label is historical (from before the rename to Carrack): changing it would change every
    // existing avatar, so it must not change.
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

/// An org's SAML identity provider. An org has one SSO connection: this or
/// an OIDC [`SsoConnection`].
#[derive(Clone, Debug)]
pub struct SamlConnection {
    pub org_id: String,
    /// The IdP's entity id: the issuer its assertions must name.
    pub idp_entity_id: String,
    /// Where the browser goes to sign in (HTTP-Redirect binding).
    pub sso_url: String,
    /// The IdP's signing certificates, base64 DER. Several during a key
    /// rollover; a response signed by any of them verifies.
    pub certificates: Vec<String>,
    /// Where the metadata was fetched from; `None` when uploaded.
    pub metadata_url: Option<String>,
    /// The attribute holding the email; `None` reads the NameID.
    pub email_attribute: Option<String>,
    pub name_attribute: Option<String>,
    /// The attribute listing groups, for teams that follow IdP groups.
    pub groups_attribute: Option<String>,
    pub allowed_domains: Vec<String>,
    pub default_role: Role,
    /// Whether responses the IdP sends unasked (IdP-initiated sign-in) are
    /// accepted. They cannot be tied to a sign-in the browser started, so
    /// they are off unless an administrator opts in.
    pub idp_initiated: bool,
    /// Where an IdP-initiated sign-in takes the browser: a dashboard
    /// callback on an allowed origin.
    pub idp_initiated_redirect_uri: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// An email domain an org proved it controls with a DNS TXT record, which
/// SSO enforcement applies to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedDomain {
    pub org_id: String,
    /// Lowercased.
    pub domain: String,
    /// The value the TXT record must carry.
    pub token: String,
    /// `None` until the record was seen.
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Whether people with an email at one of the org's verified domains must
/// sign in through its SSO (its own connection, or their company's SSO at
/// Carrack Cloud in cloud mode).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SsoPolicy {
    pub org_id: String,
    pub enforced: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<String>,
}

/// How a session was signed in, which SSO enforcement checks on every
/// request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// `oidc` or `saml` (an org's connection), or `cloud`.
    pub method: String,
    /// The org connection that issued it: the OIDC issuer or the SAML IdP's
    /// entity id. `None` for cloud sign-ins.
    pub connection: Option<String>,
    /// For cloud sign-ins: the user's email domain when they signed in
    /// through the SSO of the company at Carrack Cloud that verified it.
    #[serde(default)]
    pub sso_domains: Vec<String>,
    /// For cloud sign-ins: how the person signed in to the cloud, from the ID
    /// token's `amr`: `github`, `google`, `email`, or `sso` (company SSO),
    /// then `mfa` once they passed a second factor. Org sign-in rules check it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// For cloud sign-ins: the cloud session that signed in (the ID token's
    /// `sid`). While it is set, the session here lasts only as long as that
    /// one does (see [`crate::security::CloudSessions`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_session: Option<String>,
}

/// A sign-in waiting for the IdP's callback. `id` is a hash of the `state`
/// parameter sent to the IdP.
#[derive(Clone, Debug)]
pub struct SsoState {
    pub id: String,
    /// The org whose SSO connection runs the sign-in; `None` for a sign-in
    /// through Carrack Cloud, which yields a session in every membership.
    pub org_id: Option<String>,
    pub nonce: String,
    /// The PKCE verifier toward the IdP.
    pub idp_verifier: String,
    /// Where the dashboard wants the result, with its own `state`.
    pub redirect_uri: String,
    pub client_state: String,
    /// The dashboard's PKCE challenge, checked when it redeems the code.
    pub code_challenge: String,
    /// A connection test: the result goes back to the dashboard and nobody
    /// is signed in.
    pub test: bool,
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
    /// Empty for an IdP-initiated sign-in, which no dashboard started.
    pub code_challenge: String,
    /// How the user signed in, recorded on the session.
    pub sign_in: Option<SignIn>,
    pub expires_at: DateTime<Utc>,
}

/// Which CI workloads may exchange their OIDC token for a short-lived Carrack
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

/// This server's registration with Carrack Cloud. `client_secret` is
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

/// Normalizes an email address the way every sign-in and every domain match
/// (verified domains, SSO enforcement, allowed and auto-join domains) must
/// agree on, refusing addresses that would read as one thing and match as
/// another: NFKC (so fullwidth letters become ASCII), refused invisible
/// (Unicode format), control and space characters, a trailing dot on the
/// domain dropped, a domain label mixing ASCII letters with letters of
/// another script refused (`аcme.test` with a Cyrillic `а`), and the domain
/// lowercased into its IDNA ASCII (`xn--`) form. The local part is
/// lowercased.
pub fn normalize_email(email: &str) -> Result<String, String> {
    let email: String = email.trim().nfkc().collect();
    if email.chars().any(|c| c.is_control() || c.is_whitespace() || is_format(c)) {
        return Err("the email address contains invisible or control characters".into());
    }
    let (local, domain) = email
        .rsplit_once('@')
        .filter(|(local, domain)| !local.is_empty() && !domain.is_empty())
        .ok_or_else(|| format!("{email:?} is not an email address"))?;
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.split('.').any(|label| !label.is_ascii() && label.chars().any(|c| c.is_ascii_alphabetic())) {
        return Err(format!("the email domain {domain} mixes scripts"));
    }
    match url::Host::parse(domain) {
        Ok(url::Host::Domain(ascii)) if ascii.contains('.') && !ascii.split('.').any(str::is_empty) => {
            Ok(format!("{}@{ascii}", local.to_lowercase()))
        }
        _ => Err(format!("{domain:?} is not an email domain")),
    }
}

/// Unicode's format characters (category Cf): invisible, and able to make
/// two addresses that look the same differ.
fn is_format(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001
        | 0xE0020..=0xE007F)
}

#[cfg(test)]
mod email_tests {
    use super::normalize_email;

    #[test]
    fn addresses_normalize_to_one_form() {
        for (given, normal) in [
            ("Ada@Acme.Test", "ada@acme.test"),
            ("ada@acme.test.", "ada@acme.test"),
            ("ada@\u{ff41}cme.test", "ada@acme.test"),
            (" ada@acme.test ", "ada@acme.test"),
            ("ada@пример.рф", "ada@xn--e1afmkfd.xn--p1ai"),
        ] {
            assert_eq!(normalize_email(given).as_deref(), Ok(normal), "{given:?}");
        }
    }

    #[test]
    fn look_alikes_and_invisible_characters_are_refused() {
        for given in [
            "ada@acme.test\u{200b}",
            "ADA@ACME.TEST\u{2060}",
            "ada@\u{430}cme.test",
            "a\u{200d}da@acme.test",
            "ada@acme..test",
            "ada@acme",
            "ada@127.0.0.1",
            "@acme.test",
            "ada@",
            "ada at acme.test",
        ] {
            assert!(normalize_email(given).is_err(), "{given:?} -> {:?}", normalize_email(given));
        }
    }
}
