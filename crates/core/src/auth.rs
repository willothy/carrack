//! Credentials and authorization.
//!
//! API tokens (`cky_<id>_<secret>`) are long-lived, org-scoped credentials
//! with fine-grained grants. Only a SHA-256 of the secret is stored. A token
//! may be bound to a user, and then it can never do more than that user can
//! do right now. User sessions (`cku_<id>_<secret>`) come from SSO sign-in,
//! live in the same table as tokens, and act with the user's permissions in
//! the org that issued them. Protocol sessions (`cks_...`) are short-lived
//! HMAC-signed tokens minted for handshakes like OCI's; they point back at the
//! credential that minted them, so revoking it revokes every session it issued.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use rand::{Rng, distr::Alphanumeric};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    audit::{Actor, ActorKind},
    identity::{Role, User},
    model::{Registry, Visibility},
};

pub const TOKEN_PREFIX: &str = "cky_";
pub const USER_SESSION_PREFIX: &str = "cku_";
pub const SESSION_PREFIX: &str = "cks_";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Pull packages and read metadata.
    Read,
    /// Publish versions, move tags, yank or deprecate.
    Write,
    /// Delete versions, tags, and packages.
    Delete,
    /// Every action, plus registry settings; on all registries, org administration.
    Admin,
}

/// One permission rule on a token. Patterns are globs where `*` matches any
/// run of characters, so `team-*` covers `team-api` and `team-web/worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    #[serde(default = "any")]
    pub registries: String,
    #[serde(default = "any")]
    pub packages: String,
    pub actions: Vec<Action>,
}

fn any() -> String {
    "*".to_owned()
}

impl Grant {
    /// `package` is `None` for registry-level operations. Reading a registry
    /// (listing it) needs any read grant on it; the listing is then filtered per
    /// package. Other registry-level actions need a grant over every package.
    pub fn allows(&self, registry: &str, package: Option<&str>, action: Action) -> bool {
        let action_ok = self.actions.contains(&action) || self.actions.contains(&Action::Admin);
        let package_ok = match package {
            Some(package) => glob_match(&self.packages, package),
            None => action == Action::Read || self.packages == "*",
        };
        action_ok && package_ok && glob_match(&self.registries, registry)
    }

    pub fn is_org_admin(&self) -> bool {
        self.registries == "*" && self.packages == "*" && self.actions.contains(&Action::Admin)
    }
}

pub fn glob_match(pattern: &str, value: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    /// An API token (`cky_`), acting with its grants.
    #[default]
    Api,
    /// A user's sign-in session (`cku_`), acting with the user's permissions.
    Session,
    /// A short-lived API token minted by trusted publishing.
    Exchange,
    /// The one-time token that creates a new server's first administrator
    /// token. It is never a credential itself.
    Setup,
    /// An org's SCIM bearer token. It authenticates only the org's SCIM
    /// endpoint and is never a credential anywhere else.
    Scim,
}

impl TokenKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Session => "session",
            Self::Exchange => "exchange",
            Self::Setup => "setup",
            Self::Scim => "scim",
        }
    }
}

impl std::str::FromStr for TokenKind {
    type Err = crate::Error;

    fn from_str(s: &str) -> crate::Result<Self> {
        match s {
            "api" => Ok(Self::Api),
            "session" => Ok(Self::Session),
            "exchange" => Ok(Self::Exchange),
            "setup" => Ok(Self::Setup),
            "scim" => Ok(Self::Scim),
            other => Err(crate::Error::invalid(format!("unknown token kind {other:?}"))),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Token {
    pub id: String,
    pub kind: TokenKind,
    /// `None` only for instance tokens, which administer the whole server.
    pub org_id: Option<String>,
    /// The user this token is bound to; it never does more than they can.
    pub user_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub grants: Vec<Grant>,
    pub instance_admin: bool,
    pub allowed_cidrs: Vec<IpNet>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Token {
    pub fn is_usable(&self, now: DateTime<Utc>, ip: Option<IpAddr>) -> bool {
        self.revoked_at.is_none()
            && self.expires_at.is_none_or(|at| at > now)
            && (self.allowed_cidrs.is_empty()
                || ip.is_some_and(|ip| self.allowed_cidrs.iter().any(|net| net.contains(&ip))))
    }
}

/// Returns `(id, secret, full token)` for an API token.
pub fn generate_token() -> (String, String, String) {
    generate(TOKEN_PREFIX)
}

/// Returns `(id, secret, full session)` for a user session.
pub fn generate_user_session() -> (String, String, String) {
    generate(USER_SESSION_PREFIX)
}

fn generate(prefix: &str) -> (String, String, String) {
    let id = crate::model::new_id();
    let secret: String = rand::rng().sample_iter(Alphanumeric).take(40).map(char::from).collect();
    let full = format!("{prefix}{id}_{secret}");
    (id, secret, full)
}

pub fn parse_token(token: &str) -> Option<(&str, &str)> {
    split_credential(token.strip_prefix(TOKEN_PREFIX)?)
}

pub fn parse_user_session(session: &str) -> Option<(&str, &str)> {
    split_credential(session.strip_prefix(USER_SESSION_PREFIX)?)
}

fn split_credential(rest: &str) -> Option<(&str, &str)> {
    let (id, secret) = rest.split_once('_')?;
    (id.len() == 26 && secret.len() == 40).then_some((id, secret))
}

pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

pub fn secret_matches(secret: &str, stored_hash: &str) -> bool {
    use subtle::ConstantTimeEq;
    hash_secret(secret).as_bytes().ct_eq(stored_hash.as_bytes()).into()
}

/// What the owner of a session or user-bound token may do in the
/// credential's org, loaded fresh for every request.
#[derive(Clone, Debug)]
pub struct UserAccess {
    pub user: User,
    /// `None` once the user has left the org.
    pub role: Option<Role>,
    /// The grants of the user's teams in the org.
    pub grants: Vec<Grant>,
}

impl UserAccess {
    pub fn allows(&self, registry: &str, package: Option<&str>, action: Action) -> bool {
        match self.role {
            Some(Role::Admin) => true,
            Some(Role::Member) => self.grants.iter().any(|g| g.allows(registry, package, action)),
            None => false,
        }
    }
}

/// An authenticated token or session, with its owner's access when it has one.
#[derive(Clone, Debug)]
pub struct Credential {
    pub token: Token,
    /// For a server-wide session, the user with no role of its own: see
    /// `orgs`.
    pub user: Option<UserAccess>,
    /// A server-wide session's access in each org its user belongs to, by
    /// org id, loaded fresh for every request. Empty for other credentials.
    pub orgs: HashMap<String, UserAccess>,
}

impl Credential {
    /// The credential's own limits. Sessions carry no grants: they are
    /// limited only by their user.
    fn token_allows(&self, check: impl Fn(&Grant) -> bool) -> bool {
        match self.token.kind {
            TokenKind::Session => true,
            TokenKind::Api | TokenKind::Exchange => self.token.grants.iter().any(check),
            TokenKind::Setup | TokenKind::Scim => false,
        }
    }

    /// The owner's limits in the org. A credential that should have an owner
    /// but has none loaded is refused rather than treated as unbound.
    fn owner_allows(&self, org_id: &str, check: impl Fn(&UserAccess) -> bool) -> bool {
        if self.is_server_wide() {
            return self.orgs.get(org_id).is_some_and(check);
        }
        match &self.user {
            Some(user) => check(user),
            None => self.token.kind != TokenKind::Session && self.token.user_id.is_none(),
        }
    }

    fn in_org(&self, org_id: &str) -> bool {
        self.token.org_id.as_deref() == Some(org_id) || (self.is_server_wide() && self.orgs.contains_key(org_id))
    }

    /// A session with no org: signed in through Carrack Cloud, it acts in
    /// every org its user belongs to.
    pub fn is_server_wide(&self) -> bool {
        self.token.kind == TokenKind::Session && self.token.org_id.is_none() && !self.token.instance_admin
    }
}

#[derive(Clone, Debug)]
pub enum Principal {
    Anonymous,
    /// An API token or a user session.
    Token(Arc<Credential>),
}

impl Principal {
    pub fn credential(&self) -> Option<&Credential> {
        match self {
            Self::Anonymous => None,
            Self::Token(credential) => Some(credential),
        }
    }

    pub fn token(&self) -> Option<&Token> {
        self.credential().map(|c| &c.token)
    }

    /// The user behind a session or user-bound token.
    pub fn user(&self) -> Option<&User> {
        self.credential().and_then(|c| c.user.as_ref()).map(|u| &u.user)
    }

    pub fn is_instance_admin(&self) -> bool {
        self.token().is_some_and(|t| t.instance_admin)
    }

    /// Whether the caller belongs to the org at all: an org token, or a user
    /// credential whose owner is still a member.
    pub fn is_member(&self, org_id: &str) -> bool {
        self.credential().is_some_and(|c| {
            c.token.instance_admin || (c.in_org(org_id) && c.owner_allows(org_id, |u| u.role.is_some()))
        })
    }

    pub fn is_org_admin(&self, org_id: &str) -> bool {
        self.credential().is_some_and(|c| {
            c.token.instance_admin
                || (c.in_org(org_id)
                    && c.token_allows(Grant::is_org_admin)
                    && c.owner_allows(org_id, |u| u.role == Some(Role::Admin)))
        })
    }

    pub fn can(&self, registry: &Registry, package: Option<&str>, action: Action) -> bool {
        if action == Action::Read && registry.visibility == Visibility::Public {
            return true;
        }
        self.credential().is_some_and(|c| {
            c.token.instance_admin
                || (c.in_org(&registry.org_id)
                    && c.token_allows(|g| g.allows(&registry.slug, package, action))
                    && c.owner_allows(&registry.org_id, |u| u.allows(&registry.slug, package, action)))
        })
    }

    /// Whether `can` holds for every package of `registry` at once: what a
    /// listing the server cannot filter per package needs, such as a
    /// pull-through cache passing on its upstream's index.
    pub fn can_every_package(&self, registry: &Registry, action: Action) -> bool {
        if action == Action::Read && registry.visibility == Visibility::Public {
            return true;
        }
        let every = |g: &Grant| g.packages == "*" && g.allows(&registry.slug, None, action);
        self.credential().is_some_and(|c| {
            c.token.instance_admin
                || (c.in_org(&registry.org_id)
                    && c.token_allows(every)
                    && c.owner_allows(&registry.org_id, |u| match u.role {
                        Some(Role::Admin) => true,
                        Some(Role::Member) => u.grants.iter().any(every),
                        None => false,
                    }))
        })
    }

    /// Who audit events name: the user when there is one, with the
    /// credential they used, else the token.
    pub fn actor(&self) -> Actor {
        match self.credential() {
            None => Actor { kind: ActorKind::Anonymous, id: None, name: None, token: None },
            Some(Credential { token, user: Some(access), .. }) => {
                Actor { token: Some(token.id.clone()), ..Actor::user(&access.user) }
            }
            Some(Credential { token, user: None, .. }) => Actor {
                kind: ActorKind::Token,
                id: Some(token.id.clone()),
                name: Some(token.name.clone()),
                token: None,
            },
        }
    }
}

/// A key that signs protocol sessions. The newest signs; a replaced key
/// verifies until `verify_until`, when every session it signed has expired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionKey {
    pub id: String,
    pub secret: Vec<u8>,
    pub created_at: DateTime<Utc>,
    /// Set when a newer key replaces it.
    pub verify_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionClaims {
    /// The API token this session acts as; `None` for anonymous sessions.
    pub tid: Option<String>,
    pub exp: i64,
    /// The key that signed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// The longest a protocol session may live; a replaced key verifies for
/// this long (plus the time replicas take to see the new key).
pub const MAX_SESSION_TTL: Duration = Duration::from_secs(3600);

/// Why a session did not verify.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionError {
    Invalid,
    /// Signed with a key this signer does not have (yet): another replica
    /// may have just rotated.
    UnknownKey,
}

/// Signs and verifies protocol sessions with the session keyring.
pub struct SessionSigner {
    keys: std::sync::RwLock<Vec<SessionKey>>,
}

impl SessionSigner {
    /// One key that never rotates.
    pub fn new(key: Vec<u8>) -> Self {
        let key = SessionKey { id: "static".to_owned(), secret: key, created_at: Utc::now(), verify_until: None };
        Self::from_keys(vec![key])
    }

    pub fn from_keys(keys: Vec<SessionKey>) -> Self {
        let signer = Self { keys: std::sync::RwLock::default() };
        signer.replace(keys);
        signer
    }

    /// Replaces the keyring with what the metadata store holds.
    pub fn replace(&self, mut keys: Vec<SessionKey>) {
        // The signing key first: the newest that nothing has replaced.
        keys.sort_by_key(|k| (k.verify_until.is_some(), std::cmp::Reverse(k.created_at)));
        *self.keys.write().expect("session keys lock poisoned") = keys;
    }

    /// The id of the key that signs.
    pub fn signing_key(&self) -> Option<String> {
        self.keys.read().expect("session keys lock poisoned").first().map(|k| k.id.clone())
    }

    fn mac(secret: &[u8]) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length")
    }

    /// Signs a session for `ttl`, at most [`MAX_SESSION_TTL`].
    pub fn issue(&self, tid: Option<&str>, ttl: Duration) -> String {
        let keys = self.keys.read().expect("session keys lock poisoned");
        let key = keys.first().expect("a session signing key");
        let claims = SessionClaims {
            tid: tid.map(str::to_owned),
            exp: Utc::now().timestamp() + ttl.min(MAX_SESSION_TTL).as_secs() as i64,
            kid: Some(key.id.clone()),
        };
        let payload = B64.encode(serde_json::to_vec(&claims).expect("claims serialize"));
        let mut mac = Self::mac(&key.secret);
        mac.update(payload.as_bytes());
        let signature = B64.encode(mac.finalize().into_bytes());
        format!("{SESSION_PREFIX}{payload}.{signature}")
    }

    pub fn verify(&self, token: &str) -> Option<SessionClaims> {
        self.check(token).ok()
    }

    /// Verifies a session: its key must be in the keyring and not past its
    /// `verify_until`, and the session not expired.
    pub fn check(&self, token: &str) -> std::result::Result<SessionClaims, SessionError> {
        let (payload, signature) =
            token.strip_prefix(SESSION_PREFIX).and_then(|t| t.split_once('.')).ok_or(SessionError::Invalid)?;
        let claims: SessionClaims = B64
            .decode(payload)
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .ok_or(SessionError::Invalid)?;
        let kid = claims.kid.as_deref().ok_or(SessionError::Invalid)?;
        let now = Utc::now();
        {
            let keys = self.keys.read().expect("session keys lock poisoned");
            let key = keys.iter().find(|k| k.id == kid).ok_or(SessionError::UnknownKey)?;
            if key.verify_until.is_some_and(|until| until <= now) {
                return Err(SessionError::Invalid);
            }
            let mut mac = Self::mac(&key.secret);
            mac.update(payload.as_bytes());
            mac.verify_slice(&B64.decode(signature).map_err(|_| SessionError::Invalid)?)
                .map_err(|_| SessionError::Invalid)?;
        }
        if claims.exp <= now.timestamp() {
            return Err(SessionError::Invalid);
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "anything/at/all"));
        assert!(glob_match("team-*", "team-api"));
        assert!(glob_match("team-*", "team-web/worker"));
        assert!(!glob_match("team-*", "other"));
        assert!(glob_match("*-prod", "api-prod"));
        assert!(!glob_match("*-prod", "api-prod-old"));
        assert!(glob_match("a*b*c", "a123b456c"));
        assert!(!glob_match("a*b*c", "a123c456b"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exactly"));
        assert!(!glob_match("ab*ba", "aba"));
    }

    #[test]
    fn grants() {
        let grant = Grant {
            registries: "containers".into(),
            packages: "team-*".into(),
            actions: vec![Action::Read, Action::Write],
        };
        assert!(grant.allows("containers", Some("team-api"), Action::Write));
        assert!(!grant.allows("containers", Some("other"), Action::Read));
        assert!(!grant.allows("containers", Some("team-api"), Action::Delete));
        assert!(!grant.allows("npm", Some("team-api"), Action::Read));
        assert!(grant.allows("containers", None, Action::Read));
        assert!(!grant.allows("containers", None, Action::Write));
    }

    #[test]
    fn tokens_round_trip() {
        let (id, secret, full) = generate_token();
        assert_eq!(parse_token(&full), Some((id.as_str(), secret.as_str())));
        assert!(secret_matches(&secret, &hash_secret(&secret)));
        assert!(!secret_matches("nope", &hash_secret(&secret)));
        assert!(parse_token("cky_short_secret").is_none());
    }

    #[test]
    fn sessions() {
        let signer = SessionSigner::new(b"key".to_vec());
        let token = signer.issue(Some("abc"), Duration::from_secs(60));
        assert_eq!(signer.verify(&token).unwrap().tid.as_deref(), Some("abc"));
        assert!(SessionSigner::new(b"other".to_vec()).verify(&token).is_none());
        let tampered = token.replacen("cks_e", "cks_f", 1);
        assert!(signer.verify(&tampered).is_none());
    }

    fn credential(kind: TokenKind, grants: Vec<Grant>, user: Option<UserAccess>) -> Principal {
        let token = Token {
            id: "t".into(),
            kind,
            org_id: Some("org".into()),
            user_id: user.as_ref().map(|u| u.user.id.clone()),
            name: "t".into(),
            description: None,
            grants,
            instance_admin: false,
            allowed_cidrs: Vec::new(),
            expires_at: None,
            created_at: Utc::now(),
            created_by: None,
            last_used_at: None,
            revoked_at: None,
        };
        Principal::Token(Arc::new(Credential { token, user, orgs: HashMap::new() }))
    }

    fn access(role: Option<Role>, grants: Vec<Grant>) -> UserAccess {
        let user = User {
            id: "u".into(),
            email: "u@x".into(),
            name: None,
            created_at: Utc::now(),
            last_login_at: None,
            suspended_at: None,
        };
        UserAccess { user, role, grants }
    }

    #[test]
    fn user_credentials_never_exceed_their_owner() {
        let registry = Registry {
            id: "r".into(),
            org_id: "org".into(),
            slug: "containers".into(),
            format: crate::model::RegistryFormat::Oci,
            visibility: Visibility::Private,
            description: None,
            created_at: Utc::now(),
            upstream: None,
        };
        let all = Grant { registries: "*".into(), packages: "*".into(), actions: vec![Action::Admin] };
        let read = Grant { registries: "containers".into(), packages: "*".into(), actions: vec![Action::Read] };
        let write = Grant { registries: "containers".into(), packages: "api".into(), actions: vec![Action::Write] };

        let session = credential(TokenKind::Session, vec![], Some(access(Some(Role::Member), vec![write.clone()])));
        assert!(session.can(&registry, Some("api"), Action::Write));
        assert!(!session.can(&registry, Some("web"), Action::Write));
        assert!(session.is_member("org") && !session.is_org_admin("org"));

        let admin = credential(TokenKind::Session, vec![], Some(access(Some(Role::Admin), vec![])));
        assert!(admin.can(&registry, Some("web"), Action::Delete) && admin.is_org_admin("org"));
        assert!(!admin.is_org_admin("other") && !admin.is_member("other"));

        let bound = credential(TokenKind::Api, vec![all.clone()], Some(access(Some(Role::Member), vec![read.clone()])));
        assert!(bound.can(&registry, Some("api"), Action::Read));
        assert!(!bound.can(&registry, Some("api"), Action::Write));
        assert!(!bound.is_org_admin("org"));

        let narrow = credential(TokenKind::Api, vec![read], Some(access(Some(Role::Admin), vec![])));
        assert!(!narrow.can(&registry, Some("api"), Action::Write));

        let departed = credential(TokenKind::Api, vec![all.clone()], Some(access(None, vec![write])));
        assert!(!departed.can(&registry, Some("api"), Action::Read));
        assert!(!departed.is_member("org"));

        let orphaned = credential(TokenKind::Session, vec![], None);
        assert!(!orphaned.can(&registry, Some("api"), Action::Read) && !orphaned.is_member("org"));

        let unbound = credential(TokenKind::Api, vec![all], None);
        assert!(unbound.is_org_admin("org"));
        assert_eq!(unbound.actor().kind, ActorKind::Token);
        assert_eq!(admin.actor().kind, ActorKind::User);
        assert_eq!(admin.actor().token.as_deref(), Some("t"));
    }

    #[test]
    fn every_package_needs_grants_over_all_packages() {
        let mut registry = Registry {
            id: "r".into(),
            org_id: "org".into(),
            slug: "rocks".into(),
            format: crate::model::RegistryFormat::LuaRocks,
            visibility: Visibility::Private,
            description: None,
            created_at: Utc::now(),
            upstream: None,
        };
        let read = |packages: &str| Grant {
            registries: "rocks".into(),
            packages: packages.into(),
            actions: vec![Action::Read],
        };
        let every = credential(TokenKind::Api, vec![read("*")], None);
        assert!(every.can_every_package(&registry, Action::Read));
        assert!(!every.can_every_package(&registry, Action::Write));
        let some = credential(TokenKind::Api, vec![read("team-*")], None);
        assert!(some.can(&registry, None, Action::Read) && some.can(&registry, Some("team-a"), Action::Read));
        assert!(!some.can_every_package(&registry, Action::Read));
        let member = credential(TokenKind::Session, vec![], Some(access(Some(Role::Member), vec![read("team-*")])));
        assert!(!member.can_every_package(&registry, Action::Read));
        let admin = credential(TokenKind::Session, vec![], Some(access(Some(Role::Admin), vec![])));
        assert!(admin.can_every_package(&registry, Action::Delete));
        registry.visibility = Visibility::Public;
        assert!(
            some.can_every_package(&registry, Action::Read)
                && Principal::Anonymous.can_every_package(&registry, Action::Read)
        );
    }

    #[test]
    fn server_wide_sessions_act_in_each_membership() {
        let registry = |org: &str| Registry {
            id: "r".into(),
            org_id: org.into(),
            slug: "containers".into(),
            format: crate::model::RegistryFormat::Oci,
            visibility: Visibility::Private,
            description: None,
            created_at: Utc::now(),
            upstream: None,
        };
        let read = Grant { registries: "containers".into(), packages: "*".into(), actions: vec![Action::Read] };
        let Principal::Token(base) = credential(TokenKind::Session, vec![], Some(access(None, vec![]))) else {
            unreachable!()
        };
        let mut credential = (*base).clone();
        credential.token.org_id = None;
        credential.orgs.insert("a".into(), access(Some(Role::Admin), vec![]));
        credential.orgs.insert("b".into(), access(Some(Role::Member), vec![read]));
        let session = Principal::Token(Arc::new(credential));
        assert!(session.is_org_admin("a") && session.can(&registry("a"), Some("api"), Action::Delete));
        assert!(session.is_member("b") && !session.is_org_admin("b"));
        assert!(session.can(&registry("b"), Some("api"), Action::Read));
        assert!(!session.can(&registry("b"), Some("api"), Action::Write));
        assert!(!session.is_member("c") && !session.can(&registry("c"), Some("api"), Action::Read));
        assert!(!session.is_instance_admin());
    }
}
