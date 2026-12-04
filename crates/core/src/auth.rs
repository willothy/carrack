//! Credentials and authorization.
//!
//! API tokens (`gty_<id>_<secret>`) are long-lived, org-scoped credentials
//! with fine-grained grants. Only a SHA-256 of the secret is stored. Session
//! tokens (`gts_...`) are short-lived HMAC-signed tokens minted for protocols
//! like the OCI token handshake; they point back at the API token that minted
//! them, so revoking that token revokes every session it issued.

use std::{net::IpAddr, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use rand::{Rng, distr::Alphanumeric};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    audit::{Actor, ActorKind},
    model::{Registry, Visibility},
};

pub const TOKEN_PREFIX: &str = "gty_";
pub const SESSION_PREFIX: &str = "gts_";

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

#[derive(Clone, Debug, Serialize)]
pub struct Token {
    pub id: String,
    /// `None` only for instance tokens, which administer the whole server.
    pub org_id: Option<String>,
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

/// Returns `(id, secret, full token)`.
pub fn generate_token() -> (String, String, String) {
    let id = crate::model::new_id();
    let secret: String = rand::rng().sample_iter(Alphanumeric).take(40).map(char::from).collect();
    let full = format!("{TOKEN_PREFIX}{id}_{secret}");
    (id, secret, full)
}

pub fn parse_token(token: &str) -> Option<(&str, &str)> {
    let (id, secret) = token.strip_prefix(TOKEN_PREFIX)?.split_once('_')?;
    (id.len() == 26 && secret.len() == 40).then_some((id, secret))
}

pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

pub fn secret_matches(secret: &str, stored_hash: &str) -> bool {
    use subtle::ConstantTimeEq;
    hash_secret(secret).as_bytes().ct_eq(stored_hash.as_bytes()).into()
}

#[derive(Clone, Debug)]
pub enum Principal {
    Anonymous,
    Token(Arc<Token>),
}

impl Principal {
    pub fn token(&self) -> Option<&Token> {
        match self {
            Self::Anonymous => None,
            Self::Token(token) => Some(token),
        }
    }

    pub fn is_instance_admin(&self) -> bool {
        self.token().is_some_and(|t| t.instance_admin)
    }

    pub fn is_org_admin(&self, org_id: &str) -> bool {
        self.token().is_some_and(|t| {
            t.instance_admin
                || (t.org_id.as_deref() == Some(org_id) && t.grants.iter().any(Grant::is_org_admin))
        })
    }

    pub fn can(&self, registry: &Registry, package: Option<&str>, action: Action) -> bool {
        if action == Action::Read && registry.visibility == Visibility::Public {
            return true;
        }
        self.token().is_some_and(|t| {
            t.instance_admin
                || (t.org_id.as_deref() == Some(registry.org_id.as_str())
                    && t.grants.iter().any(|g| g.allows(&registry.slug, package, action)))
        })
    }

    pub fn actor(&self) -> Actor {
        match self {
            Self::Anonymous => Actor { kind: ActorKind::Anonymous, id: None, name: None },
            Self::Token(t) => Actor {
                kind: ActorKind::Token,
                id: Some(t.id.clone()),
                name: Some(t.name.clone()),
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionClaims {
    /// The API token this session acts as; `None` for anonymous sessions.
    pub tid: Option<String>,
    pub exp: i64,
}

pub struct SessionSigner {
    key: Vec<u8>,
}

impl SessionSigner {
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac accepts any key length")
    }

    pub fn issue(&self, tid: Option<&str>, ttl: Duration) -> String {
        let claims = SessionClaims {
            tid: tid.map(str::to_owned),
            exp: Utc::now().timestamp() + ttl.as_secs() as i64,
        };
        let payload = B64.encode(serde_json::to_vec(&claims).expect("claims serialize"));
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        let signature = B64.encode(mac.finalize().into_bytes());
        format!("{SESSION_PREFIX}{payload}.{signature}")
    }

    pub fn verify(&self, token: &str) -> Option<SessionClaims> {
        let (payload, signature) = token.strip_prefix(SESSION_PREFIX)?.split_once('.')?;
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        mac.verify_slice(&B64.decode(signature).ok()?).ok()?;
        let claims: SessionClaims = serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
        (claims.exp > Utc::now().timestamp()).then_some(claims)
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
        assert!(parse_token("gty_short_secret").is_none());
    }

    #[test]
    fn sessions() {
        let signer = SessionSigner::new(b"key".to_vec());
        let token = signer.issue(Some("abc"), Duration::from_secs(60));
        assert_eq!(signer.verify(&token).unwrap().tid.as_deref(), Some("abc"));
        assert!(SessionSigner::new(b"other".to_vec()).verify(&token).is_none());
        let tampered = token.replacen("gts_e", "gts_f", 1);
        assert!(signer.verify(&tampered).is_none());
    }
}
