//! Bearer credentials the cloud issues: `<prefix><id>_<secret>`, of which
//! only a SHA-256 of the secret is stored.

use carrack_core::{
    auth::{hash_secret, secret_matches},
    model::new_id,
};
use rand::{Rng, distr::Alphanumeric};

/// Browser sessions on the cloud's pages (the `carrack_cloud` cookie).
pub const SESSION_PREFIX: &str = "ccs_";
/// Cloud API tokens.
pub const TOKEN_PREFIX: &str = "ckc_";
/// Tenant registration tokens.
pub const REGISTRATION_PREFIX: &str = "ckr_";

pub struct Issued {
    pub id: String,
    pub secret_hash: String,
    /// The whole credential, shown once.
    pub value: String,
}

pub fn issue(prefix: &str) -> Issued {
    let id = new_id();
    let secret: String = rand::rng().sample_iter(Alphanumeric).take(40).map(char::from).collect();
    Issued { value: format!("{prefix}{id}_{secret}"), secret_hash: hash_secret(&secret), id }
}

/// Splits a credential into its id and secret.
pub fn parse<'a>(prefix: &str, value: &'a str) -> Option<(&'a str, &'a str)> {
    let (id, secret) = value.strip_prefix(prefix)?.split_once('_')?;
    (id.len() == 26 && secret.len() == 40).then_some((id, secret))
}

pub fn matches(secret: &str, stored_hash: &str) -> bool {
    secret_matches(secret, stored_hash)
}
