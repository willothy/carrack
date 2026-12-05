//! A provider's metadata and signing keys, refreshed when they age out or
//! when a token names a key the cached set does not have (key rotation).

use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use tokio::sync::Mutex;

use crate::{OidcError, Result, discovery, discovery::Metadata};

/// How long discovery and keys are trusted before they are fetched again.
const MAX_AGE: Duration = Duration::from_secs(15 * 60);
/// The least time between fetches prompted by unknown key ids, so tokens with
/// made-up key ids cannot make Carrack hammer the provider. A provider's first
/// rotation after discovery refetches at once.
const MIN_REFRESH: Duration = Duration::from_secs(30);

pub struct Provider {
    pub metadata: Metadata,
    discovered_at: Instant,
    keys: Mutex<Keys>,
}

struct Keys {
    set: JwkSet,
    fetched_at: Instant,
    /// When an unknown key id last caused a fetch.
    missed_at: Option<Instant>,
}

impl Provider {
    pub async fn discover(http: &carrack_outbound::Client, issuer: &str) -> Result<Self> {
        let metadata = discovery::fetch(http, issuer).await?;
        let set = fetch_keys(http, &metadata).await?;
        let now = Instant::now();
        Ok(Self { metadata, discovered_at: now, keys: Mutex::new(Keys { set, fetched_at: now, missed_at: None }) })
    }

    pub fn is_fresh(&self) -> bool {
        self.discovered_at.elapsed() < MAX_AGE
    }

    /// The key a token was signed with: by key id, or the only key when the
    /// token names none. Refetches the set once when the key is missing.
    pub async fn key(&self, http: &carrack_outbound::Client, kid: Option<&str>) -> Result<Jwk> {
        let mut keys = self.keys.lock().await;
        if let Some(key) = find(&keys.set, kid) {
            if keys.fetched_at.elapsed() < MAX_AGE {
                return Ok(key);
            }
        } else if keys.missed_at.is_some_and(|at| at.elapsed() < MIN_REFRESH) {
            return Err(OidcError::rejected("the token is signed with a key the issuer does not publish"));
        } else {
            keys.missed_at = Some(Instant::now());
        }
        keys.set = fetch_keys(http, &self.metadata).await?;
        keys.fetched_at = Instant::now();
        find(&keys.set, kid)
            .ok_or_else(|| OidcError::rejected("the token is signed with a key the issuer does not publish"))
    }
}

fn find(set: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
    match kid {
        Some(kid) => set.find(kid).cloned(),
        None => match set.keys.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        },
    }
}

async fn fetch_keys(http: &carrack_outbound::Client, metadata: &Metadata) -> Result<JwkSet> {
    let issuer = &metadata.issuer;
    let response = http
        .get(&metadata.jwks_uri)
        .map_err(|e| OidcError::provider(issuer, e))?
        .send()
        .await
        .map_err(|e| OidcError::provider(issuer, carrack_outbound::describe(e)))?;
    if !response.status().is_success() {
        return Err(OidcError::provider(issuer, format!("the key set returned {}", response.status())));
    }
    let body = response.bytes().await.map_err(|e| OidcError::provider(issuer, e))?;
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|e| OidcError::provider(issuer, e))?;
    // Skip keys this library cannot use (unknown types or algorithms) instead
    // of refusing the whole set.
    let keys = value["keys"].as_array().cloned().unwrap_or_default();
    let keys = keys.into_iter().filter_map(|key| serde_json::from_value::<Jwk>(key).ok()).collect();
    tracing::debug!(issuer, "fetched identity provider keys");
    Ok(JwkSet { keys })
}
