//! OpenID Connect for Carrack: discovering providers, caching their signing
//! keys through rotation, verifying ID tokens and CI workload tokens, and the
//! authorization code flow with PKCE.
//!
//! Tokens are only ever accepted after their signature, issuer, audience, and
//! lifetime check out. Errors describe why a token was refused without
//! repeating it.

mod code;
mod discovery;
mod error;
mod keys;
mod verify;

use std::{collections::HashMap, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use carrack_outbound::Policy;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use self::keys::Provider;
pub use self::{
    code::{AuthorizationRequest, ClientAuth},
    discovery::Metadata,
    error::{OidcError, Result},
    verify::{Claims, Expected},
};

/// Discovers providers and verifies their tokens, caching each issuer's
/// metadata and signing keys.
pub struct Oidc {
    http: carrack_outbound::Client,
    providers: Mutex<HashMap<String, Arc<Provider>>>,
}

impl Oidc {
    /// Reaches providers only at addresses `outbound` permits, without
    /// following redirects.
    pub fn new(outbound: &Policy) -> Self {
        let http = outbound.client(reqwest::Client::builder().timeout(Duration::from_secs(10)), false);
        Self { http, providers: Mutex::default() }
    }

    async fn provider(&self, issuer: &str) -> Result<Arc<Provider>> {
        let mut providers = self.providers.lock().await;
        if let Some(provider) = providers.get(issuer).filter(|p| p.is_fresh()) {
            return Ok(provider.clone());
        }
        let provider = Arc::new(Provider::discover(&self.http, issuer).await?);
        providers.insert(issuer.to_owned(), provider.clone());
        Ok(provider)
    }

    /// The issuer's discovery document.
    pub async fn metadata(&self, issuer: &str) -> Result<Metadata> {
        Ok(self.provider(issuer).await?.metadata.clone())
    }

    /// Verifies a JWT from `issuer` and returns its claims.
    pub async fn verify(&self, issuer: &str, token: &str, expected: &Expected<'_>) -> Result<Claims> {
        let provider = self.provider(issuer).await?;
        verify::verify(&self.http, &provider, token, expected).await
    }
}

/// A random URL-safe string with 256 bits of entropy, for states, nonces,
/// PKCE verifiers, and one-time codes.
pub fn random_secret() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

/// The S256 PKCE challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}
