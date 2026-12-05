//! The key a linked server authenticates to Carrack Cloud with
//! (`private_key_jwt`, RFC 7523): an ES256 key pair made at registration. The
//! cloud keeps only the public key; the private key is stored sealed with the
//! keyring, so no shared secret exists between server and cloud.

use carrack_core::{Error, Result, model::new_id};
use chrono::Utc;
use jsonwebtoken::{
    Algorithm, EncodingKey, Header,
    jwk::{Jwk, ThumbprintHash},
};
use p256::{elliptic_curve::Generate, pkcs8::EncodePrivateKey};
use serde_json::{Value, json};

/// How long an assertion is valid; the cloud accepts at most five minutes.
const ASSERTION_TTL: i64 = 60;

pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

pub struct ClientKey {
    der: Vec<u8>,
    encoding: EncodingKey,
    jwk: Jwk,
    kid: String,
}

impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientKey({})", self.kid)
    }
}

impl ClientKey {
    pub fn generate() -> Result<Self> {
        let secret = p256::SecretKey::generate_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
        let der = secret.to_pkcs8_der().map_err(Error::internal)?.as_bytes().to_vec();
        Self::from_der(der)
    }

    /// The key from its PKCS#8 DER form, as stored.
    pub fn from_der(der: Vec<u8>) -> Result<Self> {
        let encoding = EncodingKey::from_ec_der(&der);
        let mut jwk = Jwk::from_encoding_key(&encoding, Algorithm::ES256).map_err(Error::internal)?;
        let kid = jwk.thumbprint(ThumbprintHash::SHA256).map_err(Error::internal)?;
        jwk.common.key_id = Some(kid.clone());
        Ok(Self { der, encoding, jwk, kid })
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key set the cloud verifies with.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.jwk] })
    }

    /// A single-use assertion that this server is `client_id`, for
    /// `audience` (the token endpoint).
    pub fn assertion(&self, client_id: &str, audience: &str) -> Result<String> {
        let now = Utc::now().timestamp();
        let claims = json!({
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "iat": now,
            "exp": now + ASSERTION_TTL,
            "jti": new_id(),
        });
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, &claims, &self.encoding).map_err(Error::internal)
    }
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{DecodingKey, Validation};

    use super::*;

    #[test]
    fn assertions_verify_with_the_public_key_only() {
        let key = ClientKey::generate().unwrap();
        let again = ClientKey::from_der(key.der().to_vec()).unwrap();
        assert_eq!(key.kid(), again.kid());
        let jwks = key.jwks();
        assert!(jwks["keys"][0].get("d").is_none(), "no private part: {jwks}");
        let assertion = again.assertion("srv_1", "https://cloud/oauth/token").unwrap();
        let jwk: Jwk = serde_json::from_value(jwks["keys"][0].clone()).unwrap();
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_audience(&["https://cloud/oauth/token"]);
        let claims = jsonwebtoken::decode::<Value>(&assertion, &DecodingKey::from_jwk(&jwk).unwrap(), &validation)
            .unwrap()
            .claims;
        assert_eq!((claims["iss"].as_str(), claims["sub"].as_str()), (Some("srv_1"), Some("srv_1")));
        let other = ClientKey::generate().unwrap();
        assert_ne!(other.kid(), key.kid());
    }
}
