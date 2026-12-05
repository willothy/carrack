//! JWT verification for ID tokens and CI workload tokens.

use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Map, Value};

use crate::{OidcError, Result, keys::Provider};

pub type Claims = Map<String, Value>;

/// Clock skew tolerated on `exp`, `nbf`, and `iat`.
const LEEWAY_SECS: u64 = 60;

/// Asymmetric algorithms only: `none` and HMAC would let anyone who knows
/// the audience forge tokens.
const ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// What a token must say besides its issuer.
pub struct Expected<'a> {
    pub audience: &'a str,
    /// The sign-in's nonce, for ID tokens.
    pub nonce: Option<&'a str>,
}

pub async fn verify(
    http: &carrack_outbound::Client,
    provider: &Provider,
    token: &str,
    expected: &Expected<'_>,
) -> Result<Claims> {
    let header = decode_header(token).map_err(|_| OidcError::rejected("the token is not a well-formed JWT"))?;
    if !ALGORITHMS.contains(&header.alg) {
        return Err(OidcError::rejected(format!("tokens signed with {:?} are not accepted", header.alg)));
    }
    let jwk = provider.key(http, header.kid.as_deref()).await?;
    if jwk.common.key_algorithm.is_some_and(|alg| alg.to_string() != format!("{:?}", header.alg)) {
        return Err(OidcError::rejected("the token's algorithm does not match its signing key"));
    }
    let key = DecodingKey::from_jwk(&jwk).map_err(|_| OidcError::rejected("the signing key is not usable"))?;

    let mut validation = Validation::new(header.alg);
    validation.leeway = LEEWAY_SECS;
    validation.validate_nbf = true;
    validation.set_issuer(&[&provider.metadata.issuer]);
    validation.set_audience(&[expected.audience]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
    let claims = decode::<Claims>(token, &key, &validation).map_err(|e| OidcError::rejected(describe(&e)))?.claims;

    let iat = claims.get("iat").and_then(Value::as_i64).ok_or_else(|| OidcError::rejected("the token has no iat"))?;
    if iat > Utc::now().timestamp() + LEEWAY_SECS as i64 {
        return Err(OidcError::rejected("the token was issued in the future"));
    }
    if let Some(nonce) = expected.nonce {
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err(OidcError::rejected("the token's nonce does not match the sign-in"));
        }
        if claims.get("azp").and_then(Value::as_str).is_some_and(|azp| azp != expected.audience) {
            return Err(OidcError::rejected("the token was issued to a different client"));
        }
    }
    Ok(claims)
}

fn describe(err: &jsonwebtoken::errors::Error) -> String {
    use jsonwebtoken::errors::ErrorKind;
    match err.kind() {
        ErrorKind::InvalidSignature => "the token's signature is invalid".to_owned(),
        ErrorKind::ExpiredSignature => "the token has expired".to_owned(),
        ErrorKind::ImmatureSignature => "the token is not valid yet".to_owned(),
        ErrorKind::InvalidIssuer => "the token is from a different issuer".to_owned(),
        ErrorKind::InvalidAudience => "the token is for a different audience".to_owned(),
        ErrorKind::MissingRequiredClaim(claim) => format!("the token has no {claim}"),
        _ => "the token is invalid".to_owned(),
    }
}
