//! `GET /auth/callback`: the IdP sends the browser back here. Gantry redeems
//! the IdP's code, verifies the ID token, provisions the user, and hands the
//! dashboard a one-time code of its own.

use axum::{
    extract::{Query, State},
    response::Response,
};
use chrono::{Duration, Utc};
use gantry_core::{
    Ctx, Error,
    auth::hash_secret,
    identity::{SsoCode, SsoState, User},
};
use gantry_oidc::{Claims, Expected, random_secret};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use super::{Client, back_to, callback_url, provision::Profile};
use crate::api::{ApiState, error::ApiError};

/// How long the dashboard has to redeem its code.
const CODE_TTL: Duration = Duration::seconds(60);

#[derive(Deserialize)]
pub struct CallbackParams {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

/// Why a sign-in failed, as an OAuth error code and a description for the
/// dashboard.
struct Failure {
    code: &'static str,
    description: String,
}

impl Failure {
    fn denied(description: impl ToString) -> Self {
        Self { code: "access_denied", description: description.to_string() }
    }
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        tracing::error!(error = %err, "SSO sign-in failed");
        Self { code: "server_error", description: "the sign-in could not be completed".to_owned() }
    }
}

pub async fn callback(
    State(state): State<ApiState>,
    Client(ctx): Client,
    Query(params): Query<CallbackParams>,
) -> Result<Response, ApiError> {
    let pending = match &params.state {
        Some(idp_state) => state.gantry.meta.take_sso_state(&hash_secret(idp_state)).await?,
        None => None,
    };
    let pending = pending.ok_or_else(|| Error::invalid("this sign-in is unknown or expired; start it again"))?;
    let redirect_uri = Url::parse(&pending.redirect_uri).map_err(Error::internal)?;
    Ok(match sign_in(&state, &ctx, &pending, params).await {
        Ok(code) => back_to(&redirect_uri, &[("code", &code), ("state", &pending.client_state)]),
        Err(failure) => {
            tracing::warn!(org = pending.org_id, reason = failure.description, "SSO sign-in refused");
            let error = [("error", failure.code), ("error_description", &failure.description)];
            back_to(&redirect_uri, &[error[0], error[1], ("state", &pending.client_state)])
        }
    })
}

/// Returns the one-time code for the dashboard.
async fn sign_in(state: &ApiState, ctx: &Ctx, pending: &SsoState, params: CallbackParams) -> Result<String, Failure> {
    if let Some(error) = params.error {
        let error: String = error.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect();
        return Err(Failure::denied(format!("the identity provider refused the sign-in ({error})")));
    }
    let code = params.code.ok_or_else(|| Failure::denied("the identity provider returned no code"))?;
    let user = match &pending.org_id {
        Some(org_id) => org_sign_in(state, ctx, pending, org_id, &code).await?,
        None => cloud_sign_in(state, ctx, pending, &code).await?,
    };
    let code = random_secret();
    let grant = SsoCode {
        id: hash_secret(&code),
        org_id: pending.org_id.clone(),
        user_id: user.id,
        code_challenge: pending.code_challenge.clone(),
        expires_at: Utc::now() + CODE_TTL,
    };
    state.gantry.meta.create_sso_code(&grant).await?;
    Ok(code)
}

/// A sign-in through the org's own SSO connection.
async fn org_sign_in(
    state: &ApiState,
    ctx: &Ctx,
    pending: &SsoState,
    org_id: &str,
    code: &str,
) -> Result<User, Failure> {
    let meta = &state.gantry.meta;
    let org = meta.org_by_id(org_id).await?.ok_or_else(|| Error::not_found("org"))?;
    let connection = meta
        .sso_connection(&org.id)
        .await?
        .ok_or_else(|| Failure { code: "sso_not_configured", description: "this org has no SSO connection".into() })?;
    let key =
        state.settings.encryption_key.as_ref().ok_or_else(|| Error::internal("GANTRY_ENCRYPTION_KEY is not set"))?;
    let secret = String::from_utf8(key.decrypt(&org.id, &connection.client_secret)?).map_err(Error::internal)?;

    let client = (connection.client_id.as_str(), secret.as_str());
    let id_token = state
        .oidc
        .exchange_code(&connection.issuer, client, code, &callback_url(&state.gantry), &pending.idp_verifier)
        .await
        .map_err(Failure::denied)?;
    let expected = Expected { audience: &connection.client_id, nonce: Some(&pending.nonce) };
    let claims = state.oidc.verify(&connection.issuer, &id_token, &expected).await.map_err(Failure::denied)?;
    let profile = profile(&claims, connection.groups_claim.as_deref())?;
    let domain = profile.email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
    if !connection.allowed_domains.is_empty() && !connection.allowed_domains.iter().any(|d| d == domain) {
        let now = Utc::now();
        let invitations = meta.invitations_for_email(&profile.email).await?;
        let invited = invitations.iter().any(|i| i.org_id == org.id && i.expires_at > now);
        if !invited {
            return Err(Failure::denied(format!("{} is not an allowed email domain for this org", domain)));
        }
    }
    Ok(super::provision::provision(&state.gantry, ctx, &org, &connection, profile).await?)
}

/// A sign-in through Gantry Cloud: the user, and the orgs their verified
/// email domain auto-joins, but no other membership.
async fn cloud_sign_in(state: &ApiState, ctx: &Ctx, pending: &SsoState, code: &str) -> Result<User, Failure> {
    let cloud = state.settings.cloud.as_ref().ok_or_else(|| Error::internal("cloud sign-in without cloud mode"))?;
    let client = cloud.client().ok_or_else(|| Failure {
        code: "temporarily_unavailable",
        description: "this server is not registered with Gantry Cloud".into(),
    })?;
    let credentials = (client.client_id.as_str(), client.client_secret.as_str());
    let id_token = cloud
        .oidc
        .exchange_code(&client.issuer, credentials, code, &callback_url(&state.gantry), &pending.idp_verifier)
        .await
        .map_err(Failure::denied)?;
    let expected = Expected { audience: &client.client_id, nonce: Some(&pending.nonce) };
    let claims = cloud.oidc.verify(&client.issuer, &id_token, &expected).await.map_err(Failure::denied)?;
    let profile = profile(&claims, None)?;
    Ok(super::provision::provision_cloud(&state.gantry, ctx, &client.issuer, profile).await?)
}

/// Who the ID token says the user is. Requires a verified email.
fn profile(claims: &Claims, groups_claim: Option<&str>) -> Result<Profile, Failure> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
    let subject = text("sub").ok_or_else(|| Failure::denied("the ID token has no subject"))?;
    let email = text("email").ok_or_else(|| Failure::denied("the ID token has no email; request the email scope"))?;
    if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
        return Err(Failure::denied("the identity provider has not verified this email address"));
    }
    let groups = groups_claim.map(|claim| match claims.get(claim) {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        Some(Value::String(group)) => vec![group.clone()],
        _ => Vec::new(),
    });
    Ok(Profile {
        subject,
        email: email.to_ascii_lowercase(),
        name: text("name").or_else(|| text("preferred_username")),
        groups,
    })
}
