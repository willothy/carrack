//! `GET /auth/callback`: the IdP sends the browser back here. Carrack redeems
//! the IdP's code, verifies the ID token, provisions the user, and hands the
//! dashboard a one-time code of its own.

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::Response,
};
use carrack_core::{
    Ctx, Error,
    identity::normalize_email,
    identity::{SignIn, SsoState, User},
};
use carrack_oidc::{Claims, Expected};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use super::{
    Client, Failure, allowed_domain, back_to, bound_id, browser_binding, callback_url, issue_code, provision::Profile,
};
use crate::api::{ApiState, error::ApiError};

#[derive(Deserialize)]
pub struct CallbackParams {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(state): State<ApiState>,
    Client(ctx): Client,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Result<Response, ApiError> {
    let pending = match (&params.state, browser_binding(&headers)) {
        (Some(idp_state), Some(binding)) => state.carrack.meta.take_sso_state(&bound_id(idp_state, binding)).await?,
        _ => None,
    };
    let pending = pending.ok_or_else(|| {
        Error::invalid("this sign-in is unknown, expired, or was started in another browser; start it again")
    })?;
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
    let (user, sign_in) = match &pending.org_id {
        Some(org_id) => org_sign_in(state, ctx, pending, org_id, &code).await?,
        None => cloud_sign_in(state, ctx, pending, &code).await?,
    };
    Ok(issue_code(state, pending.org_id.clone(), &user, &pending.code_challenge, sign_in).await?)
}

/// A sign-in through the org's own SSO connection.
async fn org_sign_in(
    state: &ApiState,
    ctx: &Ctx,
    pending: &SsoState,
    org_id: &str,
    code: &str,
) -> Result<(User, SignIn), Failure> {
    let meta = &state.carrack.meta;
    let org = meta.org_by_id(org_id).await?.ok_or_else(|| Error::not_found("org"))?;
    let connection = meta
        .sso_connection(&org.id)
        .await?
        .ok_or_else(|| Failure { code: "sso_not_configured", description: "this org has no SSO connection".into() })?;
    let key =
        state.settings.encryption_key.as_ref().ok_or_else(|| Error::internal("CARRACK_ENCRYPTION_KEY is not set"))?;
    let secret = String::from_utf8(key.decrypt(&org.id, &connection.client_secret)?).map_err(Error::internal)?;

    let client = (connection.client_id.as_str(), secret.as_str());
    let id_token = state
        .oidc
        .exchange_code(&connection.issuer, client, code, &callback_url(&state.carrack), &pending.idp_verifier)
        .await
        .map_err(Failure::denied)?;
    let expected = Expected { audience: &connection.client_id, nonce: Some(&pending.nonce) };
    let claims = state.oidc.verify(&connection.issuer, &id_token, &expected).await.map_err(Failure::denied)?;
    let profile = profile(&claims, connection.groups_claim.as_deref())?;
    allowed_domain(state, &org, &connection.allowed_domains, &profile.email).await?;
    let sign_in = SignIn { method: "oidc".into(), connection: Some(connection.issuer.clone()), ..Default::default() };
    let user = super::provision::provision(
        &state.carrack,
        ctx,
        &org,
        &connection.issuer,
        &sign_in,
        connection.default_role,
        profile,
    )
    .await?;
    Ok((user, sign_in))
}

/// A sign-in through Carrack Cloud: the user, and the orgs their verified
/// email domain auto-joins, but no other membership.
async fn cloud_sign_in(state: &ApiState, ctx: &Ctx, pending: &SsoState, code: &str) -> Result<(User, SignIn), Failure> {
    let cloud = state.settings.cloud.as_ref().ok_or_else(|| Error::internal("cloud sign-in without cloud mode"))?;
    let client = cloud.client().ok_or_else(|| Failure {
        code: "temporarily_unavailable",
        description: "this server is not registered with Carrack Cloud".into(),
    })?;
    let id_token = client
        .exchange_code(&cloud.oidc, code, &callback_url(&state.carrack), &pending.idp_verifier)
        .await
        .map_err(Failure::denied)?;
    let expected = Expected { audience: &client.client_id, nonce: Some(&pending.nonce) };
    let claims = cloud.oidc.verify(&client.issuer, &id_token, &expected).await.map_err(Failure::denied)?;
    let profile = profile(&claims, None)?;
    // The cloud names the user's email domain when they signed in through
    // the SSO of the company that verified it, for SSO enforcement.
    let domain = profile.email.rsplit_once('@').map(|(_, d)| d.to_owned()).unwrap_or_default();
    let sso_domains = match claims.get("sso_domains") {
        Some(Value::Array(domains)) => {
            domains.iter().filter_map(Value::as_str).filter(|d| *d == domain).map(str::to_owned).collect()
        }
        _ => Vec::new(),
    };
    // How they signed in to the cloud, for org sign-in rules, and the cloud
    // session, which this session lasts no longer than.
    let amr = match claims.get("amr") {
        Some(Value::Array(methods)) => methods.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    };
    let cloud_session = claims.get("sid").and_then(Value::as_str).map(str::to_owned);
    let sign_in = SignIn { method: "cloud".into(), connection: None, sso_domains, amr, cloud_session };
    let user = super::provision::provision_cloud(&state.carrack, ctx, &client.issuer, &sign_in, profile).await?;
    Ok((user, sign_in))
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
        email: normalize_email(&email).map_err(Failure::denied)?,
        name: text("name").or_else(|| text("preferred_username")),
        groups,
    })
}
