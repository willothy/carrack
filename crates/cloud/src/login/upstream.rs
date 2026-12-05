//! Sign-in through an OpenID Connect provider: Google, or a company's own
//! IdP (federation). A company's IdP is trusted only for the email domains
//! the company proved with a DNS record.

use std::sync::Arc;

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::Error;
use carrack_oidc::{AuthorizationRequest, Claims, Expected, random_secret};
use serde::Deserialize;
use serde_json::Value;

use super::{LoginState, begin, failure, finish, safe_return, take};
use crate::{Cloud, Origin, accounts::Verified, db::db_err, pages};

const SCOPES: [&str; 3] = ["openid", "email", "profile"];

/// The IdP behind a sign-in method: its issuer and Carrack Cloud's client.
struct Provider {
    issuer: String,
    client_id: String,
    client_secret: String,
}

async fn provider(cloud: &Cloud, method: &str, company_id: Option<&str>) -> carrack_core::Result<Provider> {
    match (method, company_id) {
        ("google", _) => {
            let google = cloud.config.google.as_ref().ok_or_else(|| Error::invalid("Google is not configured"))?;
            Ok(Provider {
                issuer: google.issuer.clone(),
                client_id: google.client_id.clone(),
                client_secret: google.client_secret.get().to_string(),
            })
        }
        ("company", Some(company_id)) => {
            let row: Option<(String, String, Vec<u8>)> =
                sqlx::query_as("SELECT issuer, client_id, client_secret FROM company_sso WHERE company_id = $1")
                    .bind(company_id)
                    .fetch_optional(&cloud.db)
                    .await
                    .map_err(db_err)?;
            let (issuer, client_id, sealed) = row.ok_or_else(|| Error::invalid("this company no longer has SSO"))?;
            let secret =
                cloud.config.encryption_key.decrypt(&crate::api::companies::secret_context(company_id), &sealed)?;
            Ok(Provider { issuer, client_id, client_secret: String::from_utf8(secret).map_err(Error::internal)? })
        }
        _ => Err(Error::invalid("unknown sign-in method")),
    }
}

fn callback_url(cloud: &Cloud, method: &str) -> String {
    match method {
        "google" => format!("{}/login/google/callback", cloud.issuer),
        _ => format!("{}/login/sso/callback", cloud.issuer),
    }
}

/// Sends the browser to the provider.
async fn redirect(cloud: &Cloud, method: &str, company_id: Option<String>, return_to: String) -> Response {
    let provider = match provider(cloud, method, company_id.as_deref()).await {
        Ok(provider) => provider,
        Err(err) => return failure(err),
    };
    let login =
        LoginState { method: method.into(), company_id, nonce: random_secret(), verifier: random_secret(), return_to };
    let (state, cookie) = match begin(cloud, &login).await {
        Ok(started) => started,
        Err(err) => return failure(err),
    };
    let scopes = SCOPES.map(str::to_owned);
    let request = AuthorizationRequest {
        client_id: &provider.client_id,
        redirect_uri: &callback_url(cloud, method),
        scopes: &scopes,
        state: &state,
        nonce: &login.nonce,
        verifier: &login.verifier,
    };
    match cloud.oidc.authorization_url(&provider.issuer, &request).await {
        Ok(url) => ([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response(),
        Err(err) => failure(Error::upstream(err)),
    }
}

#[derive(Deserialize)]
pub struct StartParams {
    return_to: Option<String>,
}

pub async fn google(State(cloud): State<Arc<Cloud>>, Query(params): Query<StartParams>) -> Response {
    redirect(&cloud, "google", None, safe_return(params.return_to.as_deref())).await
}

#[derive(Deserialize)]
pub struct CompanyForm {
    email: String,
    return_to: Option<String>,
}

/// Finds the company that verified the email's domain and has SSO.
pub async fn company(State(cloud): State<Arc<Cloud>>, Form(form): Form<CompanyForm>) -> Response {
    let email = carrack_core::identity::normalize_email(&form.email).unwrap_or_default();
    let Some((_, domain)) = email.rsplit_once('@') else {
        return pages::error(StatusCode::BAD_REQUEST, "Enter your work email address.");
    };
    let company: Result<Option<String>, _> = sqlx::query_scalar(
        "SELECT d.company_id FROM company_domains d WHERE d.domain = $1 AND d.verified_at IS NOT NULL \
         AND (EXISTS (SELECT 1 FROM company_sso s WHERE s.company_id = d.company_id) \
              OR EXISTS (SELECT 1 FROM company_saml s WHERE s.company_id = d.company_id))",
    )
    .bind(domain)
    .fetch_optional(&cloud.db)
    .await;
    match company {
        Ok(Some(company_id)) => {
            let return_to = safe_return(form.return_to.as_deref());
            match super::saml::is_saml(&cloud, &company_id).await {
                Ok(true) => super::saml::start(&cloud, company_id, return_to).await,
                Ok(false) => redirect(&cloud, "company", Some(company_id), return_to).await,
                Err(err) => failure(err),
            }
        }
        Ok(None) => pages::error(
            StatusCode::NOT_FOUND,
            &format!("No company has set up single sign-on for {domain}. Sign in another way."),
        ),
        Err(err) => failure(db_err(err)),
    }
}

#[derive(Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// The provider sends the browser back to `/login/google/callback` or
/// `/login/sso/callback`.
pub async fn callback(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let login = match params.state.as_deref() {
        Some(state) => take(&cloud, state, &headers).await,
        None => Ok(None),
    };
    let login = match login {
        Ok(Some(login)) if login.method == "google" || login.method == "company" => login,
        Ok(_) => return pages::error(StatusCode::BAD_REQUEST, super::UNKNOWN_SIGN_IN),
        Err(err) => return failure(err),
    };
    if params.error.is_some() {
        return pages::error(StatusCode::BAD_REQUEST, "The identity provider did not approve the sign-in.");
    }
    let Some(code) = params.code else {
        return pages::error(StatusCode::BAD_REQUEST, "The identity provider returned no code.");
    };
    match verify(&cloud, &login, &code).await {
        Ok(verified) => finish(&cloud, &origin, verified, &login.return_to).await,
        Err(err) => failure(err),
    }
}

async fn verify(cloud: &Cloud, login: &LoginState, code: &str) -> carrack_core::Result<Verified> {
    let provider = provider(cloud, &login.method, login.company_id.as_deref()).await?;
    let client = (provider.client_id.as_str(), provider.client_secret.as_str());
    let redirect_uri = callback_url(cloud, &login.method);
    let id_token = cloud
        .oidc
        .exchange_code(&provider.issuer, client, code, &redirect_uri, &login.verifier)
        .await
        .map_err(|e| Error::invalid(format!("the identity provider refused the sign-in: {e}")))?;
    let expected = Expected { audience: &provider.client_id, nonce: Some(&login.nonce) };
    let claims: Claims = cloud
        .oidc
        .verify(&provider.issuer, &id_token, &expected)
        .await
        .map_err(|e| Error::invalid(format!("the ID token was refused: {e}")))?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
    let subject = text("sub").ok_or_else(|| Error::invalid("the ID token has no subject"))?;
    let email =
        text("email").ok_or_else(|| Error::invalid("the identity provider sent no email"))?.to_ascii_lowercase();
    if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
        return Err(Error::invalid("the identity provider has not verified your email address"));
    }
    let provider_name = match &login.company_id {
        Some(company_id) => {
            let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
            let verified: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM company_domains WHERE company_id = $1 AND domain = $2 AND verified_at IS NOT NULL)",
            )
            .bind(company_id)
            .bind(domain)
            .fetch_one(&cloud.db)
            .await
            .map_err(db_err)?;
            if !verified {
                return Err(Error::invalid(format!(
                    "your company's identity provider cannot sign in addresses at {domain}"
                )));
            }
            format!("company:{company_id}")
        }
        None => login.method.clone(),
    };
    Ok(Verified {
        provider: provider_name,
        subject,
        email,
        name: text("name"),
        picture: text("picture"),
        company_id: login.company_id.clone(),
    })
}
