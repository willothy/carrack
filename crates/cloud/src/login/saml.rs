//! Company sign-in through a SAML IdP. Carrack Cloud is the service provider,
//! one per company: entity id `/login/saml/{company}/metadata`, Assertion
//! Consumer Service `/login/saml/{company}/acs`. Responses are verified by
//! `carrack_saml` against the company's certificates and the AuthnRequest
//! this sign-in sent; each assertion ID is accepted once, across replicas,
//! through Postgres. As with OIDC federation, only addresses at the
//! company's verified domains are accepted.

use std::sync::Arc;

use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::{Error, limits::cpu_bound};
use carrack_oidc::random_secret;
use carrack_saml::{Certificate, Expected, ServiceProvider, authn_request, decode_response, verify_response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::types::Json;

use super::{LoginState, begin_unbound, begin_with, failure, finish, take, take_unbound};
use crate::{
    Cloud, Origin,
    accounts::Verified,
    db::db_err,
    pages::{self, escape},
};

/// The cloud as the service provider for `company`.
pub fn saml_sp(cloud: &Cloud, company: &str) -> ServiceProvider {
    ServiceProvider {
        entity_id: format!("{}/login/saml/{company}/metadata", cloud.issuer),
        acs_url: format!("{}/login/saml/{company}/acs", cloud.issuer),
    }
}

struct Idp {
    entity_id: String,
    sso_url: String,
    certificates: Vec<String>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    idp_initiated: bool,
}

async fn idp(cloud: &Cloud, company: &str) -> carrack_core::Result<Option<Idp>> {
    type Row = (String, String, Json<Vec<String>>, Option<String>, Option<String>, bool);
    let row: Option<Row> = sqlx::query_as(
        "SELECT idp_entity_id, sso_url, certificates, email_attribute, name_attribute, idp_initiated \
         FROM company_saml WHERE company_id = $1",
    )
    .bind(company)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(row.map(|(entity_id, sso_url, certificates, email_attribute, name_attribute, idp_initiated)| Idp {
        entity_id,
        sso_url,
        certificates: certificates.0,
        email_attribute,
        name_attribute,
        idp_initiated,
    }))
}

/// Whether the company signs in with SAML.
pub async fn is_saml(cloud: &Cloud, company: &str) -> carrack_core::Result<bool> {
    Ok(idp(cloud, company).await?.is_some())
}

/// Sends the browser to the company's IdP with an AuthnRequest.
pub async fn start(cloud: &Cloud, company: String, return_to: String) -> Response {
    match authn_url(cloud, company, return_to, SIGN_IN).await {
        Ok(Some((url, Some(cookie)))) => ([(header::SET_COOKIE, cookie)], Redirect::to(&url)).into_response(),
        Ok(Some((url, None))) => Redirect::to(&url).into_response(),
        Ok(None) => pages::error(StatusCode::BAD_REQUEST, "This company no longer has SSO."),
        Err(err) => failure(err),
    }
}

/// The IdP URL for a test sign-in: its response is verified exactly like a
/// real sign-in's (and its assertion consumed), then the browser returns to
/// `return_to` with `sso_test=ok` and the `email`, `name`, and `name_id`
/// it maps to, or `sso_test=error` and `error_description`. Nobody is
/// signed in. `None` when the company has no SAML IdP.
pub async fn test_url(cloud: &Cloud, company: String, return_to: String) -> carrack_core::Result<Option<String>> {
    Ok(authn_url(cloud, company, return_to, TEST).await?.map(|(url, _)| url))
}

const SIGN_IN: &str = "saml";
const TEST: &str = "saml-test";

/// The IdP URL for a sign-in or test, and for a sign-in the `Set-Cookie`
/// value binding it to this browser. A test starts from the API, signs
/// nobody in, and is recorded under its RelayState alone.
async fn authn_url(
    cloud: &Cloud,
    company: String,
    return_to: String,
    method: &str,
) -> carrack_core::Result<Option<(String, Option<HeaderValue>)>> {
    let Some(idp) = idp(cloud, &company).await? else { return Ok(None) };
    let relay_state = random_secret();
    let request = authn_request(&saml_sp(cloud, &company), &idp.sso_url, &relay_state).map_err(Error::invalid)?;
    let login = LoginState {
        method: method.into(),
        company_id: Some(company),
        nonce: request.id,
        verifier: String::new(),
        return_to,
    };
    let cookie = match method {
        TEST => {
            begin_unbound(cloud, &relay_state, &login).await?;
            None
        }
        _ => Some(begin_with(cloud, &relay_state, &login).await?),
    };
    Ok(Some((request.url.to_string(), cookie)))
}

pub async fn metadata(State(cloud): State<Arc<Cloud>>, Path(company): Path<String>) -> Response {
    ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], saml_sp(&cloud, &company).metadata()).into_response()
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

/// `POST /login/saml/{company}/acs`. A response with no sign-in behind it is
/// refused unless the company opted in to IdP-initiated sign-in, which then
/// lands on the cloud's home page.
pub async fn acs(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    Path(company): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Response {
    let idp = match idp(&cloud, &company).await {
        Ok(Some(idp)) => idp,
        Ok(None) => return pages::error(StatusCode::BAD_REQUEST, "This company does not sign in with SAML."),
        Err(err) => return failure(err),
    };
    let login = match form.relay_state.as_deref().filter(|r| !r.is_empty() && r.len() <= 512) {
        Some(relay_state) => match take(&cloud, relay_state, &headers).await {
            Ok(None) => take_unbound(&cloud, relay_state).await.map(|login| login.filter(|l| l.method == TEST)),
            taken => taken,
        },
        None => Ok(None),
    };
    let login = match login {
        Ok(login) => login.filter(|l| {
            matches!(l.method.as_str(), SIGN_IN | TEST) && l.company_id.as_deref() == Some(company.as_str())
        }),
        Err(err) => return failure(err),
    };
    if login.is_none() && !idp.idp_initiated {
        return pages::error(StatusCode::BAD_REQUEST, super::UNKNOWN_SIGN_IN);
    }
    if login.is_none() {
        return match verify(&cloud, &company, &idp, None, &form.response).await {
            Ok(verified) => ask_to_continue(&cloud, &company, verified).await,
            Err(err) => failure(err),
        };
    }
    let request_id = login.as_ref().map(|l| l.nonce.as_str());
    let return_to = login.as_ref().map_or("/", |l| l.return_to.as_str());
    if let Some(login) = login.as_ref().filter(|l| l.method == TEST) {
        let result = verify(&cloud, &company, &idp, request_id, &form.response).await;
        let Ok(mut url) = url::Url::parse(&login.return_to) else {
            return pages::error(StatusCode::BAD_REQUEST, "This test sign-in has no page to return to.");
        };
        match result {
            Ok(verified) => url
                .query_pairs_mut()
                .append_pair("sso_test", "ok")
                .append_pair("email", &verified.email)
                .append_pair("name", verified.name.as_deref().unwrap_or_default())
                .append_pair("name_id", &verified.subject),
            Err(err) => url
                .query_pairs_mut()
                .append_pair("sso_test", "error")
                .append_pair("error_description", &err.to_string()),
        };
        return Redirect::to(url.as_str()).into_response();
    }
    match verify(&cloud, &company, &idp, request_id, &form.response).await {
        Ok(verified) => finish(&cloud, &origin, verified, return_to).await,
        Err(err) => failure(err),
    }
}

const CONFIRM: &str = "saml-confirm";

/// An IdP-initiated sign-in answers no sign-in started here, so a link or
/// form could carry someone else's response: before opening a session, the
/// browser is asked "Continue as X?". The verified identity waits as a
/// pending sign-in bound to this browser.
async fn ask_to_continue(cloud: &Cloud, company: &str, verified: Verified) -> Response {
    let token = random_secret();
    let email = verified.email.clone();
    let login = LoginState {
        method: CONFIRM.into(),
        company_id: Some(company.to_owned()),
        nonce: String::new(),
        verifier: serde_json::to_string(&verified).expect("a serializable identity"),
        return_to: "/".into(),
    };
    let cookie = match begin_with(cloud, &token, &login).await {
        Ok(cookie) => cookie,
        Err(err) => return failure(err),
    };
    let body = format!(
        r#"<div class="card"><p>Your company's identity provider is signing you in to Carrack Cloud as <strong>{email}</strong>. Continue only if you started this from your identity provider and this is you.</p>
<form method="post" action="/login/saml/{company}/confirm">
<input type="hidden" name="token" value="{token}">
<button class="button primary" type="submit">Continue as {email}</button>
</form><a class="button" href="/login">Cancel</a></div>"#,
        email = escape(&email),
        company = escape(company),
    );
    let mut response = pages::page(StatusCode::OK, "Sign in", &format!("Continue as {email}?"), None, &body);
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

#[derive(Deserialize)]
pub struct ConfirmForm {
    token: String,
}

/// `POST /login/saml/{company}/confirm`: the browser that was asked
/// confirms an IdP-initiated sign-in.
pub async fn confirm(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    Path(company): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let login = match take(&cloud, &form.token, &headers).await {
        Ok(Some(login)) if login.method == CONFIRM && login.company_id.as_deref() == Some(company.as_str()) => login,
        Ok(_) => return pages::error(StatusCode::BAD_REQUEST, super::UNKNOWN_SIGN_IN),
        Err(err) => return failure(err),
    };
    match serde_json::from_str::<Verified>(&login.verifier) {
        Ok(verified) => finish(&cloud, &origin, verified, &login.return_to).await,
        Err(err) => failure(Error::internal(err)),
    }
}

async fn verify(
    cloud: &Cloud,
    company: &str,
    idp: &Idp,
    request_id: Option<&str>,
    response: &str,
) -> carrack_core::Result<Verified> {
    let refused = |e: carrack_saml::SamlError| Error::invalid(format!("the sign-in was refused: {e}"));
    let certificates = idp
        .certificates
        .iter()
        .map(|cert| Certificate::from_base64(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::internal)?;
    let sp = saml_sp(cloud, company);
    let (response, idp_entity_id, request_id) =
        (response.to_owned(), idp.entity_id.clone(), request_id.map(str::to_owned));
    let assertion = cpu_bound(move || {
        let xml = decode_response(&response)?;
        let expected = Expected {
            sp_entity_id: &sp.entity_id,
            acs_url: &sp.acs_url,
            idp_entity_id: &idp_entity_id,
            certificates: &certificates,
            request_id: request_id.as_deref(),
            now: Utc::now(),
        };
        verify_response(&xml, &expected)
    })
    .await?
    .map_err(refused)?;
    let replay_key = format!("company:{company}:{}", assertion.issuer);
    if !record_assertion(cloud, &replay_key, &assertion.id, assertion.replay_until).await? {
        return Err(Error::invalid("this sign-in was already used"));
    }
    let email = assertion
        .email(idp.email_attribute.as_deref())
        .ok_or_else(|| Error::invalid("your company's identity provider sent no email address"))?;
    let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
    let verified: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM company_domains WHERE company_id = $1 AND domain = $2 AND verified_at IS NOT NULL)",
    )
    .bind(company)
    .bind(domain)
    .fetch_one(&cloud.db)
    .await
    .map_err(db_err)?;
    if !verified {
        return Err(Error::invalid(format!("your company's identity provider cannot sign in addresses at {domain}")));
    }
    Ok(Verified {
        provider: format!("company:{company}"),
        subject: assertion.name_id.clone(),
        name: assertion.display_name(idp.name_attribute.as_deref()),
        email,
        picture: None,
        company_id: Some(company.to_owned()),
    })
}

/// Records an assertion ID until it expires; false when it was already used.
async fn record_assertion(cloud: &Cloud, issuer: &str, id: &str, until: DateTime<Utc>) -> carrack_core::Result<bool> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM saml_assertions WHERE expires_at <= now()").execute(&mut *tx).await.map_err(db_err)?;
    let inserted =
        sqlx::query("INSERT INTO saml_assertions (issuer, id, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(issuer)
            .bind(id)
            .bind(until)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
    tx.commit().await.map_err(db_err)?;
    Ok(inserted > 0)
}
