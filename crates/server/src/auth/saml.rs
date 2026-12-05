//! SAML sign-in through an org's SAML connection: `/auth/{org}/login` sends
//! the browser to the IdP with an AuthnRequest, the IdP posts its Response to
//! `POST /auth/{org}/saml/acs`, and `GET /auth/{org}/saml/metadata` describes
//! Gantry to the IdP.
//!
//! The Response is verified by `gantry_saml` against the connection's
//! certificates, the AuthnRequest this sign-in sent (stored with the sign-in,
//! found by `RelayState`), and this org's entity id and ACS URL. Its
//! assertion ID is recorded in the metadata store, so it is accepted once
//! across replicas.

use axum::{
    Form,
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use gantry_core::{
    Ctx, Error,
    auth::hash_secret,
    identity::{SamlConnection, SignIn, SsoState},
    model::Org,
};
use gantry_oidc::random_secret;
use gantry_saml::{Assertion, Certificate, Expected, authn_request, decode_response, verify_response};
use serde::Deserialize;
use url::Url;

use super::{Client, Failure, allowed_domain, back_to, issue_code, login::SIGN_IN_TTL, provision::Profile, saml_sp};
use crate::api::{ApiState, error::ApiError};

/// Attribute names IdPs commonly use for the email, tried in order when the
/// connection names none, before the NameID.
const EMAIL_ATTRIBUTES: [&str; 5] = [
    "email",
    "mail",
    "emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

/// Likewise for the display name.
const NAME_ATTRIBUTES: [&str; 4] = [
    "name",
    "displayName",
    "urn:oid:2.16.840.1.113730.3.1.241",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
];

/// `GET /auth/{org}/saml/metadata`: the SP metadata to import at the IdP. It
/// depends only on the URL, so it exists for every slug and reveals nothing.
pub async fn metadata(State(state): State<ApiState>, Path(org): Path<String>) -> Response {
    let xml = saml_sp(&state.gantry, &org).metadata();
    ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], xml).into_response()
}

/// Starts a sign-in (or, with `test`, a connection test) through the org's
/// SAML connection: records it and returns the IdP URL to send the browser
/// to.
pub(crate) async fn start(
    state: &ApiState,
    org: &Org,
    connection: &SamlConnection,
    redirect_uri: &Url,
    client_state: String,
    code_challenge: String,
    test: bool,
) -> Result<Url, Error> {
    let relay_state = random_secret();
    let request =
        authn_request(&saml_sp(&state.gantry, &org.slug), &connection.sso_url, &relay_state).map_err(Error::invalid)?;
    let pending = SsoState {
        id: hash_secret(&relay_state),
        org_id: Some(org.id.clone()),
        nonce: request.id,
        idp_verifier: String::new(),
        redirect_uri: redirect_uri.to_string(),
        client_state,
        code_challenge,
        test,
        expires_at: Utc::now() + SIGN_IN_TTL,
    };
    state.gantry.meta.create_sso_state(&pending).await?;
    Ok(request.url)
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

/// `POST /auth/{org}/saml/acs`. A response that answers no sign-in started
/// here is refused unless the connection accepts IdP-initiated sign-in.
/// Failures with nowhere safe to send them are answered here; the rest go
/// back to the dashboard as with OIDC.
pub async fn acs(
    State(state): State<ApiState>,
    Client(ctx): Client,
    Path(slug): Path<String>,
    Form(form): Form<AcsForm>,
) -> Result<Response, ApiError> {
    let meta = &state.gantry.meta;
    let org = meta.org_by_slug(&slug).await?.ok_or_else(|| Error::not_found(format!("org {slug}")))?;
    let connection =
        meta.saml_connection(&org.id).await?.ok_or_else(|| Error::invalid("this org has no SAML connection"))?;
    let pending = match form.relay_state.as_deref().filter(|r| !r.is_empty() && r.len() <= 512) {
        Some(relay_state) => meta.take_sso_state(&hash_secret(relay_state)).await?,
        None => None,
    }
    .filter(|pending| pending.org_id.as_deref() == Some(org.id.as_str()));
    let redirect_uri = match &pending {
        Some(pending) => Url::parse(&pending.redirect_uri).map_err(Error::internal)?,
        None if connection.idp_initiated => connection
            .idp_initiated_redirect_uri
            .as_deref()
            .and_then(|uri| Url::parse(uri).ok())
            .filter(|uri| state.settings.allows_origin(&uri.origin()))
            .ok_or_else(|| Error::invalid("IdP-initiated sign-in has no allowed redirect URI configured"))?,
        None => {
            return Err(Error::invalid(
                "this sign-in is unknown or expired; start it again from Gantry (IdP-initiated sign-in is off)",
            )
            .into());
        }
    };
    let request_id = pending.as_ref().map(|p| p.nonce.as_str());
    let verified = verify(&state, &org, &connection, request_id, &form.response).await;

    if pending.as_ref().is_some_and(|p| p.test) {
        return Ok(match verified {
            Ok(profile) => {
                let groups = profile.groups.unwrap_or_default().join(",");
                let name = profile.name.unwrap_or_default();
                let result = [("sso_test", "ok"), ("email", &profile.email), ("name", &name)];
                back_to(
                    &redirect_uri,
                    &[result[0], result[1], result[2], ("name_id", &profile.subject), ("groups", &groups)],
                )
            }
            Err(failure) => {
                back_to(&redirect_uri, &[("sso_test", "error"), ("error_description", &failure.description)])
            }
        });
    }

    let outcome = match verified {
        Ok(profile) => finish(&state, &ctx, &org, &connection, profile, pending.as_ref()).await,
        Err(failure) => Err(failure),
    };
    let client_state = pending.as_ref().map(|p| p.client_state.as_str());
    Ok(match (outcome, client_state) {
        (Ok(code), Some(client_state)) => back_to(&redirect_uri, &[("code", &code), ("state", client_state)]),
        (Ok(code), None) => back_to(&redirect_uri, &[("code", &code), ("idp_initiated", "true"), ("org", &org.slug)]),
        (Err(failure), client_state) => {
            tracing::warn!(org = org.slug, reason = failure.description, "SAML sign-in refused");
            let mut params = vec![("error", failure.code), ("error_description", failure.description.as_str())];
            params.extend(client_state.map(|state| ("state", state)));
            back_to(&redirect_uri, &params)
        }
    })
}

/// Verifies the response, consumes its assertion, and reads who it says
/// signed in.
async fn verify(
    state: &ApiState,
    org: &Org,
    connection: &SamlConnection,
    request_id: Option<&str>,
    response: &str,
) -> Result<Profile, Failure> {
    let xml = decode_response(response).map_err(Failure::denied)?;
    let certificates = connection
        .certificates
        .iter()
        .map(|cert| Certificate::from_base64(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::internal)?;
    let sp = saml_sp(&state.gantry, &org.slug);
    let expected = Expected {
        sp_entity_id: &sp.entity_id,
        acs_url: &sp.acs_url,
        idp_entity_id: &connection.idp_entity_id,
        certificates: &certificates,
        request_id,
        now: Utc::now(),
    };
    let assertion = verify_response(&xml, &expected).map_err(Failure::denied)?;
    if !state.gantry.meta.record_saml_assertion(&assertion.issuer, &assertion.id, assertion.replay_until).await? {
        return Err(Failure::denied("this assertion was already used"));
    }
    profile(connection, &assertion)
}

fn first(assertion: &Assertion, names: &[&str]) -> Option<String> {
    names
        .iter()
        .filter_map(|name| assertion.attribute(name))
        .flat_map(|values| values.first())
        .map(|value| value.trim().to_owned())
        .find(|value| !value.is_empty())
}

/// Who the assertion says the user is, through the connection's attribute
/// mapping. The NameID is their subject at the IdP.
fn profile(connection: &SamlConnection, assertion: &Assertion) -> Result<Profile, Failure> {
    let email = match &connection.email_attribute {
        Some(attribute) => first(assertion, &[attribute.as_str()]),
        None => first(assertion, &EMAIL_ATTRIBUTES).or_else(|| Some(assertion.name_id.clone())),
    }
    .ok_or_else(|| Failure::denied("the assertion has no email attribute; check the attribute mapping"))?;
    let valid = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !domain.contains('@') && !email.contains(char::is_whitespace)
    });
    if !valid {
        return Err(Failure::denied("the assertion's email is not an email address; check the attribute mapping"));
    }
    let name = match &connection.name_attribute {
        Some(attribute) => first(assertion, &[attribute.as_str()]),
        None => first(assertion, &NAME_ATTRIBUTES),
    };
    let groups = connection
        .groups_attribute
        .as_deref()
        .map(|attribute| assertion.attribute(attribute).map(<[String]>::to_vec).unwrap_or_default());
    Ok(Profile { subject: assertion.name_id.clone(), email: email.to_ascii_lowercase(), name, groups })
}

/// Provisions the user and issues the dashboard's one-time code. An
/// IdP-initiated sign-in has no dashboard PKCE challenge.
async fn finish(
    state: &ApiState,
    ctx: &Ctx,
    org: &Org,
    connection: &SamlConnection,
    profile: Profile,
    pending: Option<&SsoState>,
) -> Result<String, Failure> {
    allowed_domain(state, org, &connection.allowed_domains, &profile.email).await?;
    let issuer = &connection.idp_entity_id;
    let user = super::provision::provision(&state.gantry, ctx, org, issuer, connection.default_role, profile).await?;
    let sign_in = SignIn { method: "saml".into(), connection: Some(issuer.clone()), sso_domains: Vec::new() };
    let challenge = pending.map_or("", |p| p.code_challenge.as_str());
    Ok(issue_code(state, Some(org.id.clone()), &user, challenge, sign_in).await?)
}
