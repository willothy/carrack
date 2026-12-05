//! SAML sign-in through an org's SAML connection: `/auth/{org}/login` sends
//! the browser to the IdP with an AuthnRequest, the IdP posts its Response to
//! `POST /auth/{org}/saml/acs`, and `GET /auth/{org}/saml/metadata` describes
//! Carrack to the IdP.
//!
//! The Response is verified by `carrack_saml` against the connection's
//! certificates, the AuthnRequest this sign-in sent (stored with the sign-in,
//! found by `RelayState`), and this org's entity id and ACS URL. Its
//! assertion ID is recorded in the metadata store, so it is accepted once
//! across replicas.

use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    Ctx, Error,
    auth::hash_secret,
    identity::normalize_email,
    identity::{SamlConnection, SignIn, SsoState},
    limits::cpu_bound,
    model::Org,
};
use carrack_oidc::random_secret;
use carrack_saml::{Assertion, Certificate, Expected, authn_request, decode_response, verify_response};
use chrono::Utc;
use serde::Deserialize;
use url::Url;

use super::{
    Client, Failure, allowed_domain, back_to, bound_id, browser_binding, issue_code, login::SIGN_IN_TTL,
    provision::Profile, saml_sp,
};
use crate::api::{ApiState, error::ApiError};

/// `GET /auth/{org}/saml/metadata`: the SP metadata to import at the IdP. It
/// depends only on the URL, so it exists for every slug and reveals nothing.
pub async fn metadata(State(state): State<ApiState>, Path(org): Path<String>) -> Response {
    let xml = saml_sp(&state.carrack, &org).metadata();
    ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], xml).into_response()
}

/// Starts a sign-in (or, with `test`, a connection test) through the org's
/// SAML connection: records it and returns the IdP URL to send the browser
/// to.
/// `binding` ties a sign-in to the browser that started it
/// (`super::bind_browser`). A test sign-in has none: it starts from the
/// dashboard's API call, signs nobody in, and only reports what the IdP
/// asserted.
pub(crate) async fn start(
    state: &ApiState,
    org: &Org,
    connection: &SamlConnection,
    redirect_uri: &Url,
    client_state: String,
    code_challenge: String,
    binding: Option<&str>,
) -> Result<Url, Error> {
    let relay_state = random_secret();
    let request = authn_request(&saml_sp(&state.carrack, &org.slug), &connection.sso_url, &relay_state)
        .map_err(Error::invalid)?;
    let test = binding.is_none();
    let pending = SsoState {
        id: binding.map_or_else(|| hash_secret(&relay_state), |binding| bound_id(&relay_state, binding)),
        org_id: Some(org.id.clone()),
        nonce: request.id,
        idp_verifier: String::new(),
        redirect_uri: redirect_uri.to_string(),
        client_state,
        code_challenge,
        test,
        expires_at: Utc::now() + SIGN_IN_TTL,
    };
    state.carrack.meta.create_sso_state(&pending).await?;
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
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Result<Response, ApiError> {
    let meta = &state.carrack.meta;
    let org = meta.org_by_slug(&slug).await?.ok_or_else(|| Error::not_found(format!("org {slug}")))?;
    let connection =
        meta.saml_connection(&org.id).await?.ok_or_else(|| Error::invalid("this org has no SAML connection"))?;
    // A sign-in is found only with the cookie of the browser that started
    // it; a test sign-in, which signs nobody in, by its RelayState alone.
    let pending = match form.relay_state.as_deref().filter(|r| !r.is_empty() && r.len() <= 512) {
        Some(relay_state) => match browser_binding(&headers) {
            Some(binding) => meta.take_sso_state(&bound_id(relay_state, binding)).await?,
            None => None,
        }
        .or(meta.take_sso_state(&hash_secret(relay_state)).await?.filter(|pending| pending.test)),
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
                "this sign-in is unknown, expired, or was started in another browser; start it again from Carrack \
                 (IdP-initiated sign-in is off)",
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
    let certificates = connection
        .certificates
        .iter()
        .map(|cert| Certificate::from_base64(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::internal)?;
    let sp = saml_sp(&state.carrack, &org.slug);
    let (response, idp_entity_id, request_id) =
        (response.to_owned(), connection.idp_entity_id.clone(), request_id.map(str::to_owned));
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
    .map_err(Failure::denied)?;
    let replay_key = identity_issuer(org, connection);
    if !state.carrack.meta.record_saml_assertion(&replay_key, &assertion.id, assertion.replay_until).await? {
        return Err(Failure::denied("this assertion was already used"));
    }
    profile(connection, &assertion)
}

/// The issuer users signed in through `connection` are known by: an entity
/// ID is whatever an org's metadata claims, so it is scoped to the org that
/// trusts it, and another org claiming the same ID reaches only users of its
/// own. The replay cache is scoped the same way.
pub(crate) fn identity_issuer(org: &Org, connection: &SamlConnection) -> String {
    format!("saml:{}:{}", org.id, connection.idp_entity_id)
}

/// Who the assertion says the user is, through the connection's attribute
/// mapping. The NameID is their subject at the IdP.
fn profile(connection: &SamlConnection, assertion: &Assertion) -> Result<Profile, Failure> {
    let email = assertion
        .email(connection.email_attribute.as_deref())
        .ok_or_else(|| Failure::denied("the assertion carries no email address; check the email attribute mapping"))?;
    let email = normalize_email(&email).map_err(Failure::denied)?;
    let groups = connection
        .groups_attribute
        .as_deref()
        .map(|attribute| assertion.attribute(attribute).map(<[String]>::to_vec).unwrap_or_default());
    Ok(Profile {
        subject: assertion.name_id.clone(),
        email,
        name: assertion.display_name(connection.name_attribute.as_deref()),
        groups,
    })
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
    let sign_in =
        SignIn { method: "saml".into(), connection: Some(connection.idp_entity_id.clone()), ..Default::default() };
    let issuer = identity_issuer(org, connection);
    let user =
        super::provision::provision(&state.carrack, ctx, org, &issuer, &sign_in, connection.default_role, profile)
            .await?;
    let challenge = pending.map_or("", |p| p.code_challenge.as_str());
    Ok(issue_code(state, Some(org.id.clone()), &user, challenge, sign_in).await?)
}
