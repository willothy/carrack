//! The cloud's JSON API under `/v1`: public tenant lookups, server
//! registration, and, for signed-in people, their tenants, companies, and
//! tokens.

pub mod companies;
mod company_saml;
mod me;
mod register;
mod tenants;
mod tokens;

use std::sync::Arc;

use axum::{
    Router,
    routing::{get, post, put},
};

use crate::Cloud;

pub fn router() -> Router<Arc<Cloud>> {
    Router::new()
        .route("/v1/me", get(me::me))
        .route("/v1/primary", get(tenants::primary))
        .route("/v1/sign-in", get(crate::login::methods))
        .route("/v1/tenants", get(tenants::list).post(tenants::create))
        .route("/v1/tenants/{slug}", get(tenants::lookup).delete(tenants::remove))
        .route("/v1/tenants/{slug}/status", get(tenants::status))
        .route("/v1/tenants/{slug}/registration-token", post(tenants::rotate))
        .route("/v1/servers/register", post(register::register))
        .route("/v1/servers/keys", post(register::roll_keys))
        .route("/v1/companies", get(companies::list).post(companies::create))
        .route("/v1/companies/{id}", get(companies::show))
        .route("/v1/companies/{id}/sso", put(companies::put_sso))
        .route("/v1/companies/{id}/enforcement", put(company_saml::put_enforcement))
        .route("/v1/companies/{id}/sso/test", post(company_saml::test))
        .route("/v1/companies/{id}/domains/{domain}", put(companies::add_domain).delete(companies::remove_domain))
        .route("/v1/companies/{id}/domains/{domain}/verify", post(companies::verify_domain))
        .route("/v1/tokens", get(tokens::list))
        .route("/v1/tokens/{id}", axum::routing::delete(tokens::revoke))
}
