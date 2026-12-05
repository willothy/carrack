//! Company SSO enforcement: a company that verified a domain, has SSO, and
//! turned enforcement on is the only way into Carrack Cloud for addresses at
//! that domain. Email links, GitHub, and Google are refused for them, and
//! their browser sessions and API tokens from any other sign-in stop working.

use carrack_core::Result;

use crate::{Cloud, db::db_err};

fn domain(email: &str) -> &str {
    email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default()
}

/// The company enforcing SSO for `email`'s domain, if any.
pub async fn enforcing_company(cloud: &Cloud, email: &str) -> Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT c.id FROM companies c JOIN company_domains d ON d.company_id = c.id \
         WHERE d.domain = $1 AND d.verified_at IS NOT NULL AND c.enforce_sso \
         AND (EXISTS (SELECT 1 FROM company_sso s WHERE s.company_id = c.id) \
              OR EXISTS (SELECT 1 FROM company_saml s WHERE s.company_id = c.id))",
    )
    .bind(domain(email).to_ascii_lowercase())
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)
}

/// Whether a credential for `email` that signed in through `companies` may
/// be used: true unless a company enforces SSO for the address and is not
/// among them.
pub async fn allows(cloud: &Cloud, email: &str, companies: &[String]) -> Result<bool> {
    Ok(enforcing_company(cloud, email).await?.is_none_or(|company| companies.contains(&company)))
}

/// The `sso_domains` claim for servers: the user's email domain, when they
/// signed in through the SSO of a company in `companies` that verified it.
/// A server enforcing SSO for that domain accepts the session.
pub async fn sso_domains(cloud: &Cloud, email: &str, companies: &[String]) -> Result<Vec<String>> {
    let domain = domain(email).to_ascii_lowercase();
    let verified: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM company_domains WHERE domain = $1 AND company_id = ANY($2) \
         AND verified_at IS NOT NULL)",
    )
    .bind(&domain)
    .bind(companies)
    .fetch_one(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(if verified { vec![domain] } else { Vec::new() })
}
