use crate::{CargoError, registry::Access};

/// Cargo's owner commands have no meaning here: who may publish a crate is
/// decided by the grants on Carrack tokens.
pub async fn owners(access: Access) -> CargoError {
    CargoError::invalid(format!(
        "Carrack does not track crate owners: publish rights come from Carrack token grants, managed at {}/api/v1/orgs/{}/tokens",
        access.carrack.config.public_url.as_str().trim_end_matches('/'),
        access.org
    ))
}
