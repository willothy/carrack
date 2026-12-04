use crate::{CargoError, registry::Access};

/// Cargo's owner commands have no meaning here: who may publish a crate is
/// decided by the grants on Gantry tokens.
pub async fn owners(access: Access) -> CargoError {
    CargoError::invalid(format!(
        "Gantry does not track crate owners: publish rights come from Gantry token grants, managed at {}/api/v1/orgs/{}/tokens",
        access.gantry.config.public_url.as_str().trim_end_matches('/'),
        access.org
    ))
}
