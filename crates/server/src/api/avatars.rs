//! The seed of each user's generated avatar, on every user the API shows
//! (`avatar_seed`). Someone who signs in through Carrack Cloud gets a digest
//! of their cloud subject (`carrack_core::identity::avatar_seed`), the seed
//! the cloud's own pages use, so they have one face on the cloud and on every
//! server linked to it. Everyone else gets their user id.

use std::collections::HashMap;

use carrack_core::identity::{User, avatar_seed};
use serde::Serialize;

use super::{ApiState, error::ApiError};

/// A user with their avatar seed.
#[derive(Serialize)]
pub(crate) struct UserView {
    #[serde(flatten)]
    pub user: User,
    pub avatar_seed: String,
}

/// Avatar seeds by user id, for the users `ids`.
pub(crate) async fn seeds(state: &ApiState, mut ids: Vec<String>) -> Result<HashMap<String, String>, ApiError> {
    ids.sort();
    ids.dedup();
    let mut seeds: HashMap<String, String> = ids.iter().map(|id| (id.clone(), id.clone())).collect();
    let Some(issuer) = state.settings.cloud.as_ref().and_then(|cloud| cloud.client()).map(|client| client.issuer)
    else {
        return Ok(seeds);
    };
    for (user_id, subject) in state.carrack.meta.identity_subjects(&issuer, &ids).await? {
        seeds.insert(user_id, avatar_seed(&subject));
    }
    Ok(seeds)
}

/// `user` with its seed from `seeds`.
pub(crate) fn view(user: User, seeds: &HashMap<String, String>) -> UserView {
    let avatar_seed = seeds.get(&user.id).cloned().unwrap_or_else(|| user.id.clone());
    UserView { user, avatar_seed }
}

/// `users`, each with its avatar seed.
pub(crate) async fn views(state: &ApiState, users: Vec<User>) -> Result<Vec<UserView>, ApiError> {
    let seeds = seeds(state, users.iter().map(|u| u.id.clone()).collect()).await?;
    Ok(users.into_iter().map(|user| view(user, &seeds)).collect())
}
