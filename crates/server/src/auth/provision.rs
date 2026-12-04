//! Just-in-time provisioning: the user behind a verified ID token, their org
//! membership, and their IdP-synced teams.

use std::collections::HashMap;

use chrono::Utc;
use gantry_core::{
    Ctx, Gantry, Result,
    audit::{Actor, AuditRecord},
    identity::{SsoConnection, TeamSource, User, UserIdentity},
    model::{Org, new_id},
};
use serde_json::{Value, json};

/// Who a verified ID token says the user is.
pub struct Profile {
    pub subject: String,
    pub email: String,
    pub name: Option<String>,
    /// The groups claim, when the connection names one.
    pub groups: Option<Vec<String>>,
}

/// Finds or creates the user, makes them a member with the connection's
/// default role if they are not one yet, and syncs teams that follow IdP
/// groups. Every change is audited with the user as the actor.
pub async fn provision(
    gantry: &Gantry,
    ctx: &Ctx,
    org: &Org,
    connection: &SsoConnection,
    profile: Profile,
) -> Result<User> {
    let meta = &gantry.meta;
    let now = Utc::now();
    let audit = |user: &User, action: &str, details: Value| AuditRecord {
        actor: Actor::user(user),
        ..ctx.audit(Some(&org.id), action, &user.id, details)
    };

    let user = match meta.user_by_identity(&connection.issuer, &profile.subject).await? {
        Some(existing) => {
            let changed = existing.email != profile.email || existing.name != profile.name;
            let user = User { email: profile.email, name: profile.name, last_login_at: Some(now), ..existing };
            let record =
                changed.then(|| audit(&user, "user.update", json!({ "email": user.email, "name": user.name })));
            meta.update_user(&user, record.as_ref()).await?;
            user
        }
        None => {
            let user = User {
                id: new_id(),
                email: profile.email,
                name: profile.name,
                created_at: now,
                last_login_at: Some(now),
            };
            let identity = UserIdentity {
                issuer: connection.issuer.clone(),
                subject: profile.subject.clone(),
                user_id: user.id.clone(),
                created_at: now,
            };
            let details = json!({ "email": user.email, "issuer": identity.issuer, "subject": identity.subject });
            meta.create_user(&user, &identity, &audit(&user, "user.create", details)).await?;
            user
        }
    };

    if meta.membership(&org.id, &user.id).await?.is_none() {
        let details = json!({ "email": user.email, "role": connection.default_role, "source": "sso" });
        meta.set_membership(&org.id, &user.id, connection.default_role, &audit(&user, "member.add", details)).await?;
    }

    let Some(groups) = profile.groups else {
        return Ok(user);
    };
    let current: HashMap<String, TeamSource> =
        meta.user_teams(&org.id, &user.id).await?.into_iter().map(|(team, source)| (team.id, source)).collect();
    for team in meta.list_teams(&org.id).await? {
        let Some(group) = &team.idp_group else { continue };
        let join = match (groups.contains(group), current.get(&team.id)) {
            (true, None) => true,
            (false, Some(TeamSource::Idp)) => false,
            _ => continue,
        };
        let action = if join { "team.member.add" } else { "team.member.remove" };
        let details = json!({ "user_id": user.id, "source": TeamSource::Idp, "idp_group": group });
        let record = AuditRecord { target: format!("{}/{}", org.slug, team.slug), ..audit(&user, action, details) };
        if join {
            meta.add_team_member(&team.id, &user.id, TeamSource::Idp, &record).await?;
        } else {
            meta.remove_team_member(&team.id, &user.id, &record).await?;
        }
    }
    Ok(user)
}
