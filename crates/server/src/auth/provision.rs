//! Provisioning at sign-in: the user behind a verified ID token, their org
//! membership, and their IdP-synced teams.

use std::collections::HashMap;

use chrono::Utc;
use gantry_core::{
    Ctx, Error, Gantry, Result,
    audit::{Actor, AuditRecord},
    identity::{SsoConnection, TeamSource, User, UserIdentity},
    model::{Org, new_id},
    scim::ScimMemberFilter,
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

impl Profile {
    fn domain(&self) -> &str {
        self.email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default()
    }
}

fn audit(ctx: &Ctx, org_id: Option<&str>, user: &User, action: &str, details: Value) -> AuditRecord {
    AuditRecord { actor: Actor::user(user), ..ctx.audit(org_id, action, &user.id, details) }
}

/// Finds the user by their identity at `issuer` (or claims the pending user
/// SCIM provisioned for them) and refreshes their profile, or creates them.
/// Refuses a suspended user. Events go to `org_id`'s chain.
async fn user(gantry: &Gantry, ctx: &Ctx, org_id: Option<&str>, issuer: &str, profile: &Profile) -> Result<User> {
    let meta = &gantry.meta;
    let now = Utc::now();
    let found = match meta.user_by_identity(issuer, &profile.subject).await? {
        Some(user) => Some(user),
        None => claim_pending(gantry, ctx, org_id, issuer, profile).await?,
    };
    match found {
        Some(existing) => {
            if existing.suspended_at.is_some() {
                return Err(Error::forbidden("this account is suspended"));
            }
            let changed = existing.email != profile.email || existing.name != profile.name;
            let user =
                User { email: profile.email.clone(), name: profile.name.clone(), last_login_at: Some(now), ..existing };
            let record = changed
                .then(|| audit(ctx, org_id, &user, "user.update", json!({ "email": user.email, "name": user.name })));
            meta.update_user(&user, record.as_ref()).await?;
            Ok(user)
        }
        None => {
            let user = User {
                id: new_id(),
                email: profile.email.clone(),
                name: profile.name.clone(),
                created_at: now,
                last_login_at: Some(now),
                suspended_at: None,
            };
            let identity = UserIdentity {
                issuer: issuer.to_owned(),
                subject: profile.subject.clone(),
                user_id: user.id.clone(),
                created_at: now,
            };
            let details = json!({ "email": user.email, "issuer": identity.issuer, "subject": identity.subject });
            meta.create_user(&user, &identity, &audit(ctx, org_id, &user, "user.create", details)).await?;
            Ok(user)
        }
    }
}

/// Gives the pending user SCIM provisioned for the profile's verified email
/// this identity, and returns them. Through an org's own connection
/// (`org_id`) only that org's pending members qualify; through Gantry Cloud,
/// which is trusted to assert email for every org (as for invitations), any
/// pending user with the email. This is the only place a pending user is
/// claimed, so SSO enforcement for a verified domain must refuse here any
/// sign-in that did not come through the enforcing org's connection.
async fn claim_pending(
    gantry: &Gantry,
    ctx: &Ctx,
    org_id: Option<&str>,
    issuer: &str,
    profile: &Profile,
) -> Result<Option<User>> {
    let meta = &gantry.meta;
    let pending = match org_id {
        Some(org_id) => meta
            .scim_members(org_id, &ScimMemberFilter::Email(profile.email.clone()))
            .await?
            .into_iter()
            .find(|m| !m.linked)
            .map(|m| m.user),
        None => meta
            .users_by_email(&profile.email)
            .await?
            .into_iter()
            .find(|(_, issuers)| issuers.is_empty())
            .map(|(u, _)| u),
    };
    let Some(user) = pending else { return Ok(None) };
    let identity = UserIdentity {
        issuer: issuer.to_owned(),
        subject: profile.subject.clone(),
        user_id: user.id.clone(),
        created_at: Utc::now(),
    };
    let details =
        json!({ "email": user.email, "issuer": identity.issuer, "subject": identity.subject, "source": "scim" });
    meta.add_user_identity(&identity, &audit(ctx, org_id, &user, "user.link", details)).await?;
    Ok(Some(user))
}

/// Finds or creates the user, then makes them a member: through an
/// invitation to this org for their email if there is one (its role and
/// teams), else, if they are not a member yet, with the role of the org's
/// auto-join domain for their email or the connection's default role. Then
/// syncs teams that follow IdP groups. Every change is audited with the user
/// as the actor.
pub async fn provision(
    gantry: &Gantry,
    ctx: &Ctx,
    org: &Org,
    connection: &SsoConnection,
    profile: Profile,
) -> Result<User> {
    let meta = &gantry.meta;
    let user = user(gantry, ctx, Some(&org.id), &connection.issuer, &profile).await?;
    if meta.membership(&org.id, &user.id).await?.is_some_and(|m| m.suspended_at.is_some()) {
        return Err(Error::forbidden(format!("your membership in {} is suspended", org.slug)));
    }
    let now = Utc::now();
    let invitation = meta
        .invitations_for_email(&user.email)
        .await?
        .into_iter()
        .find(|invitation| invitation.org_id == org.id && invitation.expires_at > now);
    let mut accepted = false;
    if let Some(invitation) = invitation {
        let details = json!({ "invitation_id": invitation.id, "role": invitation.role, "teams": invitation.teams, "source": "sso" });
        let record = audit(ctx, Some(&org.id), &user, "invitation.accept", details);
        accepted = meta.accept_invitation(&invitation.id, &user.id, &record).await?.is_some();
    }
    if !accepted && meta.membership(&org.id, &user.id).await?.is_none() {
        let domain = meta.org_domains(&org.id).await?.into_iter().find(|d| d.domain == profile.domain());
        let role = domain.as_ref().map_or(connection.default_role, |d| d.role);
        let details = json!({ "email": user.email, "role": role, "source": "sso", "domain": domain.map(|d| d.domain) });
        meta.set_membership(&org.id, &user.id, role, &audit(ctx, Some(&org.id), &user, "member.add", details)).await?;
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
        let record = AuditRecord {
            target: format!("{}/{}", org.slug, team.slug),
            ..audit(ctx, Some(&org.id), &user, action, details)
        };
        if join {
            meta.add_team_member(&team.id, &user.id, TeamSource::Idp, &record).await?;
        } else {
            meta.remove_team_member(&team.id, &user.id, &record).await?;
        }
    }
    Ok(user)
}

/// Finds or creates a user who signed in through Gantry Cloud, and adds them
/// to every org that auto-joins their verified email's domain. Nothing else
/// grants membership: invitations are accepted explicitly.
pub async fn provision_cloud(gantry: &Gantry, ctx: &Ctx, issuer: &str, profile: Profile) -> Result<User> {
    let meta = &gantry.meta;
    let user = user(gantry, ctx, None, issuer, &profile).await?;
    for (org_id, role) in meta.domain_orgs(profile.domain()).await? {
        if meta.membership(&org_id, &user.id).await?.is_some() {
            continue;
        }
        let details = json!({ "email": user.email, "role": role, "source": "domain", "domain": profile.domain() });
        meta.set_membership(&org_id, &user.id, role, &audit(ctx, Some(&org_id), &user, "member.add", details)).await?;
    }
    Ok(user)
}
