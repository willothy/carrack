//! Provisioning at sign-in: the user behind a verified ID token, their org
//! membership, and their IdP-synced teams.

use std::collections::HashMap;

use carrack_core::{
    Carrack, Ctx, Error, Result,
    audit::{Actor, AuditRecord},
    identity::{Role, SignIn, TeamSource, User, UserIdentity},
    model::{Org, new_id},
    scim::ScimMemberFilter,
};
use chrono::Utc;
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

/// Finds the user by their identity at `issuer` and refreshes their profile,
/// or creates them, then has them claim the pending users SCIM provisioned
/// for their verified email (`pending`). A first sign-in with pending users
/// becomes the oldest of them, so that org's member keeps their id. Refuses a
/// suspended user. Events go to `org_id`'s chain, and each claim to the
/// chain of the org that provisioned the pending user. `sign_in` is how this
/// sign-in came about, for SSO enforcement.
async fn user(
    carrack: &Carrack,
    ctx: &Ctx,
    org_id: Option<&str>,
    issuer: &str,
    sign_in: &SignIn,
    profile: &Profile,
) -> Result<User> {
    let meta = &carrack.meta;
    let now = Utc::now();
    let mut pending = pending(carrack, org_id, sign_in, profile).await?;
    if pending.iter().any(|p| p.suspended_at.is_some()) {
        return Err(Error::forbidden("this account is suspended"));
    }
    let user = match meta.user_by_identity(issuer, &profile.subject).await? {
        Some(existing) => {
            if existing.suspended_at.is_some() {
                return Err(Error::forbidden("this account is suspended"));
            }
            existing
        }
        None if !pending.is_empty() => {
            let user = pending.remove(0);
            let identity = UserIdentity {
                issuer: issuer.to_owned(),
                subject: profile.subject.clone(),
                user_id: user.id.clone(),
                created_at: now,
            };
            let details = json!({ "email": user.email, "issuer": identity.issuer, "subject": identity.subject, "source": "scim" });
            let org = meta.user_memberships(&user.id).await?.into_iter().next().map(|m| m.org_id);
            meta.add_user_identity(&identity, &audit(ctx, org.as_deref(), &user, "user.link", details)).await?;
            user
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
            return claim(carrack, ctx, user, issuer, pending).await;
        }
    };
    let changed = user.email != profile.email || user.name != profile.name;
    let user = User { email: profile.email.clone(), name: profile.name.clone(), last_login_at: Some(now), ..user };
    let record =
        changed.then(|| audit(ctx, org_id, &user, "user.update", json!({ "email": user.email, "name": user.name })));
    meta.update_user(&user, record.as_ref()).await?;
    claim(carrack, ctx, user, issuer, pending).await
}

/// The pending users (SCIM-provisioned, never signed in) with the profile's
/// verified email that this sign-in may claim, oldest first. Each belongs to
/// one org. Through an org's own connection (`org_id`) only that org's
/// qualify: its IdP asserts email for that org alone. Through a server-wide
/// issuer (Carrack Cloud, or the server's own sign-in), trusted to assert email
/// for every org as for invitations, every org's do. This is the only place a
/// pending user is chosen, so SSO enforcement for a verified domain drops
/// here the pending users of every enforcing org whose SSO this sign-in did
/// not come through (`Carrack::sso_shuts_out`).
async fn pending(carrack: &Carrack, org_id: Option<&str>, sign_in: &SignIn, profile: &Profile) -> Result<Vec<User>> {
    let meta = &carrack.meta;
    let pending: Vec<User> = match org_id {
        Some(org_id) => meta
            .scim_members(org_id, &ScimMemberFilter::Email(profile.email.clone()))
            .await?
            .into_iter()
            .filter(|m| !m.linked)
            .map(|m| m.user)
            .collect(),
        None => meta
            .users_by_email(&profile.email)
            .await?
            .into_iter()
            .filter(|(_, issuers)| issuers.is_empty())
            .map(|(u, _)| u)
            .collect(),
    };
    let mut claimable = Vec::new();
    'users: for user in pending {
        for membership in meta.user_memberships(&user.id).await? {
            if carrack.sso_shuts_out(&membership.org_id, &profile.email, sign_in).await? {
                continue 'users;
            }
        }
        claimable.push(user);
    }
    claimable.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    Ok(claimable)
}

/// Merges each pending user into `user`: every org that provisioned one
/// keeps its role, teams, suspension and SCIM record, now on `user`, and
/// records the claim in its own chain.
async fn claim(carrack: &Carrack, ctx: &Ctx, user: User, issuer: &str, pending: Vec<User>) -> Result<User> {
    for p in pending {
        let details = json!({ "email": user.email, "pending_user": p.id, "issuer": issuer, "source": "scim" });
        carrack.meta.merge_pending_user(&p.id, &user.id, &audit(ctx, None, &user, "user.claim", details)).await?;
    }
    Ok(user)
}

/// Finds or creates the user, then makes them a member: through an
/// invitation to this org for their email if there is one (its role and
/// teams), else, if they are not a member yet, with the role of the org's
/// auto-join domain for their email or the connection's default role. Then
/// syncs teams that follow IdP groups. Every change is audited with the user
/// as the actor.
pub async fn provision(
    carrack: &Carrack,
    ctx: &Ctx,
    org: &Org,
    issuer: &str,
    sign_in: &SignIn,
    default_role: Role,
    profile: Profile,
) -> Result<User> {
    let meta = &carrack.meta;
    let user = user(carrack, ctx, Some(&org.id), issuer, sign_in, &profile).await?;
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
        let role = domain.as_ref().map_or(default_role, |d| d.role);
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

/// Finds or creates a user who signed in through Carrack Cloud, and adds them
/// to every org that auto-joins their verified email's domain. Nothing else
/// grants membership: invitations are accepted explicitly.
pub async fn provision_cloud(
    carrack: &Carrack,
    ctx: &Ctx,
    issuer: &str,
    sign_in: &SignIn,
    profile: Profile,
) -> Result<User> {
    let meta = &carrack.meta;
    let user = user(carrack, ctx, None, issuer, sign_in, &profile).await?;
    for (org_id, role) in meta.domain_orgs(profile.domain()).await? {
        if meta.membership(&org_id, &user.id).await?.is_some() {
            continue;
        }
        let details = json!({ "email": user.email, "role": role, "source": "domain", "domain": profile.domain() });
        meta.set_membership(&org_id, &user.id, role, &audit(ctx, Some(&org_id), &user, "member.add", details)).await?;
    }
    Ok(user)
}
