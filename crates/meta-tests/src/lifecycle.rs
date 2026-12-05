use carrack_core::{
    Error,
    audit::AuditEvent,
    auth::{Action, Grant, Token, TokenKind},
    identity::{Role, Team, TeamSource, User, UserIdentity},
    meta::MetaStore,
    model::new_id,
    scim::{NewScimMember, ScimGroup, ScimMemberFilter, ScimUser},
};
use chrono::{Duration, Utc};
use serde_json::json;

use crate::support::{actions, audit, events, org, user};

fn token(org_id: Option<&str>, user_id: Option<&str>, kind: TokenKind) -> Token {
    Token {
        id: new_id(),
        kind,
        org_id: org_id.map(str::to_owned),
        user_id: user_id.map(str::to_owned),
        name: "t".into(),
        description: None,
        grants: vec![Grant { registries: "*".into(), packages: "*".into(), actions: vec![Action::Read] }],
        instance_admin: false,
        allowed_cidrs: vec![],
        expires_at: Some(Utc::now() + Duration::days(1)),
        created_at: Utc::now(),
        created_by: None,
        last_used_at: None,
        revoked_at: None,
    }
}

async fn create(meta: &dyn MetaStore, token: Token) -> Token {
    meta.create_token(&token, "hash", &audit(token.org_id.as_deref(), "token.create")).await.unwrap();
    token
}

async fn revoked(meta: &dyn MetaStore, token: &Token) -> bool {
    meta.token(&token.id).await.unwrap().unwrap().0.revoked_at.is_some()
}

/// The `token.revoke` events of a chain, as (target, reason), sorted.
fn revocations(events: &[AuditEvent]) -> Vec<(String, String)> {
    let mut found: Vec<_> = events
        .iter()
        .filter(|e| e.action == "token.revoke")
        .map(|e| (e.target.clone(), e.details["reason"].as_str().unwrap_or_default().to_owned()))
        .collect();
    found.sort();
    found
}

fn scim_user(org_id: &str, user_id: &str, user_name: &str, external_id: Option<&str>) -> ScimUser {
    let now = Utc::now();
    ScimUser {
        id: user_id.into(),
        org_id: org_id.into(),
        user_id: user_id.into(),
        user_name: user_name.into(),
        external_id: external_id.map(str::to_owned),
        attributes: json!({ "name": { "givenName": "Ada" }, "title": "Engineer" }),
        created_at: now,
        updated_at: now,
    }
}

fn pending(email: &str) -> User {
    User {
        id: new_id(),
        email: email.into(),
        name: Some("Pending".into()),
        created_at: Utc::now(),
        last_login_at: None,
        suspended_at: None,
    }
}

pub async fn member_suspension_revokes_their_tokens(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let other = org(meta, "other").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    meta.set_membership(&acme.id, &ada.id, Role::Admin, &audit(Some(&acme.id), "member.add")).await.unwrap();
    meta.set_membership(&other.id, &ada.id, Role::Member, &audit(Some(&other.id), "member.add")).await.unwrap();
    let bound = create(meta, token(Some(&acme.id), Some(&ada.id), TokenKind::Api)).await;
    let session = create(meta, token(Some(&acme.id), Some(&ada.id), TokenKind::Session)).await;
    let server_wide = create(meta, token(None, Some(&ada.id), TokenKind::Session)).await;
    let elsewhere = create(meta, token(Some(&other.id), Some(&ada.id), TokenKind::Api)).await;
    let org_owned = create(meta, token(Some(&acme.id), None, TokenKind::Api)).await;

    let suspend = audit(Some(&acme.id), "member.suspend");
    assert!(meta.set_member_suspended(&acme.id, &ada.id, true, &suspend).await.unwrap());
    let membership = meta.membership(&acme.id, &ada.id).await.unwrap().unwrap();
    assert!(membership.suspended_at.is_some());
    assert_eq!(membership.role, Role::Admin, "suspension keeps the role");
    assert!(revoked(meta, &bound).await && revoked(meta, &session).await);
    for kept in [&server_wide, &elsewhere, &org_owned] {
        assert!(!revoked(meta, kept).await, "only the user's credentials in the org are revoked");
    }
    let chain = events(meta, Some(&acme.id)).await;
    assert_eq!(actions(&chain).iter().filter(|a| **a == "member.suspend").count(), 1);
    let mut expected =
        vec![(bound.id.clone(), "member.suspend".to_owned()), (session.id.clone(), "member.suspend".to_owned())];
    expected.sort();
    assert_eq!(revocations(&chain), expected);
    let revoke = chain.iter().find(|e| e.action == "token.revoke").unwrap();
    assert_eq!(revoke.details["user_id"], ada.id.as_str());
    assert_eq!(revoke.actor, suspend.actor, "revocations carry the suspension's actor");

    let before = events(meta, Some(&acme.id)).await.len();
    assert!(meta.set_member_suspended(&acme.id, &ada.id, true, &suspend).await.unwrap());
    assert_eq!(events(meta, Some(&acme.id)).await.len(), before, "suspending again changes nothing");
    assert!(meta.list_members(&acme.id).await.unwrap()[0].0.suspended_at.is_some());
    assert!(meta.user_memberships(&ada.id).await.unwrap().iter().any(|m| m.suspended_at.is_some()));

    let reactivate = audit(Some(&acme.id), "member.reactivate");
    assert!(meta.set_member_suspended(&acme.id, &ada.id, false, &reactivate).await.unwrap());
    assert!(meta.membership(&acme.id, &ada.id).await.unwrap().unwrap().suspended_at.is_none());
    assert!(revoked(meta, &bound).await, "reactivating does not restore revoked tokens");
    assert_eq!(actions(&events(meta, Some(&acme.id)).await).last(), Some(&"member.reactivate"));

    assert!(!meta.set_member_suspended(&acme.id, "nobody", true, &suspend).await.unwrap());
}

pub async fn removing_a_member_revokes_their_tokens(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let member = NewScimMember {
        user: ada.clone(),
        create_user: false,
        role: Role::Member,
        suspended: false,
        scim: scim_user(&acme.id, &ada.id, "Ada", None),
    };
    meta.create_scim_member(&member, &audit(Some(&acme.id), "member.add")).await.unwrap();
    let bound = create(meta, token(Some(&acme.id), Some(&ada.id), TokenKind::Api)).await;
    assert!(meta.remove_membership(&acme.id, &ada.id, &audit(Some(&acme.id), "member.remove")).await.unwrap());
    assert!(revoked(meta, &bound).await);
    assert_eq!(revocations(&events(meta, Some(&acme.id)).await), vec![(bound.id.clone(), "member.remove".to_owned())]);
    meta.set_membership(&acme.id, &ada.id, Role::Member, &audit(Some(&acme.id), "member.add")).await.unwrap();
    let again = meta.scim_members(&acme.id, &ScimMemberFilter::UserId(ada.id.clone())).await.unwrap();
    assert!(again[0].scim.is_none(), "removing the member deleted their SCIM record");
    assert!(again[0].membership.suspended_at.is_none());
}

pub async fn user_suspension_and_deletion(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let other = org(meta, "other").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let bob = user(meta, &acme, "bob@acme.dev").await;
    for org in [&acme, &other] {
        meta.set_membership(&org.id, &ada.id, Role::Member, &audit(Some(&org.id), "member.add")).await.unwrap();
    }
    let in_acme = create(meta, token(Some(&acme.id), Some(&ada.id), TokenKind::Api)).await;
    let in_other = create(meta, token(Some(&other.id), Some(&ada.id), TokenKind::Api)).await;
    let session = create(meta, token(None, Some(&ada.id), TokenKind::Session)).await;
    let bobs = create(meta, token(Some(&acme.id), Some(&bob.id), TokenKind::Api)).await;

    assert!(meta.set_user_suspended(&ada.id, true, &audit(None, "user.suspend")).await.unwrap());
    assert!(meta.user(&ada.id).await.unwrap().unwrap().suspended_at.is_some());
    assert!(revoked(meta, &in_acme).await && revoked(meta, &in_other).await && revoked(meta, &session).await);
    assert!(!revoked(meta, &bobs).await);
    assert_eq!(
        revocations(&events(meta, Some(&other.id)).await),
        vec![(in_other.id.clone(), "user.suspend".to_owned())]
    );
    assert_eq!(revocations(&events(meta, None).await), vec![(session.id.clone(), "user.suspend".to_owned())]);
    assert!(meta.membership(&acme.id, &ada.id).await.unwrap().unwrap().suspended_at.is_none());
    let count = events(meta, None).await.len();
    assert!(meta.set_user_suspended(&ada.id, true, &audit(None, "user.suspend")).await.unwrap());
    assert_eq!(events(meta, None).await.len(), count, "suspending again changes nothing");
    assert!(meta.set_user_suspended(&ada.id, false, &audit(None, "user.reactivate")).await.unwrap());
    assert!(meta.user(&ada.id).await.unwrap().unwrap().suspended_at.is_none());
    assert!(!meta.set_user_suspended("nobody", true, &audit(None, "user.suspend")).await.unwrap());

    let fresh = create(meta, token(Some(&acme.id), Some(&ada.id), TokenKind::Api)).await;
    assert!(meta.delete_user(&ada.id, &audit(None, "user.delete")).await.unwrap());
    assert!(meta.user(&ada.id).await.unwrap().is_none());
    assert!(meta.user_by_identity("https://idp", "ada@acme.dev").await.unwrap().is_none());
    assert!(meta.user_memberships(&ada.id).await.unwrap().is_empty());
    assert!(revoked(meta, &fresh).await);
    for org in [&acme, &other] {
        let chain = events(meta, Some(&org.id)).await;
        let removed = chain.iter().find(|e| e.action == "member.remove").expect("a member.remove in each org");
        assert_eq!(
            (removed.target.as_str(), removed.details["reason"].as_str()),
            (ada.id.as_str(), Some("user.delete"))
        );
    }
    assert!(!meta.delete_user(&ada.id, &audit(None, "user.delete")).await.unwrap());
    let emails: Vec<String> = meta.list_users().await.unwrap().into_iter().map(|u| u.email).collect();
    assert_eq!(emails, ["bob@acme.dev"]);
}

pub async fn scim_members_provision_and_link(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let other = org(meta, "other").await;
    let ada = pending("ada@acme.dev");
    let member = NewScimMember {
        user: ada.clone(),
        create_user: true,
        role: Role::Member,
        suspended: true,
        scim: scim_user(&acme.id, &ada.id, "Ada@Acme.dev", Some("ext-1")),
    };
    meta.create_scim_member(&member, &audit(Some(&acme.id), "member.add")).await.unwrap();
    assert_eq!(meta.users_by_email("ada@acme.dev").await.unwrap()[0].1, Vec::<String>::new());

    let all = meta.scim_members(&acme.id, &ScimMemberFilter::All).await.unwrap();
    assert_eq!(all.len(), 1);
    assert!(!all[0].linked && all[0].membership.suspended_at.is_some());
    let stored = all[0].scim.clone().unwrap();
    assert_eq!((stored.user_name.as_str(), stored.external_id.as_deref()), ("Ada@Acme.dev", Some("ext-1")));
    assert_eq!(stored.attributes, member.scim.attributes);
    for filter in [
        ScimMemberFilter::UserName("ada@ACME.dev".into()),
        ScimMemberFilter::ExternalId("ext-1".into()),
        ScimMemberFilter::Email("ada@acme.dev".into()),
        ScimMemberFilter::UserId(ada.id.clone()),
    ] {
        assert_eq!(meta.scim_members(&acme.id, &filter).await.unwrap().len(), 1, "{filter:?}");
    }
    assert!(meta.scim_members(&acme.id, &ScimMemberFilter::ExternalId("EXT-1".into())).await.unwrap().is_empty());
    assert!(meta.scim_members(&other.id, &ScimMemberFilter::All).await.unwrap().is_empty());

    let bob = user(meta, &acme, "bob@acme.dev").await;
    meta.set_membership(&acme.id, &bob.id, Role::Member, &audit(Some(&acme.id), "member.add")).await.unwrap();
    let by_email = meta.scim_members(&acme.id, &ScimMemberFilter::UserName("BOB@acme.dev".into())).await.unwrap();
    assert!(by_email[0].scim.is_none() && by_email[0].linked, "a member without a record matches by email");

    let carol = pending("carol@acme.dev");
    let clash = NewScimMember {
        user: carol.clone(),
        create_user: true,
        role: Role::Member,
        suspended: false,
        scim: scim_user(&acme.id, &carol.id, "ada@acme.dev", None),
    };
    let result = meta.create_scim_member(&clash, &audit(Some(&acme.id), "member.add")).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
    assert!(meta.users_by_email("carol@acme.dev").await.unwrap().is_empty(), "a refused create changes nothing");
    let twice = NewScimMember {
        user: bob.clone(),
        create_user: false,
        role: Role::Member,
        suspended: false,
        scim: scim_user(&acme.id, &bob.id, "bob", None),
    };
    let result = meta.create_scim_member(&twice, &audit(Some(&acme.id), "member.add")).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "already a member: {result:?}");

    let renamed = ScimUser { user_name: "ada.l@acme.dev".into(), ..stored.clone() };
    meta.put_scim_user(&renamed, &audit(Some(&acme.id), "member.update")).await.unwrap();
    assert!(meta.scim_members(&acme.id, &ScimMemberFilter::UserName("ada@acme.dev".into())).await.unwrap().is_empty());
    let taken = scim_user(&acme.id, &bob.id, "ADA.L@acme.dev", None);
    let result = meta.put_scim_user(&taken, &audit(Some(&acme.id), "member.update")).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
    let outsider = scim_user(&other.id, &bob.id, "bob", None);
    let result = meta.put_scim_user(&outsider, &audit(Some(&other.id), "member.update")).await;
    assert!(matches!(result, Err(Error::NotFound(_))), "{result:?}");
    meta.put_scim_user(&scim_user(&acme.id, &bob.id, "bob", None), &audit(Some(&acme.id), "member.update"))
        .await
        .unwrap();

    let identity = UserIdentity {
        issuer: "https://idp".into(),
        subject: "ada".into(),
        user_id: ada.id.clone(),
        created_at: Utc::now(),
    };
    meta.add_user_identity(&identity, &audit(Some(&acme.id), "user.link")).await.unwrap();
    assert_eq!(meta.user_by_identity("https://idp", "ada").await.unwrap().unwrap().id, ada.id);
    assert_eq!(meta.users_by_email("ada@acme.dev").await.unwrap()[0].1, vec!["https://idp".to_owned()]);
    assert!(meta.scim_members(&acme.id, &ScimMemberFilter::UserId(ada.id.clone())).await.unwrap()[0].linked);
    let taken = UserIdentity { user_id: bob.id.clone(), ..identity };
    let result = meta.add_user_identity(&taken, &audit(Some(&acme.id), "user.link")).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");

    let chain = events(meta, Some(&acme.id)).await;
    let chain: Vec<&str> = actions(&chain).into_iter().filter(|a| *a != "user.create").collect();
    assert_eq!(chain, ["member.add", "member.add", "member.update", "member.update", "user.link"]);
}

pub async fn scim_groups_follow_their_teams(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let now = Utc::now();
    let team = Team {
        id: new_id(),
        org_id: acme.id.clone(),
        slug: "eng".into(),
        name: "Engineering".into(),
        idp_group: None,
        grants: vec![],
        created_at: now,
        updated_at: now,
    };
    meta.create_team(&team, &audit(Some(&acme.id), "team.create")).await.unwrap();
    let group = ScimGroup {
        team_id: team.id.clone(),
        org_id: acme.id.clone(),
        external_id: Some("g1".into()),
        created_at: now,
        updated_at: now,
    };
    meta.put_scim_group(&group, &audit(Some(&acme.id), "team.update")).await.unwrap();
    assert_eq!(meta.scim_groups(&acme.id).await.unwrap()[0].external_id.as_deref(), Some("g1"));
    let changed = ScimGroup { external_id: None, ..group.clone() };
    meta.put_scim_group(&changed, &audit(Some(&acme.id), "team.update")).await.unwrap();
    let stored = meta.scim_groups(&acme.id).await.unwrap();
    assert_eq!((stored.len(), stored[0].external_id.as_deref()), (1, None));
    let ada = user(meta, &acme, "ada@acme.dev").await;
    meta.set_membership(&acme.id, &ada.id, Role::Member, &audit(Some(&acme.id), "member.add")).await.unwrap();
    meta.add_team_member(&team.id, &ada.id, TeamSource::Scim, &audit(Some(&acme.id), "team.member.add")).await.unwrap();
    assert_eq!(meta.team_members(&team.id).await.unwrap()[0].source, TeamSource::Scim);
    meta.delete_team(&team.id, &audit(Some(&acme.id), "team.delete")).await.unwrap();
    assert!(meta.scim_groups(&acme.id).await.unwrap().is_empty());
}

pub async fn pending_users_merge_into_the_person(meta: &dyn MetaStore) {
    let a = org(meta, "a").await;
    let b = org(meta, "b").await;
    let person = user(meta, &a, "ada@acme.dev").await;
    meta.set_membership(&b.id, &person.id, Role::Admin, &audit(Some(&b.id), "member.add")).await.unwrap();
    let now = Utc::now();
    let team = Team {
        id: new_id(),
        org_id: b.id.clone(),
        slug: "eng".into(),
        name: "Eng".into(),
        idp_group: None,
        grants: vec![],
        created_at: now,
        updated_at: now,
    };
    meta.create_team(&team, &audit(Some(&b.id), "team.create")).await.unwrap();
    let mut pending_ids = Vec::new();
    for (org, role) in [(&a, Role::Admin), (&b, Role::Member)] {
        let pending = pending("ada@acme.dev");
        let member = NewScimMember {
            user: pending.clone(),
            create_user: true,
            role,
            suspended: true,
            scim: scim_user(&org.id, &pending.id, "ada@acme.dev", Some(org.slug.as_str())),
        };
        meta.create_scim_member(&member, &audit(Some(&org.id), "member.add")).await.unwrap();
        pending_ids.push(pending.id);
    }
    let source = TeamSource::Scim;
    meta.add_team_member(&team.id, &pending_ids[1], source, &audit(Some(&b.id), "team.member.add")).await.unwrap();

    assert!(meta.merge_pending_user(&pending_ids[0], &person.id, &audit(None, "user.claim")).await.unwrap());
    let joined = meta.membership(&a.id, &person.id).await.unwrap().unwrap();
    assert_eq!((joined.role, joined.suspended_at.is_some()), (Role::Admin, true), "the org's role and suspension move");
    let found = meta.scim_members(&a.id, &ScimMemberFilter::ExternalId("a".into())).await.unwrap();
    assert_eq!(found[0].user.id, person.id, "the SCIM record moves");
    assert!(meta.user(&pending_ids[0]).await.unwrap().is_none());
    assert_eq!(actions(&events(meta, Some(&a.id)).await).last(), Some(&"user.claim"));

    assert!(meta.merge_pending_user(&pending_ids[1], &person.id, &audit(None, "user.claim")).await.unwrap());
    let kept = meta.membership(&b.id, &person.id).await.unwrap().unwrap();
    assert_eq!(
        (kept.role, kept.suspended_at.is_some()),
        (Role::Admin, true),
        "an existing role stays; suspension wins"
    );
    assert_eq!(
        meta.scim_members(&b.id, &ScimMemberFilter::UserId(person.id.clone())).await.unwrap()[0]
            .scim
            .as_ref()
            .unwrap()
            .external_id
            .as_deref(),
        Some("b")
    );
    assert_eq!(meta.team_members(&team.id).await.unwrap()[0].user.id, person.id);
    assert_eq!(meta.users_by_email("ada@acme.dev").await.unwrap().len(), 1);
    assert_eq!(actions(&events(meta, Some(&b.id)).await).last(), Some(&"user.claim"));

    assert!(!meta.merge_pending_user(&pending_ids[0], &person.id, &audit(None, "user.claim")).await.unwrap());
    let result = meta.merge_pending_user(&person.id, &pending_ids[1], &audit(None, "user.claim")).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
}
