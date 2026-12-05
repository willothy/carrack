use carrack_core::{
    Error,
    auth::{Action, Grant},
    identity::{Role, Team, TeamSource, User, UserIdentity},
    meta::MetaStore,
    model::new_id,
};
use chrono::Utc;

use crate::support::{actions, audit, events, org, setup, user};

fn team(org_id: &str, slug: &str) -> Team {
    let now = Utc::now();
    Team {
        id: new_id(),
        org_id: org_id.into(),
        slug: slug.into(),
        name: slug.to_uppercase(),
        idp_group: Some("eng".into()),
        grants: vec![Grant { registries: "*".into(), packages: "*".into(), actions: vec![Action::Read] }],
        created_at: now,
        updated_at: now,
    }
}

pub async fn users_memberships_and_teams(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let other = crate::support::org(meta, "other").await;
    let now = Utc::now();
    let user = User {
        id: new_id(),
        email: "ada@acme.dev".into(),
        name: Some("Ada".into()),
        created_at: now,
        last_login_at: Some(now),
        suspended_at: None,
    };
    let identity = UserIdentity {
        issuer: "https://idp".into(),
        subject: "sub-1".into(),
        user_id: user.id.clone(),
        created_at: now,
    };
    meta.create_user(&user, &identity, &audit(Some(&org.id), "user.create")).await.unwrap();
    assert_eq!(meta.user_by_identity("https://idp", "sub-1").await.unwrap().unwrap().id, user.id);
    assert!(meta.user_by_identity("https://other", "sub-1").await.unwrap().is_none());
    let again = User { id: new_id(), ..user.clone() };
    let duplicate = UserIdentity { user_id: again.id.clone(), ..identity.clone() };
    assert!(matches!(meta.create_user(&again, &duplicate, &audit(None, "user.create")).await, Err(Error::Conflict(_))));
    assert!(meta.user(&again.id).await.unwrap().is_none());

    let renamed = User { email: "ada@acme.com".into(), name: None, ..user.clone() };
    meta.update_user(&renamed, Some(&audit(Some(&org.id), "user.update"))).await.unwrap();
    let stored = meta.user(&user.id).await.unwrap().unwrap();
    assert_eq!((stored.email.as_str(), stored.name.as_deref()), ("ada@acme.com", None));
    assert_eq!(stored.last_login_at.map(|t| t.timestamp_millis()), Some(now.timestamp_millis()));

    let bob = crate::support::user(meta, &org, "bob@acme.dev").await;
    meta.set_membership(&org.id, &user.id, Role::Member, &audit(Some(&org.id), "member.add")).await.unwrap();
    meta.set_membership(&org.id, &user.id, Role::Admin, &audit(Some(&org.id), "member.update")).await.unwrap();
    meta.set_membership(&org.id, &bob.id, Role::Member, &audit(Some(&org.id), "member.add")).await.unwrap();
    meta.set_membership(&other.id, &user.id, Role::Member, &audit(Some(&other.id), "member.add")).await.unwrap();
    assert_eq!(meta.membership(&org.id, &user.id).await.unwrap().unwrap().role, Role::Admin);
    let members = meta.list_members(&org.id).await.unwrap();
    let emails: Vec<_> = members.iter().map(|(m, u)| (u.email.as_str(), m.role)).collect();
    assert_eq!(emails, [("ada@acme.com", Role::Admin), ("bob@acme.dev", Role::Member)]);
    let orgs: Vec<_> = meta.user_memberships(&user.id).await.unwrap().into_iter().map(|m| m.org_id).collect();
    assert_eq!(orgs, [org.id.clone(), other.id.clone()]);

    let platform = team(&org.id, "platform");
    meta.create_team(&platform, &audit(Some(&org.id), "team.create")).await.unwrap();
    let elsewhere = team(&other.id, "platform");
    meta.create_team(&elsewhere, &audit(Some(&other.id), "team.create")).await.unwrap();
    meta.add_team_member(&platform.id, &user.id, TeamSource::Idp, &audit(Some(&org.id), "team.member.add"))
        .await
        .unwrap();
    meta.add_team_member(&elsewhere.id, &user.id, TeamSource::Manual, &audit(Some(&other.id), "team.member.add"))
        .await
        .unwrap();
    let teams = meta.user_teams(&org.id, &user.id).await.unwrap();
    assert_eq!(teams.iter().map(|(t, s)| (t.slug.as_str(), *s)).collect::<Vec<_>>(), [("platform", TeamSource::Idp)]);
    assert_eq!(teams[0].0.grants[0].actions, [Action::Read]);
    assert_eq!(meta.team_members(&platform.id).await.unwrap()[0].user.id, user.id);

    assert!(meta.remove_membership(&org.id, &user.id, &audit(Some(&org.id), "member.remove")).await.unwrap());
    assert!(meta.membership(&org.id, &user.id).await.unwrap().is_none());
    assert!(meta.user_teams(&org.id, &user.id).await.unwrap().is_empty());
    assert_eq!(meta.user_teams(&other.id, &user.id).await.unwrap().len(), 1);
    assert!(meta.membership(&other.id, &user.id).await.unwrap().is_some());
}

pub async fn teams_update_and_cascade(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let bob = user(meta, &acme, "bob@acme.dev").await;
    let web = team(&acme.id, "web");
    let api = team(&acme.id, "api");
    meta.create_team(&web, &audit(Some(&acme.id), "team.create")).await.unwrap();
    meta.create_team(&api, &audit(Some(&acme.id), "team.create")).await.unwrap();
    let duplicate = Team { id: new_id(), ..web.clone() };
    assert!(matches!(meta.create_team(&duplicate, &audit(Some(&acme.id), "x")).await, Err(Error::Conflict(_))));
    let slugs: Vec<_> = meta.list_teams(&acme.id).await.unwrap().into_iter().map(|t| t.slug).collect();
    assert_eq!(slugs, ["api", "web"]);

    let updated = Team { name: "Web Platform".into(), idp_group: None, grants: vec![], ..web.clone() };
    meta.update_team(&updated, &audit(Some(&acme.id), "team.update")).await.unwrap();
    let stored = meta.team(&acme.id, "web").await.unwrap().unwrap();
    assert_eq!((stored.name.as_str(), stored.idp_group.as_deref(), stored.grants.len()), ("Web Platform", None, 0));
    let missing = Team { id: "nope".into(), ..updated.clone() };
    assert!(matches!(meta.update_team(&missing, &audit(Some(&acme.id), "team.update")).await, Err(Error::NotFound(_))));

    for user in [&bob, &ada] {
        meta.add_team_member(&web.id, &user.id, TeamSource::Manual, &audit(Some(&acme.id), "team.member.add"))
            .await
            .unwrap();
    }
    meta.add_team_member(&web.id, &ada.id, TeamSource::Idp, &audit(Some(&acme.id), "team.member.update"))
        .await
        .unwrap();
    let members: Vec<_> =
        meta.team_members(&web.id).await.unwrap().into_iter().map(|m| (m.user.email, m.source, m.team_id)).collect();
    assert_eq!(
        members,
        [
            ("ada@acme.dev".to_owned(), TeamSource::Idp, web.id.clone()),
            ("bob@acme.dev".to_owned(), TeamSource::Manual, web.id.clone())
        ]
    );
    assert!(meta.remove_team_member(&web.id, &bob.id, &audit(Some(&acme.id), "team.member.remove")).await.unwrap());
    assert!(!meta.remove_team_member(&web.id, &bob.id, &audit(Some(&acme.id), "team.member.remove")).await.unwrap());

    meta.delete_team(&web.id, &audit(Some(&acme.id), "team.delete")).await.unwrap();
    assert!(meta.team(&acme.id, "web").await.unwrap().is_none());
    assert!(meta.team_members(&web.id).await.unwrap().is_empty());
    assert!(meta.user_teams(&acme.id, &ada.id).await.unwrap().is_empty());
    assert_eq!(
        actions(&events(meta, Some(&acme.id)).await),
        [
            "user.create",
            "user.create",
            "team.create",
            "team.create",
            "team.update",
            "team.member.add",
            "team.member.add",
            "team.member.update",
            "team.member.remove",
            "team.delete",
        ]
    );
}

pub async fn identity_subjects_at_one_issuer(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let ada = user(meta, &org, "ada@acme.dev").await;
    let bob = user(meta, &org, "bob@acme.dev").await;
    let cloud = UserIdentity {
        issuer: "https://cloud".into(),
        subject: "cloud-ada".into(),
        user_id: ada.id.clone(),
        created_at: Utc::now(),
    };
    meta.add_user_identity(&cloud, &audit(None, "user.identity")).await.unwrap();

    let ids = [ada.id.clone(), bob.id.clone(), new_id()];
    let found = meta.identity_subjects("https://cloud", &ids).await.unwrap();
    assert_eq!(found, [(ada.id.clone(), "cloud-ada".to_owned())]);
    let mut at_idp = meta.identity_subjects("https://idp", &ids).await.unwrap();
    at_idp.sort();
    let mut expected = vec![(ada.id.clone(), "ada@acme.dev".to_owned()), (bob.id.clone(), "bob@acme.dev".to_owned())];
    expected.sort();
    assert_eq!(at_idp, expected);
    assert!(meta.identity_subjects("https://cloud", &[]).await.unwrap().is_empty());
}
