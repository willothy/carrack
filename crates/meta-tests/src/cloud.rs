use carrack_core::{
    Error,
    auth::{Action, Grant},
    identity::{AutoJoinDomain, CloudLink, Invitation, Role, Team, TeamSource},
    meta::MetaStore,
    model::new_id,
};
use chrono::{Duration, Utc};

use crate::support::{actions, audit, events, org, setup, user};

fn invitation(org_id: &str, email: &str, role: Role, teams: &[&str], expires_in: Duration) -> Invitation {
    Invitation {
        id: new_id(),
        org_id: org_id.into(),
        email: email.into(),
        role,
        teams: teams.iter().map(|t| t.to_string()).collect(),
        created_at: Utc::now(),
        expires_at: Utc::now() + expires_in,
        invited_by: None,
    }
}

/// Invitations are unique per org and email, accepted once, and accepting
/// one joins the org and its teams in one audited step.
pub async fn invitations_accept_once(meta: &dyn MetaStore) {
    let (acme, _) = setup(meta).await;
    let other = org(meta, "other").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let now = Utc::now();
    let grants = vec![Grant { registries: "*".into(), packages: "*".into(), actions: vec![Action::Read] }];
    let team = Team {
        id: new_id(),
        org_id: acme.id.clone(),
        slug: "readers".into(),
        name: "Readers".into(),
        idp_group: None,
        grants,
        created_at: now,
        updated_at: now,
    };
    meta.create_team(&team, &audit(Some(&acme.id), "team.create")).await.unwrap();

    let first = invitation(&acme.id, "ada@acme.dev", Role::Member, &["readers", "gone"], Duration::days(7));
    meta.create_invitation(&first, &audit(Some(&acme.id), "invitation.create")).await.unwrap();
    let duplicate = invitation(&acme.id, "ada@acme.dev", Role::Admin, &[], Duration::days(7));
    let refused = meta.create_invitation(&duplicate, &audit(Some(&acme.id), "invitation.create")).await;
    assert!(matches!(refused, Err(Error::Conflict(_))));
    let elsewhere = invitation(&other.id, "ada@acme.dev", Role::Admin, &[], Duration::days(7));
    meta.create_invitation(&elsewhere, &audit(Some(&other.id), "invitation.create")).await.unwrap();
    let expired = invitation(&other.id, "bob@acme.dev", Role::Member, &[], Duration::seconds(-1));
    meta.create_invitation(&expired, &audit(Some(&other.id), "invitation.create")).await.unwrap();

    let stored = meta.invitation(&first.id).await.unwrap().unwrap();
    assert_eq!((stored.email.as_str(), stored.role, stored.teams.clone()), ("ada@acme.dev", Role::Member, first.teams));
    let listed: Vec<_> = meta.list_invitations(&acme.id).await.unwrap().into_iter().map(|i| i.id).collect();
    assert_eq!(listed, std::slice::from_ref(&first.id));
    let mine: Vec<_> = meta.invitations_for_email("ada@acme.dev").await.unwrap().into_iter().map(|i| i.id).collect();
    assert_eq!(mine, [first.id.clone(), elsewhere.id.clone()]);

    let accept = audit(Some(&acme.id), "invitation.accept");
    let accepted = futures::future::join_all((0..4).map(|_| meta.accept_invitation(&first.id, &ada.id, &accept))).await;
    let roles: Vec<_> = accepted.into_iter().filter_map(|r| r.unwrap()).collect();
    assert_eq!(roles, [Role::Member]);
    assert_eq!(meta.membership(&acme.id, &ada.id).await.unwrap().unwrap().role, Role::Member);
    let teams: Vec<_> =
        meta.user_teams(&acme.id, &ada.id).await.unwrap().into_iter().map(|(t, s)| (t.slug, s)).collect();
    assert_eq!(teams, [("readers".to_owned(), TeamSource::Manual)]);
    assert!(meta.invitation(&first.id).await.unwrap().is_none());
    let acme_events = events(meta, Some(&acme.id)).await;
    assert_eq!(actions(&acme_events).iter().filter(|a| **a == "invitation.accept").count(), 1);

    // A member keeps their role when they accept another invitation.
    meta.set_membership(&other.id, &ada.id, Role::Member, &audit(Some(&other.id), "member.add")).await.unwrap();
    let role = meta.accept_invitation(&elsewhere.id, &ada.id, &audit(Some(&other.id), "invitation.accept")).await;
    assert_eq!(role.unwrap(), Some(Role::Member));

    let bob = user(meta, &acme, "bob@acme.dev").await;
    let late = meta.accept_invitation(&expired.id, &bob.id, &audit(Some(&other.id), "invitation.accept")).await;
    assert_eq!(late.unwrap(), None);
    assert!(meta.membership(&other.id, &bob.id).await.unwrap().is_none());
    assert!(meta.delete_invitation(&expired.id, &audit(Some(&other.id), "invitation.delete")).await.unwrap());
    assert!(!meta.delete_invitation(&expired.id, &audit(Some(&other.id), "invitation.delete")).await.unwrap());
    let other_events = events(meta, Some(&other.id)).await;
    assert_eq!(actions(&other_events).iter().filter(|a| **a == "invitation.delete").count(), 1);
}

pub async fn org_domains_replace(meta: &dyn MetaStore) {
    let (acme, _) = setup(meta).await;
    let other = org(meta, "other").await;
    let domain = |d: &str, role| AutoJoinDomain { domain: d.into(), role };
    let first = [domain("acme.dev", Role::Member), domain("acme.com", Role::Admin)];
    meta.put_org_domains(&acme.id, &first, &audit(Some(&acme.id), "domains.update")).await.unwrap();
    meta.put_org_domains(&other.id, &[domain("acme.dev", Role::Admin)], &audit(Some(&other.id), "domains.update"))
        .await
        .unwrap();
    assert_eq!(meta.org_domains(&acme.id).await.unwrap(), [first[1].clone(), first[0].clone()]);
    let mut orgs = meta.domain_orgs("acme.dev").await.unwrap();
    orgs.sort_by_key(|(_, role)| role.as_str());
    let mut expected = vec![(other.id.clone(), Role::Admin), (acme.id.clone(), Role::Member)];
    expected.sort_by_key(|(_, role)| role.as_str());
    assert_eq!(orgs, expected);

    meta.put_org_domains(&acme.id, &[domain("acme.io", Role::Member)], &audit(Some(&acme.id), "domains.update"))
        .await
        .unwrap();
    assert_eq!(meta.org_domains(&acme.id).await.unwrap(), [domain("acme.io", Role::Member)]);
    assert_eq!(meta.domain_orgs("acme.dev").await.unwrap(), [(other.id.clone(), Role::Admin)]);
    meta.put_org_domains(&acme.id, &[], &audit(Some(&acme.id), "domains.update")).await.unwrap();
    assert!(meta.org_domains(&acme.id).await.unwrap().is_empty());
    assert_eq!(actions(&events(meta, Some(&acme.id)).await).iter().filter(|a| **a == "domains.update").count(), 3);
}

pub async fn cloud_link_replaces(meta: &dyn MetaStore) {
    assert!(meta.cloud_link().await.unwrap().is_none());
    let registered_at = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    let link = CloudLink {
        cloud_url: "https://cloud.carrack.dev".into(),
        token_hash: "h1".into(),
        public_url: "https://registry.acme.dev".into(),
        tenant: "acme".into(),
        issuer: "https://cloud.carrack.dev".into(),
        client_id: "c1".into(),
        client_secret: vec![1, 2, 3],
        private_key: None,
        dashboard_origin: Some("https://acme.carrack.dev".into()),
        registered_at,
    };
    meta.put_cloud_link(&link, &audit(None, "cloud.register")).await.unwrap();
    let stored = meta.cloud_link().await.unwrap().unwrap();
    assert_eq!((stored.client_id.as_str(), stored.client_secret.as_slice()), ("c1", &[1u8, 2, 3][..]));
    assert_eq!(
        (stored.registered_at, stored.dashboard_origin.as_deref()),
        (registered_at, Some("https://acme.carrack.dev"))
    );
    assert_eq!(stored.private_key, None);
    let rotated = CloudLink {
        token_hash: "h2".into(),
        client_id: "c2".into(),
        client_secret: vec![],
        private_key: Some(vec![4, 5]),
        dashboard_origin: None,
        ..link
    };
    meta.put_cloud_link(&rotated, &audit(None, "cloud.register")).await.unwrap();
    let stored = meta.cloud_link().await.unwrap().unwrap();
    assert_eq!((stored.token_hash.as_str(), stored.client_id.as_str(), stored.dashboard_origin), ("h2", "c2", None));
    assert_eq!((stored.client_secret, stored.private_key), (vec![], Some(vec![4, 5])));
    assert_eq!(actions(&events(meta, None).await).iter().filter(|a| **a == "cloud.register").count(), 2);
}

/// An org created with its admin exists only with them: a taken slug or an
/// unknown user leaves nothing behind.
pub async fn orgs_are_created_with_their_admin(meta: &dyn MetaStore) {
    let existing = org(meta, "acme").await;
    let ada = user(meta, &existing, "ada@acme.dev").await;
    let fresh = |slug: &str| carrack_core::model::Org {
        id: new_id(),
        slug: slug.into(),
        name: slug.to_uppercase(),
        created_at: Utc::now(),
    };
    let beta = fresh("beta");
    let created = meta
        .create_org_with_admin(&beta, &ada.id, &audit(None, "org.create"), &audit(Some(&beta.id), "member.add"))
        .await;
    created.unwrap();
    assert_eq!(meta.org_by_slug("beta").await.unwrap().unwrap().id, beta.id);
    assert_eq!(meta.membership(&beta.id, &ada.id).await.unwrap().unwrap().role, Role::Admin);
    assert_eq!(actions(&events(meta, Some(&beta.id)).await), ["member.add"]);

    let taken = fresh("beta");
    let refused = meta
        .create_org_with_admin(&taken, &ada.id, &audit(None, "org.create"), &audit(Some(&taken.id), "member.add"))
        .await;
    assert!(matches!(refused, Err(Error::Conflict(_))));
    assert!(meta.org_by_id(&taken.id).await.unwrap().is_none());

    let orphan = fresh("gamma");
    let failed = meta
        .create_org_with_admin(
            &orphan,
            "no-such-user",
            &audit(None, "org.create"),
            &audit(Some(&orphan.id), "member.add"),
        )
        .await;
    assert!(failed.is_err());
    assert!(meta.org_by_slug("gamma").await.unwrap().is_none(), "the org is not created without its admin");
    assert!(events(meta, Some(&orphan.id)).await.is_empty());
    let instance = actions(&events(meta, None).await).iter().filter(|a| **a == "org.create").count();
    assert_eq!(instance, 2, "only acme and beta were recorded");
}
