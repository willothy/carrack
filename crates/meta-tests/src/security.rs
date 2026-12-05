use chrono::{Duration, Utc};
use gantry_core::{
    Error,
    auth::{Token, TokenKind},
    meta::MetaStore,
    model::new_id,
    security::OrgSecurity,
};

use crate::support::{actions, audit, events, org, setup, user};

pub async fn instance_admins_grant_once_and_revoke(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let ada = user(meta, &org, "ada@acme.dev").await;
    let bob = user(meta, &org, "bob@acme.dev").await;
    assert!(meta.instance_admins().await.unwrap().is_empty());
    assert!(!meta.is_instance_admin(&ada.id).await.unwrap());

    assert!(meta.grant_instance_admin(&bob.id, None, &audit(None, "instance_admin.grant")).await.unwrap());
    assert!(meta.grant_instance_admin(&ada.id, Some(&bob.id), &audit(None, "instance_admin.grant")).await.unwrap());
    assert!(!meta.grant_instance_admin(&ada.id, None, &audit(None, "instance_admin.grant")).await.unwrap());
    let missing = meta.grant_instance_admin(&new_id(), None, &audit(None, "instance_admin.grant")).await;
    assert!(matches!(missing, Err(Error::NotFound(_))), "{missing:?}");

    let admins = meta.instance_admins().await.unwrap();
    let listed: Vec<(&str, Option<&str>)> =
        admins.iter().map(|a| (a.user.email.as_str(), a.granted_by.as_deref())).collect();
    assert_eq!(listed, [("ada@acme.dev", Some(bob.id.as_str())), ("bob@acme.dev", None)], "by email");
    assert!(admins[0].granted_at <= Utc::now());
    assert!(meta.is_instance_admin(&ada.id).await.unwrap());

    assert!(meta.revoke_instance_admin(&ada.id, &audit(None, "instance_admin.revoke")).await.unwrap());
    assert!(!meta.revoke_instance_admin(&ada.id, &audit(None, "instance_admin.revoke")).await.unwrap());
    assert!(!meta.is_instance_admin(&ada.id).await.unwrap());
    let instance = events(meta, None).await;
    let recorded: Vec<&str> = actions(&instance).into_iter().filter(|a| a.starts_with("instance_admin.")).collect();
    assert_eq!(
        recorded,
        ["instance_admin.grant", "instance_admin.grant", "instance_admin.revoke"],
        "one event per change"
    );
}

pub async fn org_security_replaces_per_org(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let globex = org(meta, "globex").await;
    assert!(meta.org_security(&acme.id).await.unwrap().is_none());
    let at = Utc::now();
    let rules = OrgSecurity {
        org_id: acme.id.clone(),
        require_two_factor: true,
        allowed_methods: Some(vec!["github".into(), "sso".into()]),
        updated_at: at,
        updated_by: Some("ada".into()),
    };
    meta.put_org_security(&rules, &audit(Some(&acme.id), "org.security.update")).await.unwrap();
    let stored = meta.org_security(&acme.id).await.unwrap().unwrap();
    assert_eq!((stored.require_two_factor, stored.allowed_methods.clone()), (true, rules.allowed_methods.clone()));
    assert_eq!(
        (stored.updated_at.timestamp_millis(), stored.updated_by.as_deref()),
        (at.timestamp_millis(), Some("ada"))
    );
    assert!(meta.org_security(&globex.id).await.unwrap().is_none(), "per org");

    let relaxed = OrgSecurity {
        require_two_factor: false,
        allowed_methods: None,
        updated_at: at + Duration::minutes(1),
        updated_by: None,
        ..rules
    };
    meta.put_org_security(&relaxed, &audit(Some(&acme.id), "org.security.update")).await.unwrap();
    let stored = meta.org_security(&acme.id).await.unwrap().unwrap();
    assert_eq!((stored.require_two_factor, stored.allowed_methods, stored.updated_by), (false, None, None));
    assert_eq!(actions(&events(meta, Some(&acme.id)).await).iter().filter(|a| **a == "org.security.update").count(), 2);
}

pub async fn user_tokens_cover_every_org(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let globex = org(meta, "globex").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let bob = user(meta, &acme, "bob@acme.dev").await;
    let token = |org_id: Option<&str>, user_id: Option<&str>, kind: TokenKind, name: &str| Token {
        id: new_id(),
        kind,
        org_id: org_id.map(str::to_owned),
        user_id: user_id.map(str::to_owned),
        name: name.into(),
        description: None,
        grants: vec![],
        instance_admin: false,
        allowed_cidrs: vec![],
        expires_at: None,
        created_at: Utc::now(),
        created_by: None,
        last_used_at: None,
        revoked_at: None,
    };
    let session = token(Some(&acme.id), Some(&ada.id), TokenKind::Session, "acme session");
    let cloud = token(None, Some(&ada.id), TokenKind::Session, "cloud session");
    let api = token(Some(&globex.id), Some(&ada.id), TokenKind::Api, "globex token");
    let other = token(Some(&acme.id), Some(&bob.id), TokenKind::Api, "bob's");
    let unbound = token(Some(&acme.id), None, TokenKind::Api, "org-owned");
    for t in [&session, &cloud, &api, &other, &unbound] {
        meta.create_token(t, "hash", &audit(t.org_id.as_deref(), "token.create")).await.unwrap();
    }
    meta.revoke_token(&api.id, &audit(Some(&globex.id), "token.revoke")).await.unwrap();
    let mut names: Vec<String> = meta.user_tokens(&ada.id).await.unwrap().into_iter().map(|t| t.name).collect();
    names.sort();
    assert_eq!(names, ["acme session", "cloud session", "globex token"], "every org, revoked ones included");
    let revoked = meta.user_tokens(&ada.id).await.unwrap().into_iter().find(|t| t.id == api.id).unwrap();
    assert!(revoked.revoked_at.is_some());
    assert!(meta.user_tokens(&new_id()).await.unwrap().is_empty());
}
