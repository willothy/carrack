use carrack_core::{
    auth::{Action, Grant, Token, TokenKind},
    meta::MetaStore,
    model::new_id,
};
use chrono::{Duration, Utc};

use crate::support::{actions, audit, events, org, user};

fn token(org_id: Option<&str>, user_id: Option<&str>, kind: TokenKind) -> Token {
    Token {
        id: new_id(),
        kind,
        org_id: org_id.map(str::to_owned),
        user_id: user_id.map(str::to_owned),
        name: "ci".into(),
        description: Some("deploys".into()),
        grants: vec![Grant {
            registries: "web-*".into(),
            packages: "*".into(),
            actions: vec![Action::Read, Action::Write],
        }],
        instance_admin: org_id.is_none(),
        allowed_cidrs: vec!["10.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
        expires_at: Some(Utc::now() + Duration::days(30)),
        created_at: Utc::now(),
        created_by: Some("tester".into()),
        last_used_at: None,
        revoked_at: None,
    }
}

pub async fn tokens_round_trip(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let ada = user(meta, &acme, "ada@acme.dev").await;
    let api = token(Some(&acme.id), None, TokenKind::Api);
    meta.create_token(&api, "hash-api", &audit(Some(&acme.id), "token.create")).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let session =
        Token { expires_at: None, allowed_cidrs: vec![], ..token(Some(&acme.id), Some(&ada.id), TokenKind::Session) };
    meta.create_token(&session, "hash-session", &audit(Some(&acme.id), "token.create")).await.unwrap();
    let instance = token(None, None, TokenKind::Api);
    meta.create_token(&instance, "hash-instance", &audit(None, "token.create")).await.unwrap();

    let (stored, hash) = meta.token(&api.id).await.unwrap().unwrap();
    assert_eq!(hash, "hash-api");
    assert_eq!(stored.kind, TokenKind::Api);
    assert_eq!((stored.org_id.as_deref(), stored.user_id.as_deref()), (Some(acme.id.as_str()), None));
    assert_eq!((stored.name.as_str(), stored.description.as_deref()), ("ci", Some("deploys")));
    assert_eq!(stored.grants.len(), 1);
    assert_eq!(stored.grants[0].registries, "web-*");
    assert_eq!(stored.grants[0].actions, [Action::Read, Action::Write]);
    assert!(!stored.instance_admin);
    assert_eq!(stored.allowed_cidrs, api.allowed_cidrs);
    assert_eq!(stored.expires_at.map(|t| t.timestamp_millis()), api.expires_at.map(|t| t.timestamp_millis()));
    assert_eq!(stored.created_by.as_deref(), Some("tester"));
    assert_eq!((stored.last_used_at, stored.revoked_at), (None, None));

    let (stored, _) = meta.token(&session.id).await.unwrap().unwrap();
    assert_eq!(
        (stored.kind, stored.user_id.as_deref(), stored.expires_at),
        (TokenKind::Session, Some(ada.id.as_str()), None)
    );
    assert!(meta.token("nope").await.unwrap().is_none());

    let org_tokens: Vec<_> = meta.list_tokens(Some(&acme.id)).await.unwrap().into_iter().map(|t| t.id).collect();
    assert_eq!(org_tokens, [api.id.clone(), session.id.clone()]);
    let instance_tokens: Vec<_> = meta.list_tokens(None).await.unwrap().into_iter().map(|t| t.id).collect();
    assert_eq!(instance_tokens, std::slice::from_ref(&instance.id));
    assert!(meta.token(&instance.id).await.unwrap().unwrap().0.instance_admin);

    let used = Utc::now();
    meta.touch_token(&api.id, used).await.unwrap();
    let touched = meta.token(&api.id).await.unwrap().unwrap().0.last_used_at.unwrap();
    assert_eq!(touched.timestamp_millis(), used.timestamp_millis());

    assert!(meta.revoke_token(&api.id, &audit(Some(&acme.id), "token.revoke")).await.unwrap());
    assert!(!meta.revoke_token(&api.id, &audit(Some(&acme.id), "token.revoke")).await.unwrap());
    assert!(meta.token(&api.id).await.unwrap().unwrap().0.revoked_at.is_some());
    assert_eq!(
        actions(&events(meta, Some(&acme.id)).await),
        ["user.create", "token.create", "token.create", "token.revoke"]
    );
}

pub async fn secrets_are_stable(meta: &dyn MetaStore) {
    let first = meta.secret("k", vec![1, 2, 3, 0, 255]).await.unwrap();
    let second = meta.secret("k", vec![9]).await.unwrap();
    assert_eq!(first, vec![1, 2, 3, 0, 255]);
    assert_eq!(second, first);
    assert_eq!(meta.secret("other", vec![]).await.unwrap(), Vec::<u8>::new());
}
