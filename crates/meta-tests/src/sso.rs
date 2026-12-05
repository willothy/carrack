use std::collections::BTreeMap;

use chrono::{Duration, Utc};
use gantry_core::{
    auth::{Action, Grant},
    identity::{Role, SsoCode, SsoConnection, SsoState, TrustPolicy},
    meta::MetaStore,
    model::new_id,
};

use crate::support::{audit, org, setup, user};

pub async fn sso_connections_replace(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let created = Utc::now();
    let connection = SsoConnection {
        org_id: org.id.clone(),
        issuer: "https://idp.example".into(),
        client_id: "gantry".into(),
        client_secret: vec![0, 1, 2, 254, 255],
        scopes: vec!["openid".into(), "email".into()],
        groups_claim: Some("groups".into()),
        allowed_domains: vec!["acme.dev".into()],
        default_role: Role::Member,
        created_at: created,
        updated_at: created,
    };
    meta.put_sso_connection(&connection, &audit(Some(&org.id), "sso.put")).await.unwrap();
    let stored = meta.sso_connection(&org.id).await.unwrap().unwrap();
    assert_eq!(stored.client_secret, connection.client_secret);
    assert_eq!(
        (stored.scopes, stored.allowed_domains),
        (connection.scopes.clone(), connection.allowed_domains.clone())
    );
    assert_eq!((stored.groups_claim.as_deref(), stored.default_role), (Some("groups"), Role::Member));

    let replaced = SsoConnection {
        issuer: "https://other.example".into(),
        groups_claim: None,
        default_role: Role::Admin,
        created_at: created + Duration::hours(1),
        updated_at: created + Duration::hours(1),
        ..connection.clone()
    };
    meta.put_sso_connection(&replaced, &audit(Some(&org.id), "sso.put")).await.unwrap();
    let stored = meta.sso_connection(&org.id).await.unwrap().unwrap();
    assert_eq!(
        (stored.issuer.as_str(), stored.groups_claim, stored.default_role),
        ("https://other.example", None, Role::Admin)
    );
    assert_eq!(stored.created_at.timestamp_millis(), created.timestamp_millis());
    assert_eq!(stored.updated_at.timestamp_millis(), replaced.updated_at.timestamp_millis());

    assert!(meta.delete_sso_connection(&org.id, &audit(Some(&org.id), "sso.delete")).await.unwrap());
    assert!(!meta.delete_sso_connection(&org.id, &audit(Some(&org.id), "sso.delete")).await.unwrap());
    assert!(meta.sso_connection(&org.id).await.unwrap().is_none());
}

fn state(org_id: Option<&str>, id: &str, expires_in: Duration) -> SsoState {
    SsoState {
        id: id.into(),
        org_id: org_id.map(str::to_owned),
        nonce: "n".into(),
        idp_verifier: "v".into(),
        redirect_uri: "http://localhost:3000/cb".into(),
        client_state: "cs".into(),
        code_challenge: "cc".into(),
        expires_at: Utc::now() + expires_in,
    }
}

pub async fn sso_states_and_codes_are_single_use(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let ada = user(meta, &org, "ada@acme.dev").await;
    meta.create_sso_state(&state(Some(&org.id), "s1", Duration::minutes(5))).await.unwrap();
    let taken = meta.take_sso_state("s1").await.unwrap().unwrap();
    assert_eq!(
        (taken.org_id.as_deref(), taken.nonce.as_str(), taken.idp_verifier.as_str(), taken.redirect_uri.as_str()),
        (Some(org.id.as_str()), "n", "v", "http://localhost:3000/cb")
    );
    assert_eq!((taken.client_state.as_str(), taken.code_challenge.as_str()), ("cs", "cc"));
    assert!(meta.take_sso_state("s1").await.unwrap().is_none());
    meta.create_sso_state(&state(Some(&org.id), "s2", Duration::seconds(-1))).await.unwrap();
    assert!(meta.take_sso_state("s2").await.unwrap().is_none());
    assert!(meta.take_sso_state("missing").await.unwrap().is_none());

    let code = SsoCode {
        id: "c1".into(),
        org_id: Some(org.id.clone()),
        user_id: ada.id.clone(),
        code_challenge: "cc".into(),
        expires_at: Utc::now() + Duration::minutes(1),
    };
    meta.create_sso_code(&code).await.unwrap();
    let taken = meta.take_sso_code("c1").await.unwrap().unwrap();
    assert_eq!((taken.user_id.as_str(), taken.code_challenge.as_str()), (ada.id.as_str(), "cc"));
    assert!(meta.take_sso_code("c1").await.unwrap().is_none());
    let expired = SsoCode { id: "c2".into(), expires_at: Utc::now() - Duration::seconds(1), ..code };
    meta.create_sso_code(&expired).await.unwrap();
    assert!(meta.take_sso_code("c2").await.unwrap().is_none());

    // Sign-ins through Gantry Cloud have no org.
    meta.create_sso_state(&state(None, "s3", Duration::minutes(5))).await.unwrap();
    assert_eq!(meta.take_sso_state("s3").await.unwrap().unwrap().org_id, None);
    let serverwide =
        SsoCode { id: "c3".into(), org_id: None, expires_at: Utc::now() + Duration::minutes(1), ..expired };
    meta.create_sso_code(&serverwide).await.unwrap();
    let taken = meta.take_sso_code("c3").await.unwrap().unwrap();
    assert_eq!((taken.org_id, taken.user_id), (None, ada.id));
}

/// Racing redemptions of one state or code: exactly one wins.
pub async fn concurrent_takes_redeem_once(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let ada = user(meta, &org, "ada@acme.dev").await;
    meta.create_sso_state(&state(Some(&org.id), "s", Duration::minutes(5))).await.unwrap();
    let code = SsoCode {
        id: "c".into(),
        org_id: Some(org.id.clone()),
        user_id: ada.id.clone(),
        code_challenge: "cc".into(),
        expires_at: Utc::now() + Duration::minutes(1),
    };
    meta.create_sso_code(&code).await.unwrap();
    let states = futures::future::join_all((0..8).map(|_| meta.take_sso_state("s"))).await;
    assert_eq!(states.into_iter().filter(|s| s.as_ref().unwrap().is_some()).count(), 1);
    let codes = futures::future::join_all((0..8).map(|_| meta.take_sso_code("c"))).await;
    assert_eq!(codes.into_iter().filter(|c| c.as_ref().unwrap().is_some()).count(), 1);
}

pub async fn trust_policies_are_scoped_to_their_org(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let zeta = org(meta, "zeta").await;
    let policy = |name: &str, org_id: &str| TrustPolicy {
        id: new_id(),
        org_id: org_id.into(),
        name: name.into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        audience: None,
        claims: BTreeMap::from([("repository".into(), "acme/*".into()), ("ref".into(), "refs/heads/main".into())]),
        grants: vec![Grant { registries: "npm".into(), packages: "@acme/*".into(), actions: vec![Action::Write] }],
        ttl_seconds: 900,
        created_at: Utc::now(),
        created_by: Some("ada".into()),
    };
    let deploy = policy("deploy", &acme.id);
    meta.create_trust_policy(&deploy, &audit(Some(&acme.id), "trust_policy.create")).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let release = TrustPolicy { audience: Some("gantry".into()), ..policy("release", &acme.id) };
    meta.create_trust_policy(&release, &audit(Some(&acme.id), "trust_policy.create")).await.unwrap();
    meta.create_trust_policy(&policy("other", &zeta.id), &audit(Some(&zeta.id), "trust_policy.create")).await.unwrap();

    let stored = meta.trust_policy(&acme.id, &deploy.id).await.unwrap().unwrap();
    assert_eq!((stored.name.as_str(), stored.audience.as_deref(), stored.ttl_seconds), ("deploy", None, 900));
    assert_eq!(stored.claims, deploy.claims);
    assert_eq!(stored.grants[0].packages, "@acme/*");
    assert_eq!(stored.created_by.as_deref(), Some("ada"));
    assert!(meta.trust_policy(&zeta.id, &deploy.id).await.unwrap().is_none());
    let names: Vec<_> = meta.list_trust_policies(&acme.id).await.unwrap().into_iter().map(|p| p.name).collect();
    assert_eq!(names, ["deploy", "release"]);
    assert_eq!(meta.trust_policy(&acme.id, &release.id).await.unwrap().unwrap().audience.as_deref(), Some("gantry"));

    meta.delete_trust_policy(&deploy.id, &audit(Some(&acme.id), "trust_policy.delete")).await.unwrap();
    assert!(meta.trust_policy(&acme.id, &deploy.id).await.unwrap().is_none());
    assert_eq!(meta.list_trust_policies(&zeta.id).await.unwrap().len(), 1);
}
