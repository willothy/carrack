use std::collections::BTreeMap;

use carrack_core::{
    auth::{Action, Grant},
    identity::{
        Role, SamlConnection, SignIn, SsoCode, SsoConnection, SsoPolicy, SsoState, TrustPolicy, VerifiedDomain,
    },
    meta::MetaStore,
    model::new_id,
};
use chrono::{Duration, Utc};

use crate::support::{actions, audit, events, org, setup, user};

pub async fn sso_connections_replace(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let created = Utc::now();
    let connection = SsoConnection {
        org_id: org.id.clone(),
        issuer: "https://idp.example".into(),
        client_id: "carrack".into(),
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
        test: false,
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

    let sign_in = SignIn { method: "saml".into(), connection: Some("https://idp".into()), ..Default::default() };
    let code = SsoCode {
        id: "c1".into(),
        org_id: Some(org.id.clone()),
        user_id: ada.id.clone(),
        code_challenge: "cc".into(),
        sign_in: Some(sign_in.clone()),
        expires_at: Utc::now() + Duration::minutes(1),
    };
    meta.create_sso_code(&code).await.unwrap();
    let taken = meta.take_sso_code("c1").await.unwrap().unwrap();
    assert_eq!((taken.user_id.as_str(), taken.code_challenge.as_str()), (ada.id.as_str(), "cc"));
    assert_eq!(taken.sign_in, Some(sign_in));
    let test = SsoState { test: true, ..state(Some(&org.id), "s4", Duration::minutes(5)) };
    meta.create_sso_state(&test).await.unwrap();
    assert!(meta.take_sso_state("s4").await.unwrap().unwrap().test);
    assert!(meta.take_sso_code("c1").await.unwrap().is_none());
    let expired = SsoCode { id: "c2".into(), expires_at: Utc::now() - Duration::seconds(1), ..code };
    meta.create_sso_code(&expired).await.unwrap();
    assert!(meta.take_sso_code("c2").await.unwrap().is_none());

    // Sign-ins through Carrack Cloud have no org.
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
        sign_in: None,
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
    let release = TrustPolicy { audience: Some("carrack".into()), ..policy("release", &acme.id) };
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
    assert_eq!(meta.trust_policy(&acme.id, &release.id).await.unwrap().unwrap().audience.as_deref(), Some("carrack"));

    meta.delete_trust_policy(&deploy.id, &audit(Some(&acme.id), "trust_policy.delete")).await.unwrap();
    assert!(meta.trust_policy(&acme.id, &deploy.id).await.unwrap().is_none());
    assert_eq!(meta.list_trust_policies(&zeta.id).await.unwrap().len(), 1);
}

fn saml(org_id: &str) -> SamlConnection {
    let now = Utc::now();
    SamlConnection {
        org_id: org_id.into(),
        idp_entity_id: "https://idp.example/saml".into(),
        sso_url: "https://idp.example/sso".into(),
        certificates: vec!["MIIBold".into(), "MIIBnew".into()],
        metadata_url: Some("https://idp.example/metadata".into()),
        email_attribute: Some("email".into()),
        name_attribute: None,
        groups_attribute: Some("groups".into()),
        allowed_domains: vec!["acme.dev".into()],
        default_role: Role::Member,
        idp_initiated: false,
        idp_initiated_redirect_uri: None,
        created_at: now,
        updated_at: now,
    }
}

/// An org has one SSO connection: saving a SAML connection replaces the
/// OIDC one and the other way around, each in one audited write.
pub async fn saml_connections_replace_oidc_connections(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let oidc = SsoConnection {
        org_id: org.id.clone(),
        issuer: "https://idp.example".into(),
        client_id: "carrack".into(),
        client_secret: vec![1],
        scopes: vec!["openid".into()],
        groups_claim: None,
        allowed_domains: vec![],
        default_role: Role::Member,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    meta.put_sso_connection(&oidc, &audit(Some(&org.id), "sso.update")).await.unwrap();
    let connection = saml(&org.id);
    meta.put_saml_connection(&connection, &audit(Some(&org.id), "sso.update")).await.unwrap();
    assert!(meta.sso_connection(&org.id).await.unwrap().is_none());
    let stored = meta.saml_connection(&org.id).await.unwrap().unwrap();
    assert_eq!(
        (stored.idp_entity_id.as_str(), stored.sso_url.as_str()),
        ("https://idp.example/saml", "https://idp.example/sso")
    );
    assert_eq!(
        (stored.certificates, stored.allowed_domains),
        (connection.certificates.clone(), connection.allowed_domains.clone())
    );
    assert_eq!(
        (stored.email_attribute.as_deref(), stored.name_attribute, stored.groups_attribute.as_deref()),
        (Some("email"), None, Some("groups"))
    );
    assert_eq!((stored.metadata_url.as_deref(), stored.idp_initiated), (Some("https://idp.example/metadata"), false));

    let replaced = SamlConnection {
        idp_initiated: true,
        idp_initiated_redirect_uri: Some("http://localhost:3000/sso/callback".into()),
        default_role: Role::Admin,
        metadata_url: None,
        updated_at: connection.updated_at + Duration::hours(1),
        ..connection.clone()
    };
    meta.put_saml_connection(&replaced, &audit(Some(&org.id), "sso.update")).await.unwrap();
    let stored = meta.saml_connection(&org.id).await.unwrap().unwrap();
    assert_eq!((stored.idp_initiated, stored.default_role, stored.metadata_url), (true, Role::Admin, None));
    assert_eq!(stored.idp_initiated_redirect_uri.as_deref(), Some("http://localhost:3000/sso/callback"));
    assert_eq!(stored.created_at.timestamp_millis(), connection.created_at.timestamp_millis());

    meta.put_sso_connection(&oidc, &audit(Some(&org.id), "sso.update")).await.unwrap();
    assert!(meta.saml_connection(&org.id).await.unwrap().is_none());
    meta.put_saml_connection(&connection, &audit(Some(&org.id), "sso.update")).await.unwrap();
    assert!(meta.delete_saml_connection(&org.id, &audit(Some(&org.id), "sso.delete")).await.unwrap());
    assert!(!meta.delete_saml_connection(&org.id, &audit(Some(&org.id), "sso.delete")).await.unwrap());
    let chain = events(meta, Some(&org.id)).await;
    assert_eq!(actions(&chain).iter().filter(|a| **a == "sso.update").count(), 5);
    assert_eq!(actions(&chain).iter().filter(|a| **a == "sso.delete").count(), 1);
}

/// Each assertion ID is accepted once per issuer, also when replicas race,
/// and records are dropped once they expire.
pub async fn saml_assertions_are_accepted_once(meta: &dyn MetaStore) {
    let until = Utc::now() + Duration::minutes(5);
    assert!(meta.record_saml_assertion("https://idp", "_a1", until).await.unwrap());
    assert!(!meta.record_saml_assertion("https://idp", "_a1", until).await.unwrap());
    assert!(meta.record_saml_assertion("https://other-idp", "_a1", until).await.unwrap());
    let racing =
        futures::future::join_all((0..8).map(|_| meta.record_saml_assertion("https://idp", "_a2", until))).await;
    assert_eq!(racing.into_iter().filter(|r| *r.as_ref().unwrap()).count(), 1);
    assert!(meta.record_saml_assertion("https://idp", "_a3", Utc::now() - Duration::seconds(1)).await.unwrap());
    // The next record drops the expired one, so its ID records again.
    assert!(meta.record_saml_assertion("https://idp", "_a3", until).await.unwrap());
}

pub async fn verified_domains_and_policies_round_trip(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let other = crate::support::org(meta, "zeta").await;
    let created = Utc::now();
    let pending = VerifiedDomain {
        org_id: org.id.clone(),
        domain: "acme.dev".into(),
        token: "t1".into(),
        verified_at: None,
        created_at: created,
    };
    meta.put_verified_domain(&pending, &audit(Some(&org.id), "domain.add")).await.unwrap();
    let zeta =
        VerifiedDomain { org_id: other.id.clone(), domain: "acme.dev".into(), token: "t2".into(), ..pending.clone() };
    meta.put_verified_domain(&zeta, &audit(Some(&other.id), "domain.add")).await.unwrap();
    let alpha = VerifiedDomain { domain: "acme.co".into(), ..pending.clone() };
    meta.put_verified_domain(&alpha, &audit(Some(&org.id), "domain.add")).await.unwrap();
    let verified = VerifiedDomain { verified_at: Some(created + Duration::minutes(1)), ..pending.clone() };
    meta.put_verified_domain(&verified, &audit(Some(&org.id), "domain.verify")).await.unwrap();
    let domains = meta.verified_domains(&org.id).await.unwrap();
    assert_eq!(domains.iter().map(|d| d.domain.as_str()).collect::<Vec<_>>(), ["acme.co", "acme.dev"]);
    assert_eq!(domains[1].token, "t1");
    assert_eq!(
        domains[1].verified_at.map(|t| t.timestamp_millis()),
        verified.verified_at.map(|t| t.timestamp_millis())
    );
    assert_eq!(meta.verified_domains(&other.id).await.unwrap()[0].verified_at, None);
    assert!(meta.delete_verified_domain(&org.id, "acme.co", &audit(Some(&org.id), "domain.delete")).await.unwrap());
    assert!(!meta.delete_verified_domain(&org.id, "acme.co", &audit(Some(&org.id), "domain.delete")).await.unwrap());
    assert_eq!(meta.verified_domains(&org.id).await.unwrap().len(), 1);

    assert!(meta.sso_policy(&org.id).await.unwrap().is_none());
    let policy =
        SsoPolicy { org_id: org.id.clone(), enforced: true, updated_at: created, updated_by: Some("ada".into()) };
    meta.put_sso_policy(&policy, &audit(Some(&org.id), "sso.enforcement.update")).await.unwrap();
    let stored = meta.sso_policy(&org.id).await.unwrap().unwrap();
    assert_eq!((stored.enforced, stored.updated_by.as_deref()), (true, Some("ada")));
    let off = SsoPolicy { enforced: false, updated_by: None, ..policy };
    meta.put_sso_policy(&off, &audit(Some(&org.id), "sso.enforcement.update")).await.unwrap();
    assert!(!meta.sso_policy(&org.id).await.unwrap().unwrap().enforced);
    assert!(meta.sso_policy(&other.id).await.unwrap().is_none());
    let chain = events(meta, Some(&org.id)).await;
    assert_eq!(actions(&chain).iter().filter(|a| a.starts_with("domain.") || a.starts_with("sso.")).count(), 6);
}

pub async fn session_sign_ins_round_trip(meta: &dyn MetaStore) {
    use carrack_core::auth::{Token, TokenKind};
    let (org, _) = setup(meta).await;
    let ada = user(meta, &org, "ada@acme.dev").await;
    let session = |id: &str, expires_at| Token {
        id: id.into(),
        kind: TokenKind::Session,
        org_id: Some(org.id.clone()),
        user_id: Some(ada.id.clone()),
        name: ada.email.clone(),
        description: None,
        grants: vec![],
        instance_admin: false,
        allowed_cidrs: vec![],
        expires_at: Some(expires_at),
        created_at: Utc::now(),
        created_by: None,
        last_used_at: None,
        revoked_at: None,
    };
    let live = session("live", Utc::now() + Duration::hours(12));
    let stale = session("stale", Utc::now() - Duration::seconds(1));
    for token in [&live, &stale] {
        meta.create_token(token, "hash", &audit(Some(&org.id), "auth.login")).await.unwrap();
    }
    let cloud = SignIn {
        method: "cloud".into(),
        connection: None,
        sso_domains: vec!["acme.dev".into()],
        amr: vec!["sso".into()],
        cloud_session: Some("cloud-session".into()),
    };
    meta.put_session_sign_in("stale", &cloud).await.unwrap();
    assert_eq!(meta.session_sign_in("stale").await.unwrap(), Some(cloud.clone()));
    meta.put_session_sign_in("live", &cloud).await.unwrap();
    assert_eq!(meta.session_sign_in("live").await.unwrap(), Some(cloud));
    // Recording a sign-in drops the records of expired sessions.
    assert_eq!(meta.session_sign_in("stale").await.unwrap(), None);
    assert_eq!(meta.session_sign_in("missing").await.unwrap(), None);
}
