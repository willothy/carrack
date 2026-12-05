//! SAML sign-in against a test IdP that signs with its own keys, SSO
//! enforcement for verified domains, and the replay cache across two
//! replicas sharing one metadata store. The crate `carrack-saml` holds the
//! attack vectors against verification itself; scripts/saml-e2e.sh signs in
//! through Keycloak.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use carrack_core::{
    Carrack,
    audit::{Actor, AuditRecord},
    auth::TokenKind,
    blob::{BlobStore, Bucket},
    service::{CarrackConfig, NewToken},
};
use carrack_outbound::dns::Dns;
use carrack_saml::testing::{ResponseTemplate, TestIdp, encode};
use carrack_server::Settings;
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use url::Url;

const DASHBOARD: &str = "http://dash.test";

struct Harness {
    /// The public URL; `replica` serves the same server from another
    /// process-like instance sharing the metadata store.
    base: String,
    replica: String,
    admin: String,
    http: Client,
    dns: Arc<Mutex<HashMap<String, Vec<String>>>>,
    idp: TestIdp,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn serve(
    meta: Arc<dyn carrack_core::meta::MetaStore>,
    public_url: Option<&str>,
    dns: Dns,
) -> (String, Arc<Carrack>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let public_url = public_url.unwrap_or(&base).parse().unwrap();
    let config = CarrackConfig { public_url, trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let settings = Settings {
        dashboard_origins: vec![DASHBOARD.parse().unwrap()],
        encryption_key: Some(STANDARD.encode([42u8; 32]).parse().unwrap()),
        dns,
        ..Default::default()
    };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, carrack)
}

async fn start() -> Harness {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let dns = Arc::new(Mutex::new(HashMap::new()));
    let (base, carrack) = serve(meta.clone(), None, Dns::Static(dns.clone())).await;
    let (replica, _) = serve(meta, Some(&base), Dns::Static(dns.clone())).await;
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let harness = Harness {
        base,
        replica,
        admin,
        http: Client::builder().redirect(Policy::none()).cookie_store(true).build().unwrap(),
        dns,
        idp: TestIdp::rsa("https://idp.acme.test"),
        carrack: carrack.clone(),
        _meta: guard,
    };
    for (path, body) in [
        ("/api/v1/orgs", json!({ "slug": "acme" })),
        ("/api/v1/orgs/acme/registries", json!({ "slug": "containers", "format": "oci" })),
        (
            "/api/v1/orgs/acme/teams",
            json!({
                "slug": "platform",
                "idp_group": "engineering",
                "grants": [{ "registries": "containers", "actions": ["read", "write"] }],
            }),
        ),
    ] {
        let (status, body) = harness.api(Method::POST, path, &harness.admin, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {body}");
    }
    harness.connect(&harness.idp, json!({})).await;
    harness
}

impl Harness {
    async fn api(&self, method: Method, path: &str, credential: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(credential);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Saves a SAML connection to `idp` with `extra` settings.
    async fn connect(&self, idp: &TestIdp, extra: Value) {
        let mut body = json!({
            "protocol": "saml",
            "metadata_xml": idp.metadata(&[]),
            "groups_attribute": "groups",
            "allowed_domains": ["acme.test", "contractor.test"],
        });
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let (status, body) = self.api(Method::PUT, "/api/v1/orgs/acme/sso", &self.admin, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Verifies acme.test through DNS and turns enforcement on.
    async fn enforce(&self) {
        let body = json!({ "domain": "acme.test" });
        let (status, domain) = self.api(Method::POST, "/api/v1/orgs/acme/sso/domains", &self.admin, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{domain}");
        let (name, value) =
            (domain["txt_record"]["name"].as_str().unwrap(), domain["txt_record"]["value"].as_str().unwrap());
        self.dns.lock().await.insert(name.to_owned(), vec![value.to_owned()]);
        let verify = "/api/v1/orgs/acme/sso/domains/acme.test/verify";
        assert_eq!(self.api(Method::POST, verify, &self.admin, None).await.0, StatusCode::OK);
        let on = Some(json!({ "enforced": true }));
        let (status, policy) = self.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &self.admin, on).await;
        assert_eq!(status, StatusCode::OK, "{policy}");
    }

    /// Creates a token reading the containers registry; returns its id and
    /// secret.
    async fn token(&self, credential: &str, user_bound: bool) -> (String, String) {
        let body = json!({
            "name": "ci",
            "user_bound": user_bound,
            "grants": [{ "registries": "containers", "actions": ["read"] }],
        });
        let (status, created) = self.api(Method::POST, "/api/v1/orgs/acme/tokens", credential, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        (created["token"]["id"].as_str().unwrap().to_owned(), created["secret"].as_str().unwrap().to_owned())
    }

    /// Mints a credential for `user_id` with no record of how it came to
    /// be, as tokens created before sign-ins were recorded have.
    async fn unrecorded(&self, kind: TokenKind, user_id: &str) -> (String, String) {
        let org = self.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
        let new = NewToken {
            kind,
            org_id: Some(org.id.clone()),
            user_id: Some(user_id.to_owned()),
            name: "legacy".into(),
            description: None,
            grants: vec![serde_json::from_value(json!({ "registries": "containers", "actions": ["read"] })).unwrap()],
            instance_admin: false,
            allowed_cidrs: vec![],
            expires_at: None,
        };
        let audit = AuditRecord {
            org_id: Some(org.id),
            actor: Actor::system(),
            action: "token.create".into(),
            target: String::new(),
            details: json!({}),
            ip: None,
            user_agent: None,
        };
        let (token, secret) = self.carrack.mint_token(new, None, audit).await.unwrap();
        (token.id, secret)
    }

    fn sp(&self) -> (String, String) {
        (format!("{}/auth/acme/saml/metadata", self.base), format!("{}/auth/acme/saml/acs", self.base))
    }

    /// Starts a sign-in at Carrack; returns the RelayState, the AuthnRequest
    /// ID, and the PKCE verifier.
    async fn start_sign_in(&self) -> (String, String, String) {
        let verifier = carrack_oidc::random_secret();
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = Url::parse(&format!("{}/auth/acme/login", self.base)).unwrap();
        url.query_pairs_mut()
            .append_pair("redirect_uri", &format!("{DASHBOARD}/sso/callback"))
            .append_pair("state", "dashboard-state")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let response = self.http.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert!(location.as_str().starts_with(&self.idp_sso_prefix()), "{location}");
        let params: HashMap<_, _> = location.query_pairs().into_owned().collect();
        let deflated = STANDARD.decode(&params["SAMLRequest"]).unwrap();
        let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
        let id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        (params["RelayState"].clone(), id, verifier)
    }

    fn idp_sso_prefix(&self) -> String {
        "https://idp.".into()
    }

    /// Posts a response to the ACS (on `base`); returns where it redirects.
    async fn post(&self, base: &str, response: &str, relay_state: Option<&str>) -> (StatusCode, Option<Url>, String) {
        let mut form = vec![("SAMLResponse", encode(response))];
        form.extend(relay_state.map(|r| ("RelayState", r.to_owned())));
        let reply = self.http.post(format!("{base}/auth/acme/saml/acs")).form(&form).send().await.unwrap();
        let status = reply.status();
        let location = reply.headers().get(header::LOCATION).map(|l| Url::parse(l.to_str().unwrap()).unwrap());
        (status, location, reply.text().await.unwrap_or_default())
    }

    async fn redeem(&self, code: &str, verifier: Option<&str>) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/auth/token", self.base))
            .json(&json!({ "code": code, "code_verifier": verifier }))
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    /// Signs in through `idp` with the template `edit` changes; returns the
    /// session, or the error the dashboard got.
    async fn sign_in(&self, idp: &TestIdp, edit: impl FnOnce(&mut ResponseTemplate)) -> Result<String, String> {
        let (relay_state, request_id, verifier) = self.start_sign_in().await;
        let (sp, acs) = self.sp();
        let mut template = ResponseTemplate::new(idp, &sp, &acs, Some(&request_id));
        edit(&mut template);
        let (status, location, body) = self.post(&self.base, &template.signed_assertion(idp), Some(&relay_state)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        let params: HashMap<_, _> = location.unwrap().query_pairs().into_owned().collect();
        assert_eq!(params["state"], "dashboard-state");
        if let Some(error) = params.get("error_description") {
            return Err(error.clone());
        }
        let (status, body) = self.redeem(&params["code"], Some(&verifier)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(body["token"].as_str().unwrap().to_owned())
    }

    fn as_user(email: &str, groups: &[&str]) -> impl FnOnce(&mut ResponseTemplate) {
        let (email, groups) = (email.to_owned(), groups.iter().map(|g| g.to_string()).collect::<Vec<_>>());
        move |t| {
            t.name_id = format!("id-{email}");
            t.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
            t.attributes = vec![
                ("email".into(), vec![email.clone()]),
                ("name".into(), vec!["Someone".into()]),
                ("groups".into(), groups),
            ];
        }
    }
}

#[tokio::test]
async fn sign_in_provisions_users_and_syncs_teams() {
    let h = start().await;
    let (status, sso) = h.api(Method::GET, "/api/v1/orgs/acme/sso", &h.admin, None).await;
    assert_eq!(status, StatusCode::OK);
    let (sp, acs) = h.sp();
    assert_eq!((sso["protocol"].as_str(), sso["acs_url"].as_str()), (Some("saml"), Some(acs.as_str())));
    assert_eq!(
        (sso["sp_entity_id"].as_str(), sso["idp_entity_id"].as_str()),
        (Some(sp.as_str()), Some("https://idp.acme.test"))
    );
    assert_eq!(sso["certificates"][0]["sha256"].as_str().unwrap(), h.idp.certificate.fingerprint());
    let enabled: Value = h.http.get(format!("{}/auth/acme/sso", h.base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(enabled, json!({ "enabled": true }));
    let metadata = h.http.get(&sp).send().await.unwrap().text().await.unwrap();
    assert!(metadata.contains(&format!(r#"Location="{acs}""#)) && metadata.contains(&format!(r#"entityID="{sp}""#)));

    let session = h.sign_in(&h.idp, Harness::as_user("ada@acme.test", &["engineering"])).await.unwrap();
    let (status, me) = h.api(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (me["user"]["email"].as_str(), me["memberships"][0]["role"].as_str()),
        (Some("ada@acme.test"), Some("member"))
    );
    let (status, team) = h.api(Method::GET, "/api/v1/orgs/acme/teams/platform", &h.admin, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(team["members"][0]["source"], "idp");
    // The session creates a token through the team's grants.
    let body = json!({ "name": "ci", "grants": [{ "registries": "containers", "actions": ["read"] }] });
    let (status, body) = h.api(Method::POST, "/api/v1/orgs/acme/tokens", &session, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Leaving the group leaves the team at the next sign-in.
    h.sign_in(&h.idp, Harness::as_user("ada@acme.test", &[])).await.unwrap();
    let (_, team) = h.api(Method::GET, "/api/v1/orgs/acme/teams/platform", &h.admin, None).await;
    assert_eq!(team["members"], json!([]));
    // Emails outside the allowed domains are refused.
    let error = h.sign_in(&h.idp, Harness::as_user("eve@elsewhere.test", &[])).await.unwrap_err();
    assert!(error.contains("not an allowed email domain"), "{error}");
}

#[tokio::test]
async fn refused_responses_go_back_to_the_dashboard() {
    let h = start().await;
    let unrelated = TestIdp::rsa("https://idp.acme.test");
    let error = h.sign_in(&unrelated, |_| {}).await.unwrap_err();
    assert!(error.contains("not made by a configured IdP certificate"), "{error}");
    let error = h.sign_in(&h.idp, |t| t.audience = "https://other.test".into()).await.unwrap_err();
    assert!(error.contains("another audience"), "{error}");
    let error =
        h.sign_in(&h.idp, |t| t.issued_at = chrono::Utc::now() - chrono::Duration::minutes(9)).await.unwrap_err();
    assert!(error.contains("expired"), "{error}");
    let error = h.sign_in(&h.idp, |t| t.in_response_to = Some("_other".into())).await.unwrap_err();
    assert!(error.contains("different request"), "{error}");

    // A response with no sign-in behind it has nowhere safe to go.
    let (sp, acs) = h.sp();
    let unsolicited = ResponseTemplate::new(&h.idp, &sp, &acs, None).signed_assertion(&h.idp);
    let (status, _, body) = h.post(&h.base, &unsolicited, Some("made-up")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("IdP-initiated sign-in is off"), "{body}");
    // A RelayState works once.
    let (relay_state, request_id, _) = h.start_sign_in().await;
    let response = ResponseTemplate::new(&h.idp, &sp, &acs, Some(&request_id)).signed_assertion(&h.idp);
    assert_eq!(h.post(&h.base, &response, Some(&relay_state)).await.0, StatusCode::SEE_OTHER);
    assert_eq!(h.post(&h.base, &response, Some(&relay_state)).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn idp_initiated_sign_in_is_opt_in_and_assertions_replay_on_no_replica() {
    let h = start().await;
    let redirect = format!("{DASHBOARD}/sso/callback");
    let body = json!({ "protocol": "saml", "idp_initiated": true });
    let (status, error) = h.api(Method::PUT, "/api/v1/orgs/acme/sso", &h.admin, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let off_origin =
        json!({ "protocol": "saml", "idp_initiated": true, "idp_initiated_redirect_uri": "https://evil.test/cb" });
    let (status, _) = h.api(Method::PUT, "/api/v1/orgs/acme/sso", &h.admin, Some(off_origin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    h.connect(&h.idp, json!({ "idp_initiated": true, "idp_initiated_redirect_uri": redirect })).await;

    let (sp, acs) = h.sp();
    let mut template = ResponseTemplate::new(&h.idp, &sp, &acs, None);
    Harness::as_user("ada@acme.test", &[])(&mut template);
    let response = template.signed_assertion(&h.idp);
    let (status, location, body) = h.post(&h.base, &response, None).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let location = location.unwrap();
    assert!(location.as_str().starts_with(&redirect));
    let params: HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!((params["idp_initiated"].as_str(), params["org"].as_str()), ("true", "acme"));
    // The dashboard asks whom the code signs in before redeeming it.
    let inspect =
        |code: &str| h.http.post(format!("{}/auth/token/inspect", h.base)).json(&json!({ "code": code })).send();
    let inspected: Value = inspect(&params["code"]).await.unwrap().json().await.unwrap();
    assert_eq!(
        (inspected["user"]["email"].as_str(), inspected["org"]["slug"].as_str()),
        (Some("ada@acme.test"), Some("acme"))
    );
    let (status, session) = h.redeem(&params["code"], None).await;
    assert_eq!(status, StatusCode::OK, "{session}");

    // The same assertion posted to the other replica is a replay.
    let (status, location, _) = h.post(&h.replica, &response, None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let params: HashMap<_, _> = location.unwrap().query_pairs().into_owned().collect();
    assert_eq!(params["error_description"], "this assertion was already used");
    // A solicited response cannot pass as unsolicited.
    let solicited = ResponseTemplate::new(&h.idp, &sp, &acs, Some("_someone")).signed_assertion(&h.idp);
    let (_, location, _) = h.post(&h.replica, &solicited, None).await;
    let params: HashMap<_, _> = location.unwrap().query_pairs().into_owned().collect();
    assert!(params["error_description"].contains("did not send"), "{params:?}");
}

#[tokio::test]
async fn test_sign_ins_report_what_the_idp_asserted() {
    let h = start().await;
    let body = json!({ "redirect_uri": format!("{DASHBOARD}/acme/sso") });
    let (status, started) = h.api(Method::POST, "/api/v1/orgs/acme/sso/test", &h.admin, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let url = Url::parse(started["url"].as_str().unwrap()).unwrap();
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let deflated = STANDARD.decode(&params["SAMLRequest"]).unwrap();
    let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
    let id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap();
    let (sp, acs) = h.sp();
    let mut template = ResponseTemplate::new(&h.idp, &sp, &acs, Some(id));
    Harness::as_user("grace@acme.test", &["engineering", "ops"])(&mut template);
    let (status, location, _) = h.post(&h.base, &template.signed_assertion(&h.idp), Some(&params["RelayState"])).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let result: HashMap<_, _> = location.unwrap().query_pairs().into_owned().collect();
    assert_eq!(result["sso_test"], "ok");
    assert_eq!((result["email"].as_str(), result["groups"].as_str()), ("grace@acme.test", "engineering,ops"));
    // Nobody was signed in or provisioned.
    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    assert_eq!(members, json!([]));
}

#[tokio::test]
async fn enforcement_shuts_out_sessions_signed_in_another_way() {
    let h = start().await;
    let ada = h.sign_in(&h.idp, Harness::as_user("ada@acme.test", &["engineering"])).await.unwrap();
    let contractor = h.sign_in(&h.idp, Harness::as_user("bob@contractor.test", &["engineering"])).await.unwrap();
    let registries = "/api/v1/orgs/acme/registries";

    // Enforcement needs a verified domain.
    let on = json!({ "enforced": true });
    let (status, _) = h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &h.admin, Some(on.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, domain) =
        h.api(Method::POST, "/api/v1/orgs/acme/sso/domains", &h.admin, Some(json!({ "domain": "ACME.test" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    let verify = "/api/v1/orgs/acme/sso/domains/acme.test/verify";
    let (status, _) = h.api(Method::POST, verify, &h.admin, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (name, value) =
        (domain["txt_record"]["name"].as_str().unwrap(), domain["txt_record"]["value"].as_str().unwrap());
    assert_eq!(name, "_carrack-verification.acme.test");
    h.dns.lock().await.insert(name.to_owned(), vec!["v=spf1 -all".into(), value.to_owned()]);
    let (status, domain) = h.api(Method::POST, verify, &h.admin, None).await;
    assert_eq!((status, domain["verified"].as_bool()), (StatusCode::OK, Some(true)));

    let (status, policy) = h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &h.admin, Some(on.clone())).await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!((policy["domains"].clone(), policy["provider"].as_str()), (json!(["acme.test"]), Some("saml")));
    // Sessions from the org's connection keep working.
    assert_eq!(h.api(Method::GET, registries, &ada, None).await.0, StatusCode::OK);

    // The org moves to a new IdP: ada's session came another way now.
    let next = TestIdp::rsa("https://idp.next.acme.test");
    h.connect(&next, json!({})).await;
    assert_eq!(h.api(Method::GET, registries, &ada, None).await.0, StatusCode::NOT_FOUND);
    let (_, me) = h.api(Method::GET, "/api/v1/me", &ada, None).await;
    assert_eq!(me["memberships"][0]["sso_required"], true);
    // People outside the verified domains are not affected.
    assert_eq!(h.api(Method::GET, registries, &contractor, None).await.0, StatusCode::OK);
    // Signing in through the new connection works.
    let fresh = h.sign_in(&next, Harness::as_user("ada@acme.test", &["engineering"])).await.unwrap();
    assert_eq!(h.api(Method::GET, registries, &fresh, None).await.0, StatusCode::OK);

    // An administrator whose own session would be shut out cannot turn it on.
    // Users are keyed by IdP and subject, so ada at each IdP is a user of
    // her own; both become administrators.
    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    let adas: Vec<String> = members
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["user"]["email"] == "ada@acme.test")
        .map(|m| m["user"]["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(adas.len(), 2);
    for ada_id in &adas {
        let path = format!("/api/v1/orgs/acme/members/{ada_id}");
        assert_eq!(h.api(Method::PUT, &path, &h.admin, Some(json!({ "role": "admin" }))).await.0, StatusCode::OK);
    }
    let off = json!({ "enforced": false });
    assert_eq!(h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &fresh, Some(off)).await.0, StatusCode::OK);
    assert_eq!(h.api(Method::GET, registries, &ada, None).await.0, StatusCode::OK);
    let (status, error) = h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &ada, Some(on.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &fresh, Some(on)).await.0, StatusCode::OK);
    assert_eq!(h.api(Method::GET, registries, &ada, None).await.0, StatusCode::NOT_FOUND);

    let (_, audit) = h.api(Method::GET, "/api/v1/orgs/acme/audit?limit=200", &h.admin, None).await;
    let actions: Vec<&str> = audit.as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    assert_eq!(actions.iter().filter(|a| **a == "sso.enforcement.update").count(), 3, "{actions:?}");
    assert!(actions.contains(&"sso.domain.verify") && actions.contains(&"sso.domain.add"));
}

#[tokio::test]
async fn enforcement_refuses_user_tokens_not_authorized_through_sso() {
    let h = start().await;
    let ada = h.sign_in(&h.idp, Harness::as_user("ada@acme.test", &["engineering"])).await.unwrap();
    let (_, me) = h.api(Method::GET, "/api/v1/me", &ada, None).await;
    let ada_id = me["user"]["id"].as_str().unwrap().to_owned();
    // Created before enforcement: one from ada's SSO session, one with no
    // record of a sign-in, and one owned by the org.
    let (sso_id, sso_token) = h.token(&ada, true).await;
    let (legacy_id, legacy) = h.unrecorded(TokenKind::Api, &ada_id).await;
    let (_, org_token) = h.token(&h.admin, false).await;
    let packages = "/api/v1/orgs/acme/registries/containers/packages";
    for token in [&sso_token, &legacy, &org_token] {
        assert_eq!(h.api(Method::GET, packages, token, None).await.0, StatusCode::OK);
    }

    h.enforce().await;
    let (_, tokens) = h.api(Method::GET, "/api/v1/orgs/acme/tokens", &ada, None).await;
    let needs = |tokens: &Value, id: &str| {
        tokens.as_array().unwrap().iter().find(|t| t["id"] == id).unwrap()["needs_sso_authorization"].clone()
    };
    assert_eq!((needs(&tokens, &sso_id), needs(&tokens, &legacy_id)), (json!(false), json!(true)));
    assert_eq!(h.api(Method::GET, packages, &sso_token, None).await.0, StatusCode::OK);
    assert_eq!(h.api(Method::GET, packages, &org_token, None).await.0, StatusCode::OK);
    let (status, error) = h.api(Method::GET, packages, &legacy, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let message = error["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("org acme enforces SSO") && message.contains(&format!("tokens/{legacy_id}/sso")),
        "{error}"
    );
    // Registry clients get the same explanation.
    let response = h.http.get(format!("{}/v2/", h.base)).basic_auth("ada", Some(&legacy)).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.text().await.unwrap().contains("enforces SSO"));
    // A token cannot vouch for another, nor mint one around enforcement.
    let authorize = format!("/api/v1/orgs/acme/tokens/{legacy_id}/sso");
    assert_eq!(h.api(Method::POST, &authorize, &legacy, None).await.0, StatusCode::FORBIDDEN);
    let (status, error) = h.api(Method::POST, &authorize, &sso_token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert!(error.to_string().contains("sign-in session"), "{error}");
    let (status, _) = h.api(Method::POST, &authorize, &h.admin, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only the owner authorizes their tokens");
    // A session of ada's that did not come through SSO is shut out.
    let (_, unrecorded_session) = h.unrecorded(TokenKind::Session, &ada_id).await;
    assert_eq!(h.api(Method::POST, &authorize, &unrecorded_session, None).await.0, StatusCode::NOT_FOUND);
    // Re-authorizing from an SSO session lets the token back in.
    let (status, authorized) = h.api(Method::POST, &authorize, &ada, None).await;
    assert_eq!((status, authorized["needs_sso_authorization"].clone()), (StatusCode::OK, json!(false)), "{authorized}");
    assert_eq!(h.api(Method::GET, packages, &legacy, None).await.0, StatusCode::OK);

    // The org moves to a new IdP: tokens authorized through the old one
    // stop, the org's own token does not.
    let next = TestIdp::rsa("https://idp.next.acme.test");
    h.connect(&next, json!({})).await;
    for token in [&sso_token, &legacy] {
        assert_eq!(h.api(Method::GET, packages, token, None).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(h.api(Method::GET, packages, &org_token, None).await.0, StatusCode::OK);
    // Tokens created from a session through the new IdP work.
    let fresh = h.sign_in(&next, Harness::as_user("ada@acme.test", &["engineering"])).await.unwrap();
    let (_, fresh_token) = h.token(&fresh, true).await;
    assert_eq!(h.api(Method::GET, packages, &fresh_token, None).await.0, StatusCode::OK);

    let (_, audit) = h.api(Method::GET, "/api/v1/orgs/acme/audit?limit=200", &h.admin, None).await;
    let authorized = audit.as_array().unwrap().iter().filter(|e| e["action"] == "token.sso_authorize").count();
    assert_eq!(authorized, 1);
}

#[tokio::test]
async fn scim_adds_people_known_through_the_saml_connection() {
    let h = start().await;
    let ada = h.sign_in(&h.idp, Harness::as_user("ada@acme.test", &[])).await.unwrap();
    let (_, me) = h.api(Method::GET, "/api/v1/me", &ada, None).await;
    let remove = format!("/api/v1/orgs/acme/members/{}", me["user"]["id"].as_str().unwrap());
    assert_eq!(h.api(Method::DELETE, &remove, &h.admin, None).await.0, StatusCode::NO_CONTENT);
    let (status, token) = h.api(Method::POST, "/api/v1/orgs/acme/scim/token", &h.admin, None).await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let user = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "ada@acme.test" });
    let response = h
        .http
        .post(format!("{}/scim/v2/acme/Users", h.base))
        .bearer_auth(token["secret"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body(user.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let created: Value = response.json().await.unwrap();
    // The SAML IdP vouched for ada's email, so SCIM takes her as she is
    // instead of provisioning a pending user.
    assert!(status.is_success(), "{created}");
    assert_eq!(created["id"], me["user"]["id"]);
}

#[tokio::test]
async fn a_sign_in_finishes_only_in_the_browser_that_started_it() {
    let h = start().await;
    let (relay_state, request_id, _) = h.start_sign_in().await;
    let (sp, acs) = h.sp();
    let mut template = ResponseTemplate::new(&h.idp, &sp, &acs, Some(&request_id));
    Harness::as_user("mallory@acme.test", &[])(&mut template);
    let form = [("SAMLResponse", encode(&template.signed_assertion(&h.idp))), ("RelayState", relay_state)];
    // Another browser (no binding cookie) posts the response.
    let elsewhere = Client::builder().redirect(Policy::none()).build().unwrap();
    let reply = elsewhere.post(format!("{}/auth/acme/saml/acs", h.base)).form(&form).send().await.unwrap();
    assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
    assert!(reply.text().await.unwrap().contains("started in another browser"));
}

#[tokio::test]
async fn asserted_emails_are_normalized_and_look_alikes_refused() {
    let h = start().await;
    let ada = h.sign_in(&h.idp, Harness::as_user("Ada@ACME.test.", &[])).await.unwrap();
    let (_, me) = h.api(Method::GET, "/api/v1/me", &ada, None).await;
    assert_eq!(me["user"]["email"], "ada@acme.test");
    for look_alike in ["ada@\u{430}cme.test", "ada@acme.test\u{200b}"] {
        let error = h.sign_in(&h.idp, Harness::as_user(look_alike, &[])).await.unwrap_err();
        assert!(error.contains("mixes scripts") || error.contains("invisible"), "{look_alike:?}: {error}");
    }
}
