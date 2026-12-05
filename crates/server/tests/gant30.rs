//! GANT-30 security review of SAML sign-in (willothy/carrack#21). Each test
//! asserts the secure behaviour, so it fails while the finding is open.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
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
    base: String,
    admin: String,
    http: Client,
    dns: Arc<Mutex<HashMap<String, Vec<String>>>>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start(orgs: &[&str]) -> Harness {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let dns = Arc::new(Mutex::new(HashMap::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let settings = Settings {
        dashboard_origins: vec![DASHBOARD.parse().unwrap()],
        encryption_key: Some(STANDARD.encode([42u8; 32]).parse().unwrap()),
        dns: Dns::Static(dns.clone()),
        ..Default::default()
    };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let h = Harness {
        base,
        admin,
        http: Client::builder().redirect(Policy::none()).cookie_store(true).build().unwrap(),
        dns,
        _meta: guard,
    };
    for org in orgs {
        let (status, body) = h.api(Method::POST, "/api/v1/orgs", &h.admin, Some(json!({ "slug": org }))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let path = format!("/api/v1/orgs/{org}/registries");
        let (status, body) =
            h.api(Method::POST, &path, &h.admin, Some(json!({ "slug": "containers", "format": "oci" }))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    h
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

    async fn connect(&self, org: &str, idp: &TestIdp) {
        let body = json!({ "protocol": "saml", "metadata_xml": idp.metadata(&[]), "default_role": "admin" });
        let (status, body) = self.api(Method::PUT, &format!("/api/v1/orgs/{org}/sso"), &self.admin, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    fn sp(&self, org: &str) -> (String, String) {
        (format!("{}/auth/{org}/saml/metadata", self.base), format!("{}/auth/{org}/saml/acs", self.base))
    }

    /// Signs in at `org` through `idp` as NameID `subject` with `email`;
    /// returns the session.
    async fn sign_in(&self, org: &str, idp: &TestIdp, subject: &str, email: &str) -> String {
        let verifier = carrack_oidc::random_secret();
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = Url::parse(&format!("{}/auth/{org}/login", self.base)).unwrap();
        url.query_pairs_mut()
            .append_pair("redirect_uri", &format!("{DASHBOARD}/sso/callback"))
            .append_pair("state", "s")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let response = self.http.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let params: HashMap<_, _> = location.query_pairs().into_owned().collect();
        let deflated = STANDARD.decode(&params["SAMLRequest"]).unwrap();
        let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
        let request_id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();

        let (sp, acs) = self.sp(org);
        let mut template = ResponseTemplate::new(idp, &sp, &acs, Some(&request_id));
        template.name_id = subject.into();
        template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
        template.attributes = vec![("email".into(), vec![email.into()])];
        let form =
            [("SAMLResponse", encode(&template.signed_assertion(idp))), ("RelayState", params["RelayState"].clone())];
        let reply = self.http.post(&acs).form(&form).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        let location = Url::parse(reply.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let params: HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert!(!params.contains_key("error"), "{params:?}");
        let response = self
            .http
            .post(format!("{}/auth/token", self.base))
            .json(&json!({ "code": params["code"], "code_verifier": verifier }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.json::<Value>().await.unwrap()["token"].as_str().unwrap().to_owned()
    }

    async fn user_id(&self, session: &str) -> String {
        let (status, me) = self.api(Method::GET, "/api/v1/me", session, None).await;
        assert_eq!(status, StatusCode::OK, "{me}");
        me["user"]["id"].as_str().unwrap().to_owned()
    }
}

/// Finding 2: users are found by (IdP entity id, NameID), and the entity id is
/// whatever string an org administrator's metadata claims. The administrator
/// of `evil` copies `acme`'s IdP entity id, signs with a key of their own,
/// and asserts ada's NameID: Carrack hands them ada's user, rewrites her email
/// everywhere, and adds her to `evil`.
#[tokio::test]
async fn an_entity_id_from_another_org_does_not_reach_its_users() {
    let h = start(&["acme", "evil"]).await;
    let acme_idp = TestIdp::rsa("https://idp.acme.test");
    h.connect("acme", &acme_idp).await;
    let ada = h.sign_in("acme", &acme_idp, "ada-0001", "ada@acme.test").await;
    let ada_id = h.user_id(&ada).await;

    // evil's administrator: same entity id, their own key.
    let impostor = TestIdp::rsa("https://idp.acme.test");
    h.connect("evil", &impostor).await;
    let stolen = h.sign_in("evil", &impostor, "ada-0001", "attacker@evil.test").await;
    let stolen_id = h.user_id(&stolen).await;

    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    let emails: Vec<&str> = members.as_array().unwrap().iter().filter_map(|m| m["user"]["email"].as_str()).collect();
    assert_ne!(stolen_id, ada_id, "evil's admin signed in as acme's ada (user {ada_id}); acme now lists {emails:?}");
    assert_eq!(emails, ["ada@acme.test"], "evil's IdP rewrote the email of acme's member");
}

/// Finding 6: SSO enforcement cuts off sessions that did not come through the
/// org's current connection, but a user-bound API token made by such a
/// session keeps working.
#[tokio::test]
async fn enforcement_cuts_off_tokens_made_by_sessions_it_shuts_out() {
    let h = start(&["acme"]).await;
    let old_idp = TestIdp::rsa("https://idp.old.acme.test");
    h.connect("acme", &old_idp).await;
    let ada = h.sign_in("acme", &old_idp, "ada-0001", "ada@acme.test").await;
    let body = json!({ "name": "laptop", "grants": [{ "registries": "containers", "actions": ["read"] }] });
    let (status, token) = h.api(Method::POST, "/api/v1/orgs/acme/tokens", &ada, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let token = token["secret"].as_str().unwrap().to_owned();
    let (status, _) = h.api(Method::GET, "/api/v1/orgs/acme/registries", &token, None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, domain) =
        h.api(Method::POST, "/api/v1/orgs/acme/sso/domains", &h.admin, Some(json!({ "domain": "acme.test" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    let (name, value) =
        (domain["txt_record"]["name"].as_str().unwrap(), domain["txt_record"]["value"].as_str().unwrap());
    h.dns.lock().await.insert(name.to_owned(), vec![value.to_owned()]);
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs/acme/sso/domains/acme.test/verify", &h.admin, None).await.0,
        StatusCode::OK
    );
    let new_idp = TestIdp::rsa("https://idp.new.acme.test");
    h.connect("acme", &new_idp).await;
    let on = json!({ "enforced": true });
    let (status, body) = h.api(Method::PUT, "/api/v1/orgs/acme/sso/enforcement", &h.admin, Some(on)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(h.api(Method::GET, "/api/v1/orgs/acme/registries", &ada, None).await.0, StatusCode::NOT_FOUND);
    let (status, _) = h.api(Method::GET, "/api/v1/orgs/acme/registries", &token, None).await;
    assert_ne!(status, StatusCode::OK, "a token made by a session SSO enforcement shuts out still works");
}
