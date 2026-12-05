//! A cloud on a fresh Postgres schema, fake upstream identity providers
//! (GitHub, and OIDC providers standing in for Google and a company's IdP),
//! and a cookie-keeping browser. Tests skip without CARRACK_TEST_POSTGRES_URL.

#![allow(dead_code)]

pub mod saml;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use carrack_cloud::{Cloud, Config, Dns, GitHub, Google, Mail, Mailer, PrimaryServer};
use carrack_meta_tests::fixtures::{POSTGRES_URL, Schema};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Client, Method, redirect::Policy};
use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub const PRIMARY_CLIENT: &str = "primary-server";
pub const PRIMARY_SECRET: &str = "primary-secret";
pub const PRIMARY_API: &str = "http://primary.test";

pub async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap()
    });
    base
}

pub struct TestCloud {
    pub url: String,
    pub cloud: Arc<Cloud>,
    pub outbox: Arc<Mutex<Vec<Mail>>>,
    pub dns: Arc<tokio::sync::Mutex<HashMap<String, Vec<String>>>>,
    pub http: Client,
    _schema: Schema,
}

#[derive(Default)]
pub struct Options {
    pub github: Option<GitHub>,
    pub google: Option<Google>,
    /// Ranges outbound requests may reach; loopback by default.
    pub outbound: Option<Vec<ipnet::IpNet>>,
    /// The hosted server's URL; `PRIMARY_API` by default.
    pub primary_api: Option<String>,
    /// Who may create an account; anyone by default.
    pub signup_allowlist: Vec<String>,
    /// Where client addresses come from; the peer by default.
    pub client_ip: carrack_core::client_ip::ClientIp,
    /// Serve at `http://localhost:<port>`, so the WebAuthn relying party
    /// (`localhost`) is on and passkeys work.
    pub localhost: bool,
}

pub async fn cloud(options: Options) -> Option<TestCloud> {
    let Ok(url) = std::env::var(POSTGRES_URL) else {
        eprintln!("skipped: set {POSTGRES_URL} to run the cloud against Postgres");
        return None;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let schema = Schema::create(&url).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = match options.localhost {
        true => format!("http://localhost:{}", listener.local_addr().unwrap().port()),
        false => format!("http://{}", listener.local_addr().unwrap()),
    };
    let outbox = Arc::new(Mutex::new(Vec::new()));
    let dns = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let primary_api = options.primary_api.unwrap_or_else(|| PRIMARY_API.to_owned());
    let outbound = options.outbound.unwrap_or_else(|| vec!["127.0.0.0/8".parse().unwrap()]);
    let config = Config {
        public_url: base.parse().unwrap(),
        encryption_key: STANDARD.encode([7u8; 32]).parse().unwrap(),
        github: options.github,
        google: options.google,
        mailer: Mailer::Memory(outbox.clone()),
        dns: Dns::Static(dns.clone()),
        outbound: carrack_outbound::Policy::new(outbound),
        primary_host: Some("app.carrack.test".into()),
        primary_server: Some(PrimaryServer {
            api_url: primary_api.parse().unwrap(),
            registry_url: primary_api.parse().unwrap(),
            client_id: PRIMARY_CLIENT.into(),
            client_secret: PRIMARY_SECRET.into(),
        }),
        tenant_domain: Some("carrack.test".into()),
        dev: true,
        client_ip: options.client_ip,
        key_rotation: chrono::TimeDelta::days(30),
        signup_allowlist: options.signup_allowlist,
        webauthn_rp_id: None,
    };
    let cloud = Cloud::connect(&schema.url(), 4, config).await.unwrap();
    let app = cloud.router().into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Some(TestCloud { url: base, cloud, outbox, dns, http: Client::new(), _schema: schema })
}

impl TestCloud {
    /// The cloud's database, to change what earlier versions stored.
    pub fn db_url(&self) -> String {
        self._schema.url()
    }

    /// The newest sign-in link mailed to `email`.
    pub fn link_for(&self, email: &str) -> String {
        let outbox = self.outbox.lock().unwrap();
        let mail = outbox.iter().rev().find(|m| m.to == email).expect("a mail to the address");
        mail.body.lines().find(|l| l.starts_with("http")).expect("a link in the mail").trim().to_owned()
    }

    /// Signs `browser` in to the cloud by email link.
    pub async fn sign_in_by_email(&self, browser: &mut Browser, email: &str) {
        let response = browser.post_form(&format!("{}/login/email", self.url), &[("email", email)]).await;
        assert_eq!(response.status(), StatusCode::OK);
        let link = self.link_for(&email.to_ascii_lowercase());
        let token = Url::parse(&link).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.into_owned();
        let response = browser.post_form(&format!("{}/login/email/verify", self.url), &[("token", &token)]).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{}", response.text().await.unwrap());
        assert!(browser.cookie.is_some());
    }

    /// Runs the dashboard's code flow and returns its `ckc_` token.
    pub async fn dashboard_token(&self, browser: &mut Browser) -> String {
        let (verifier, challenge) = pkce();
        let redirect = "http://localhost:3000/cloud/callback";
        let url = format!(
            "{}/oauth/authorize?response_type=code&client_id=carrack-dashboard&redirect_uri={redirect}&scope=cloud&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            self.url
        );
        let landed = browser.follow(&url, redirect).await;
        let code = query(&landed, "code").unwrap();
        assert_eq!(query(&landed, "state").as_deref(), Some("s1"));
        let response = self
            .http
            .post(format!("{}/oauth/token", self.url))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", redirect),
                ("client_id", "carrack-dashboard"),
                ("code_verifier", &verifier),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["token_type"], "Bearer");
        body["access_token"].as_str().unwrap().to_owned()
    }

    pub async fn api(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.url)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

pub fn query(url: &str, name: &str) -> Option<String> {
    Url::parse(url).ok()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

/// A PKCE verifier and its S256 challenge.
pub fn pkce() -> (String, String) {
    let verifier = B64.encode(rand::random::<[u8; 32]>());
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Follows redirects by hand, keeping the cloud's session cookie (`cookie`)
/// and every other cookie it is given (sign-in bindings), which it sends to
/// every host.
pub struct Browser {
    http: Client,
    pub cookie: Option<String>,
    jar: HashMap<String, String>,
}

impl Default for Browser {
    fn default() -> Self {
        Self::new()
    }
}

impl Browser {
    pub fn new() -> Self {
        Self { http: Client::builder().redirect(Policy::none()).build().unwrap(), cookie: None, jar: HashMap::new() }
    }

    fn keep_cookie(&mut self, response: &reqwest::Response) {
        for value in response.headers().get_all("set-cookie") {
            let pair = value.to_str().unwrap().split(';').next().unwrap();
            match pair.split_once('=') {
                Some(("carrack_cloud", value)) => self.cookie = (!value.is_empty()).then(|| value.to_owned()),
                Some((name, "")) => _ = self.jar.remove(name),
                Some((name, value)) => _ = self.jar.insert(name.to_owned(), value.to_owned()),
                None => {}
            }
        }
    }

    /// The `Cookie` header this browser sends.
    fn cookies(&self) -> Option<String> {
        let session = self.cookie.iter().map(|value| format!("carrack_cloud={value}"));
        let pairs: Vec<String> =
            session.chain(self.jar.iter().map(|(name, value)| format!("{name}={value}"))).collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    pub async fn get(&mut self, url: &str) -> reqwest::Response {
        let mut request = self.http.get(url);
        if let Some(cookies) = self.cookies() {
            request = request.header("cookie", cookies);
        }
        let response = request.send().await.unwrap();
        self.keep_cookie(&response);
        response
    }

    /// A form post from the cloud's own page.
    /// POSTs a form as a browser does from the cloud's own pages: with their
    /// `Origin` and `Sec-Fetch-Site: same-origin`.
    pub async fn post_form(&mut self, url: &str, form: &[(&str, &str)]) -> reqwest::Response {
        let origin = Url::parse(url).unwrap().origin().ascii_serialization();
        self.post_form_from(url, form, &origin, "same-origin").await
    }

    /// POSTs a form from a page on `origin` whose `Sec-Fetch-Site` is `site`.
    pub async fn post_form_from(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
        origin: &str,
        site: &str,
    ) -> reqwest::Response {
        let mut request = self.http.post(url).header("origin", origin).header("sec-fetch-site", site).form(form);
        if let Some(cookies) = self.cookies() {
            request = request.header("cookie", cookies);
        }
        let response = request.send().await.unwrap();
        self.keep_cookie(&response);
        response
    }

    /// GETs `url` and its redirects until one starts with `stop`, which it
    /// returns without fetching. Panics on a non-redirect.
    pub async fn follow(&mut self, url: &str, stop: &str) -> String {
        let mut url = url.to_owned();
        for _ in 0..12 {
            if url.starts_with(stop) {
                return url;
            }
            let response = self.get(&url).await;
            let status = response.status();
            let Some(location) = response.headers().get("location") else {
                panic!("{url} answered {status} without a redirect: {}", response.text().await.unwrap());
            };
            let location = location.to_str().unwrap();
            url = Url::parse(&url).unwrap().join(location).unwrap().to_string();
        }
        panic!("too many redirects");
    }

    /// Like `follow`, but returns the response that is not a redirect.
    pub async fn follow_to_page(&mut self, url: &str) -> reqwest::Response {
        let mut url = url.to_owned();
        for _ in 0..12 {
            let response = self.get(&url).await;
            let Some(location) = response.headers().get("location") else { return response };
            url = Url::parse(&url).unwrap().join(location.to_str().unwrap()).unwrap().to_string();
        }
        panic!("too many redirects");
    }
}

struct SigningKey {
    kid: String,
    encoding: EncodingKey,
    jwk: Value,
}

fn signing_key(kid: &str) -> SigningKey {
    let key = rsa::PrivateKey::new(&mut rand_core::UnwrapErr(getrandom::SysRng), 2048).unwrap();
    let encoding = EncodingKey::from_rsa_der(key.to_pkcs1_der().unwrap().as_bytes());
    let jwk = json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": B64.encode(key.n().to_be_bytes()), "e": B64.encode(key.e().to_be_bytes()),
    });
    SigningKey { kid: kid.to_owned(), encoding, jwk }
}

struct IdpState {
    issuer: String,
    client_id: String,
    client_secret: String,
    key: SigningKey,
    /// Claims of whoever signs in next.
    user: Value,
    /// Codes to (nonce, code challenge, redirect URI).
    codes: HashMap<String, (String, String, String)>,
}

/// An OIDC provider that signs the configured user in at once.
#[derive(Clone)]
pub struct Idp(Arc<Mutex<IdpState>>);

impl Idp {
    pub async fn start(client_id: &str, client_secret: &str) -> Self {
        let state = IdpState {
            issuer: String::new(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            key: signing_key("idp-key"),
            user: Value::Null,
            codes: HashMap::new(),
        };
        let idp = Idp(Arc::new(Mutex::new(state)));
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(keys))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(idp.clone());
        let issuer = serve(router).await;
        idp.0.lock().unwrap().issuer = issuer;
        idp
    }

    pub fn issuer(&self) -> String {
        self.0.lock().unwrap().issuer.clone()
    }

    /// Who signs in next: `sub`, `email`, and `email_verified`.
    pub fn set_user(&self, sub: &str, email: &str, verified: bool) {
        self.0.lock().unwrap().user = json!({ "sub": sub, "email": email, "email_verified": verified, "name": sub });
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    let issuer = idp.issuer();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    }))
}

async fn keys(State(idp): State<Idp>) -> Json<Value> {
    Json(json!({ "keys": [idp.0.lock().unwrap().key.jwk.clone()] }))
}

async fn authorize(State(idp): State<Idp>, Query(params): Query<HashMap<String, String>>) -> Response {
    let mut state = idp.0.lock().unwrap();
    if params.get("client_id") != Some(&state.client_id) {
        return (StatusCode::BAD_REQUEST, "unknown client").into_response();
    }
    let code = format!("code-{}", state.codes.len());
    let redirect = params["redirect_uri"].clone();
    state.codes.insert(code.clone(), (params["nonce"].clone(), params["code_challenge"].clone(), redirect.clone()));
    let mut url = Url::parse(&redirect).unwrap();
    url.query_pairs_mut().append_pair("code", &code).append_pair("state", &params["state"]);
    Redirect::to(url.as_str()).into_response()
}

async fn token(State(idp): State<Idp>, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let mut state = idp.0.lock().unwrap();
    let expected = format!("Basic {}", STANDARD.encode(format!("{}:{}", state.client_id, state.client_secret)));
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let Some((nonce, challenge, redirect)) = state.codes.remove(&form["code"]) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    };
    let verified = B64.encode(Sha256::digest(form["code_verifier"].as_bytes())) == challenge;
    if !verified || form["redirect_uri"] != redirect {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    }
    let now = chrono::Utc::now().timestamp();
    let mut claims = state.user.clone();
    let extra = json!({ "iss": state.issuer, "aud": state.client_id, "iat": now, "exp": now + 300, "nonce": nonce });
    claims.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(state.key.kid.clone());
    let id_token = jsonwebtoken::encode(&header, &claims, &state.key.encoding).unwrap();
    Json(json!({ "id_token": id_token, "access_token": "at", "token_type": "Bearer" })).into_response()
}

/// GitHub's OAuth and the two API calls the cloud makes.
#[derive(Clone)]
pub struct FakeGitHub(Arc<Mutex<Value>>);

impl FakeGitHub {
    /// Serves the next sign-in as `user` (`id`, `login`) with `emails`.
    pub async fn start() -> (Self, String) {
        let github = FakeGitHub(Arc::new(Mutex::new(Value::Null)));
        let router = Router::new()
            .route("/login/oauth/authorize", get(github_authorize))
            .route("/login/oauth/access_token", post(github_token))
            .route("/api/user", get(github_user))
            .route("/api/user/emails", get(github_emails))
            .with_state(github.clone());
        let base = serve(router).await;
        (github, base)
    }

    pub fn set(&self, id: i64, login: &str, emails: Value) {
        *self.0.lock().unwrap() = json!({ "user": { "id": id, "login": login, "name": null, "avatar_url": "https://avatars.test/1" }, "emails": emails });
    }
}

async fn github_authorize(Query(params): Query<HashMap<String, String>>) -> Redirect {
    assert_eq!(params["client_id"], "gh-client");
    let mut url = Url::parse(&params["redirect_uri"]).unwrap();
    url.query_pairs_mut().append_pair("code", "gh-code").append_pair("state", &params["state"]);
    Redirect::to(url.as_str())
}

async fn github_token(Form(form): Form<HashMap<String, String>>) -> Json<Value> {
    if form["client_secret"] != "gh-secret" || form["code"] != "gh-code" {
        return Json(json!({ "error": "bad_verification_code" }));
    }
    Json(json!({ "access_token": "gh-token", "token_type": "bearer" }))
}

fn github_authorized(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer gh-token")
}

async fn github_user(State(github): State<FakeGitHub>, headers: HeaderMap) -> Response {
    if !github_authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(github.0.lock().unwrap()["user"].clone()).into_response()
}

async fn github_emails(State(github): State<FakeGitHub>, headers: HeaderMap) -> Response {
    if !github_authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(github.0.lock().unwrap()["emails"].clone()).into_response()
}
