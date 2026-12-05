//! SSO sign-in, sessions, user-bound tokens, and trusted publishing against
//! an in-process OIDC provider with its own RSA keys. scripts/sso-e2e.sh runs
//! the same sign-in against Dex.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode as IdpStatus},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use carrack_server::Settings;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header, redirect::Policy};
use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use url::Url;

const DASHBOARD: &str = "http://dash.test";
const CLIENT_ID: &str = "carrack-dashboard";
const CLIENT_SECRET: &str = "idp-client-secret";

/// What the provider does wrong on its next ID token.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tamper {
    None,
    Signature,
    Issuer,
    Audience,
    Nonce,
    Expired,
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
    /// Published in the key set.
    keys: Vec<SigningKey>,
    /// Signs with the published key's id but is not published.
    forger: SigningKey,
    /// Claims of whoever signs in next.
    user: Value,
    tamper: Tamper,
    /// Authorization codes to (nonce, code challenge, redirect URI).
    codes: HashMap<String, (String, String, String)>,
}

/// A minimal OIDC provider: discovery, keys, an authorize endpoint that signs
/// the configured user in at once, and a token endpoint checking PKCE.
#[derive(Clone)]
struct Idp(Arc<Mutex<IdpState>>);

impl Idp {
    fn sign(&self, claims: &Value) -> String {
        let state = self.0.lock().unwrap();
        let key = state.keys.last().unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(key.kid.clone());
        let encoding = if state.tamper == Tamper::Signature { &state.forger.encoding } else { &key.encoding };
        jsonwebtoken::encode(&header, claims, encoding).unwrap()
    }

    fn set(&self, update: impl FnOnce(&mut IdpState)) {
        update(&mut self.0.lock().unwrap());
    }

    fn issuer(&self) -> String {
        self.0.lock().unwrap().issuer.clone()
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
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
    Json(json!({ "keys": idp.0.lock().unwrap().keys.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() }))
}

async fn authorize(State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>) -> Response {
    assert_eq!((q["response_type"].as_str(), q["client_id"].as_str()), ("code", CLIENT_ID));
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(q["scope"].split(' ').any(|s| s == "openid"));
    let code = carrack_oidc::random_secret();
    let entry = (q["nonce"].clone(), q["code_challenge"].clone(), q["redirect_uri"].clone());
    idp.0.lock().unwrap().codes.insert(code.clone(), entry);
    Redirect::to(&format!("{}?code={code}&state={}", q["redirect_uri"], q["state"])).into_response()
}

async fn token(State(idp): State<Idp>, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let basic = headers[header::AUTHORIZATION].to_str().unwrap().strip_prefix("Basic ").unwrap();
    if STANDARD.decode(basic).unwrap() != format!("{CLIENT_ID}:{CLIENT_SECRET}").as_bytes() {
        return (IdpStatus::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let (claims, tamper) = {
        let mut state = idp.0.lock().unwrap();
        let Some((nonce, challenge, redirect_uri)) = state.codes.remove(&form["code"]) else {
            return (IdpStatus::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
        };
        assert_eq!(form["redirect_uri"], redirect_uri);
        if carrack_oidc::pkce_challenge(&form["code_verifier"]) != challenge {
            return (IdpStatus::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
        }
        let mut claims = state.user.clone();
        claims["iss"] = json!(state.issuer);
        claims["aud"] = json!(CLIENT_ID);
        claims["iat"] = json!(now());
        claims["exp"] = json!(now() + 300);
        claims["nonce"] = json!(nonce);
        (claims, state.tamper)
    };
    let mut claims = claims;
    match tamper {
        Tamper::Issuer => claims["iss"] = json!("https://impostor.example"),
        Tamper::Audience => claims["aud"] = json!("someone-else"),
        Tamper::Nonce => claims["nonce"] = json!("replayed"),
        Tamper::Expired => {
            claims["iat"] = json!(now() - 900);
            claims["exp"] = json!(now() - 600);
        }
        Tamper::None | Tamper::Signature => {}
    }
    Json(json!({ "id_token": idp.sign(&claims), "access_token": "opaque", "token_type": "Bearer" })).into_response()
}

struct Harness {
    base: String,
    admin: String,
    http: Client,
    idp: Idp,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start() -> Harness {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = Idp(Arc::new(Mutex::new(IdpState {
        issuer: issuer.clone(),
        keys: vec![signing_key("key-1")],
        forger: signing_key("key-1"),
        user: json!({ "sub": "ada", "email": "Ada@acme.dev", "email_verified": true, "name": "Ada", "groups": ["eng"] }),
        tamper: Tamper::None,
        codes: HashMap::new(),
    })));
    let routes = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/keys", get(keys))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });

    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    // The fake IdP listens on loopback, which outbound requests may not reach by default.
    let outbound = carrack_core::outbound::Policy::new(vec!["127.0.0.1/32".parse().unwrap()]);
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap().with_outbound(outbound));
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = Settings {
        dashboard_origins: vec![DASHBOARD.parse().unwrap()],
        encryption_key: Some(STANDARD.encode([42u8; 32]).parse().unwrap()),
        ..Default::default()
    };
    let app = carrack_server::app_with(carrack, settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let harness = Harness {
        base,
        admin,
        http: Client::builder().redirect(Policy::none()).cookie_store(true).build().unwrap(),
        idp,
        _meta: guard,
    };
    let admin = harness.admin.clone();
    for (path, body) in [
        ("/api/v1/orgs", json!({ "slug": "acme" })),
        ("/api/v1/orgs/acme/registries", json!({ "slug": "containers", "format": "oci" })),
        ("/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })),
        (
            "/api/v1/orgs/acme/teams",
            json!({
                "slug": "platform",
                "idp_group": "eng",
                "grants": [
                    { "registries": "containers", "packages": "team-*", "actions": ["read", "write"] },
                    { "registries": "js", "actions": ["read", "write"] },
                ],
            }),
        ),
    ] {
        let (status, body) = harness.api(Method::POST, path, &admin, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {body}");
    }
    let sso = json!({
        "issuer": issuer,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scopes": ["openid", "email", "profile", "groups"],
        "groups_claim": "groups",
        "allowed_domains": ["acme.dev"],
    });
    let (status, body) = harness.api(Method::PUT, "/api/v1/orgs/acme/sso", &admin, Some(sso)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    harness
}

fn verifier_and_challenge() -> (String, String) {
    let verifier = carrack_oidc::random_secret();
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn params(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

/// The document `npm publish` sends for one version.
fn npm_publish_doc(name: &str, version: &str) -> Value {
    let tarball = format!("{name}@{version} tarball").into_bytes();
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { "latest": version },
        "versions": { version: {
            "name": name,
            "version": version,
            "dist": {
                "integrity": format!("sha512-{}", STANDARD.encode(Sha512::digest(&tarball))),
                "shasum": hex::encode(Sha1::digest(&tarball)),
                "tarball": "http://wherever/x.tgz",
            },
        }},
        "_attachments": { format!("{name}-{version}.tgz"): {
            "content_type": "application/octet-stream",
            "data": STANDARD.encode(&tarball),
            "length": tarball.len(),
        }},
    })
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

    /// Follows redirects from `url` until one points at the dashboard,
    /// the way a browser would, and returns that URL.
    async fn follow_to_dashboard(&self, mut url: String) -> Url {
        loop {
            let response = self.http.get(&url).send().await.unwrap();
            let status = response.status();
            assert!(status.is_redirection(), "{url}: {status} {}", response.text().await.unwrap());
            url = response.headers()[header::LOCATION].to_str().unwrap().to_owned();
            if url.starts_with(DASHBOARD) {
                return url.parse().unwrap();
            }
        }
    }

    fn login_url(&self, challenge: &str) -> String {
        self.login_url_for("acme", challenge)
    }

    fn login_url_for(&self, org: &str, challenge: &str) -> String {
        let mut url = Url::parse(&format!("{}/auth/{org}/login", self.base)).unwrap();
        url.query_pairs_mut()
            .append_pair("redirect_uri", &format!("{DASHBOARD}/auth/callback"))
            .append_pair("state", "dashboard-state")
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        url.into()
    }

    /// Runs the browser side of a sign-in; returns where the dashboard lands
    /// and its PKCE verifier.
    async fn sign_in_redirect(&self) -> (Url, String) {
        let (verifier, challenge) = verifier_and_challenge();
        (self.follow_to_dashboard(self.login_url(&challenge)).await, verifier)
    }

    async fn redeem(&self, code: &str, verifier: &str) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/auth/token", self.base))
            .json(&json!({ "code": code, "code_verifier": verifier }))
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    /// Signs in through the dashboard flow and returns the session token.
    async fn sign_in(&self) -> (String, Value) {
        self.sign_in_through("acme").await
    }

    /// Signs in through `org`'s connection.
    async fn sign_in_through(&self, org: &str) -> (String, Value) {
        let (verifier, challenge) = verifier_and_challenge();
        let landing = self.follow_to_dashboard(self.login_url_for(org, &challenge)).await;
        let params = params(&landing);
        assert_eq!(params.get("state").map(String::as_str), Some("dashboard-state"));
        let code = params.get("code").unwrap_or_else(|| panic!("sign-in failed: {params:?}"));
        let (status, body) = self.redeem(code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (body["token"].as_str().unwrap().to_owned(), body["user"].clone())
    }

    /// Pushes a one-layer image the way docker does: the bearer handshake
    /// with the credential as the Basic password, then monolithic uploads.
    async fn push_image(&self, credential: &str, repo: &str) -> StatusCode {
        let handshake = self.http.get(format!("{}/v2/token?service=x&scope=repository:{repo}:push,pull", self.base));
        let handshake: Value =
            handshake.basic_auth("user", Some(credential)).send().await.unwrap().json().await.unwrap();
        let bearer = handshake["token"].as_str().unwrap();
        let layer = format!("{repo} layer").into_bytes();
        let config = br#"{"architecture":"arm64","os":"linux"}"#.to_vec();
        let digest = |data: &[u8]| format!("sha256:{}", hex::encode(Sha256::digest(data)));
        for blob in [&layer, &config] {
            let url = format!("{}/v2/{repo}/blobs/uploads/?digest={}", self.base, digest(blob));
            let response = self.http.post(url).bearer_auth(bearer).body(blob.clone()).send().await.unwrap();
            if response.status() != StatusCode::CREATED {
                return response.status();
            }
        }
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(&config), "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(&layer), "size": layer.len() }],
        });
        self.http
            .put(format!("{}/v2/{repo}/manifests/v1", self.base))
            .bearer_auth(bearer)
            .header(header::CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.to_string())
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn npm_publish(&self, credential: &str, name: &str, version: &str) -> StatusCode {
        self.http
            .put(format!("{}/npm/acme/js/{name}", self.base))
            .bearer_auth(credential)
            .json(&npm_publish_doc(name, version))
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn exchange(&self, token: String) -> (StatusCode, Value) {
        let body = json!({ "org": "acme", "token": token });
        let response = self.http.post(format!("{}/auth/oidc/exchange", self.base)).json(&body).send().await.unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn audit_actions(&self) -> Vec<Value> {
        let (_, events) = self.api(Method::GET, "/api/v1/orgs/acme/audit?limit=1000", &self.admin, None).await;
        let (_, verify) = self.api(Method::GET, "/api/v1/orgs/acme/audit/verify", &self.admin, None).await;
        assert_eq!(verify["broken_at"], Value::Null, "the audit chain verifies");
        events.as_array().unwrap().clone()
    }
}

#[tokio::test]
async fn sign_in_provisions_users_and_syncs_teams() {
    let h = start().await;
    let (status, sso) = h.api(Method::GET, "/api/v1/orgs/acme/sso", &h.admin, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sso["redirect_uri"], format!("{}/auth/callback", h.base));
    assert!(!sso.to_string().contains(CLIENT_SECRET), "the client secret is never returned");
    let enabled = |org: &str| h.http.get(format!("{}/auth/{org}/sso", h.base)).send();
    assert_eq!(enabled("acme").await.unwrap().json::<Value>().await.unwrap(), json!({ "enabled": true }));
    assert_eq!(enabled("nobody").await.unwrap().json::<Value>().await.unwrap(), json!({ "enabled": false }));

    let (session, user) = h.sign_in().await;
    assert!(session.starts_with("cku_"));
    assert_eq!(user["email"], "ada@acme.dev");
    let user_id = user["id"].as_str().unwrap().to_owned();
    let (status, me) = h.api(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["kind"], "user");
    assert_eq!(me["user"]["id"], user_id);
    assert_eq!(
        (&me["memberships"][0]["org"]["slug"], &me["memberships"][0]["role"]),
        (&json!("acme"), &json!("member"))
    );
    assert_eq!(me["session"]["org"]["slug"], "acme");

    let (_, platform) = h.api(Method::GET, "/api/v1/orgs/acme/teams/platform", &session, None).await;
    assert_eq!((&platform["members"][0]["id"], &platform["members"][0]["source"]), (&json!(user_id), &json!("idp")));
    let (status, _) = h.api(Method::POST, "/api/v1/orgs/acme/teams", &session, Some(json!({ "slug": "x" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "members cannot administer teams");

    let release = json!({ "slug": "release", "idp_group": "release", "grants": [] });
    assert_eq!(h.api(Method::POST, "/api/v1/orgs/acme/teams", &h.admin, Some(release)).await.0, StatusCode::CREATED);
    let manual = format!("/api/v1/orgs/acme/teams/release/members/{user_id}");
    assert_eq!(h.api(Method::PUT, &manual, &h.admin, None).await.0, StatusCode::NO_CONTENT);

    h.idp.set(|s| s.user["groups"] = json!([]));
    let (second, again) = h.sign_in().await;
    assert_eq!(again["id"], user_id, "the same IdP subject is the same user");
    assert_ne!(second, session);
    let (_, platform) = h.api(Method::GET, "/api/v1/orgs/acme/teams/platform", &h.admin, None).await;
    assert_eq!(platform["members"], json!([]), "leaving the IdP group leaves the team");
    let (_, release) = h.api(Method::GET, "/api/v1/orgs/acme/teams/release", &h.admin, None).await;
    assert_eq!(release["members"][0]["source"], "manual", "sign-ins never remove manual members");

    let (landing, verifier) = h.sign_in_redirect().await;
    let code = params(&landing)["code"].clone();
    let (status, _) = h.redeem(&code, &verifier_and_challenge().0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a verifier from another sign-in is refused");
    let (status, _) = h.redeem(&code, &verifier).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "codes are single-use, even after a failed attempt");

    let events = h.audit_actions().await;
    let actions: Vec<&str> = events.iter().map(|e| e["action"].as_str().unwrap()).collect();
    for action in ["sso.update", "user.create", "member.add", "team.member.add", "auth.login", "team.member.remove"] {
        assert!(actions.contains(&action), "{action} is audited: {actions:?}");
    }
    let login = events.iter().find(|e| e["action"] == "auth.login").unwrap();
    assert_eq!((&login["actor"]["kind"], &login["actor"]["id"]), (&json!("user"), &json!(user_id)));
    let synced = events.iter().find(|e| e["action"] == "team.member.remove").unwrap();
    assert_eq!(synced["actor"]["kind"], "user");
}

#[tokio::test]
async fn refuses_forged_expired_and_misdirected_sign_ins() {
    let h = start().await;
    for (tamper, reason) in [
        (Tamper::Signature, "signature"),
        (Tamper::Issuer, "issuer"),
        (Tamper::Audience, "audience"),
        (Tamper::Nonce, "nonce"),
        (Tamper::Expired, "expired"),
    ] {
        h.idp.set(|s| s.tamper = tamper);
        let (landing, _) = h.sign_in_redirect().await;
        let params = params(&landing);
        assert_eq!(params.get("error").map(String::as_str), Some("access_denied"), "{tamper:?}: {params:?}");
        assert!(params["error_description"].contains(reason), "{tamper:?}: {params:?}");
        assert_eq!(params["state"], "dashboard-state");
        assert!(!params.contains_key("code"));
    }
    h.idp.set(|s| s.tamper = Tamper::None);

    for (claims, reason) in
        [(json!({ "email_verified": false }), "verified"), (json!({ "email": "eve@evil.dev" }), "allowed email domain")]
    {
        h.idp.set(|s| {
            for (k, v) in claims.as_object().unwrap() {
                s.user[k] = v.clone();
            }
        });
        let (landing, _) = h.sign_in_redirect().await;
        assert!(params(&landing)["error_description"].contains(reason), "{landing}");
        h.idp.set(|s| s.user = json!({ "sub": "ada", "email": "ada@acme.dev", "email_verified": true, "groups": [] }));
    }
    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    assert_eq!(members, json!([]), "refused sign-ins provision nobody");

    let (_, challenge) = verifier_and_challenge();
    let elsewhere = h.login_url(&challenge).replace("dash.test", "evil.test");
    let response = h.http.get(elsewhere).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "only allowed dashboards receive codes");
    let plain = h.login_url(&challenge).replace("S256", "plain");
    let landing = h.follow_to_dashboard(plain).await;
    assert_eq!(params(&landing)["error"], "invalid_request");

    let to_idp = h.http.get(h.login_url(&challenge)).send().await.unwrap();
    let to_idp = to_idp.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let callback = h.http.get(to_idp).send().await.unwrap();
    let callback = callback.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let forged = Url::parse(&callback).unwrap();
    let forged =
        format!("{}/auth/callback?code=x&state=forged", h.base).replace("x&", &format!("{}&", params(&forged)["code"]));
    assert_eq!(
        h.http.get(forged).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST,
        "unknown states are refused"
    );
    assert!(h.http.get(&callback).send().await.unwrap().status().is_redirection());
    assert_eq!(h.http.get(&callback).send().await.unwrap().status(), StatusCode::BAD_REQUEST, "states are single-use");
}

#[tokio::test]
async fn members_publish_with_sessions_and_user_bound_tokens() {
    let h = start().await;
    let (session, user) = h.sign_in().await;
    let user_id = user["id"].as_str().unwrap();

    assert_eq!(h.push_image(&session, "acme/containers/team-api").await, StatusCode::CREATED);
    assert_eq!(
        h.push_image(&session, "acme/containers/other").await,
        StatusCode::FORBIDDEN,
        "outside the team's grants"
    );
    assert_eq!(h.npm_publish(&session, "carrack-hello", "1.0.0").await, StatusCode::CREATED);

    let admin_token = json!({ "name": "ci", "grants": [{ "actions": ["read"] }] });
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs/acme/tokens", &h.admin, Some(admin_token)).await.0,
        StatusCode::CREATED
    );
    let unbound = json!({ "name": "org", "grants": [{ "actions": ["read"] }], "user_bound": false });
    let (status, _) = h.api(Method::POST, "/api/v1/orgs/acme/tokens", &session, Some(unbound)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "members only create tokens bound to themselves");
    let laptop = json!({ "name": "laptop", "grants": [{ "registries": "*", "actions": ["read", "write", "delete"] }] });
    let (status, created) = h.api(Method::POST, "/api/v1/orgs/acme/tokens", &session, Some(laptop)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["token"]["user_id"], user_id);
    let bound = created["secret"].as_str().unwrap().to_owned();
    let (_, listed) = h.api(Method::GET, "/api/v1/orgs/acme/tokens", &session, None).await;
    let names: Vec<&str> = listed.as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["laptop"], "members see only their own tokens, and sessions are not listed");

    assert_eq!(h.push_image(&bound, "acme/containers/team-web").await, StatusCode::CREATED);
    assert_eq!(h.npm_publish(&bound, "carrack-hello", "1.0.1").await, StatusCode::CREATED);
    let (status, _) =
        h.api(Method::DELETE, "/api/v1/orgs/acme/registries/js/packages/carrack-hello", &bound, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a bound token's delete grant is capped by its owner's team");
    let (_, me) = h.api(Method::GET, "/api/v1/me", &bound, None).await;
    assert_eq!(
        (&me["kind"], &me["user"]["id"], &me["token"]["kind"]),
        (&json!("token"), &json!(user_id), &json!("api"))
    );

    let membership = format!("/api/v1/orgs/acme/teams/platform/members/{user_id}");
    assert_eq!(h.api(Method::DELETE, &membership, &h.admin, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(h.push_image(&bound, "acme/containers/team-web").await, StatusCode::FORBIDDEN);
    assert_eq!(h.npm_publish(&bound, "carrack-hello", "1.0.2").await, StatusCode::FORBIDDEN);
    assert_eq!(h.npm_publish(&session, "carrack-hello", "1.0.2").await, StatusCode::FORBIDDEN);

    let membership = format!("/api/v1/orgs/acme/members/{user_id}");
    let (status, _) = h.api(Method::PUT, &membership, &h.admin, Some(json!({ "role": "admin" }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) =
        h.api(Method::DELETE, "/api/v1/orgs/acme/registries/js/packages/carrack-hello", &bound, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "an admin owner lifts the cap to the token's own grants");
    assert_eq!(h.api(Method::DELETE, &membership, &h.admin, None).await.0, StatusCode::NO_CONTENT);
    let (status, _) = h.api(Method::GET, "/api/v1/orgs/acme/registries", &bound, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "removing a member revokes their tokens");
    assert_eq!(h.api(Method::GET, "/api/v1/me", &session, None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn scim_users_are_claimed_at_sign_in_and_suspension_refuses_it() {
    let h = start().await;
    let (_, created) = h.api(Method::POST, "/api/v1/orgs/acme/scim/token", &h.admin, None).await;
    let scim = created["secret"].as_str().unwrap().to_owned();
    let scim_request = |method: Method, path: String, body: Option<Value>| {
        let mut request = h.http.request(method, format!("{}/scim/v2/acme{path}", h.base)).bearer_auth(&scim);
        if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/scim+json").body(body.to_string());
        }
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let user = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "ada@acme.dev", "externalId": "okta-ada" });
    let (status, provisioned) = scim_request(Method::POST, "/Users".into(), Some(user.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{provisioned}");
    let id = provisioned["id"].as_str().unwrap().to_owned();

    let (session, signed_in) = h.sign_in().await;
    assert_eq!(signed_in["id"], id.as_str(), "the first sign-in claims the pending user");
    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    assert_eq!((members[0]["pending"].clone(), members[0]["user"]["name"].clone()), (json!(false), json!("Ada")));
    let events = h.audit_actions().await;
    let link = events.iter().find(|e| e["action"] == "user.link").expect("a user.link event");
    assert_eq!((link["target"].clone(), link["actor"]["kind"].clone()), (json!(id), json!("user")));

    let deactivate = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "value": { "active": false } }] });
    let (status, _) = scim_request(Method::PATCH, format!("/Users/{id}"), Some(deactivate)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.api(Method::GET, "/api/v1/me", &session, None).await.0, StatusCode::UNAUTHORIZED);
    let (landing, _) = h.sign_in_redirect().await;
    let refused = params(&landing);
    assert_eq!(refused.get("error").map(String::as_str), Some("access_denied"), "{refused:?}");
    assert!(refused["error_description"].contains("suspended"), "{refused:?}");

    let reactivate = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "Replace", "path": "active", "value": "True" }] });
    assert_eq!(scim_request(Method::PATCH, format!("/Users/{id}"), Some(reactivate)).await.0, StatusCode::OK);
    h.sign_in().await;
    assert_eq!(h.api(Method::POST, &format!("/api/v1/users/{id}/suspend"), &h.admin, None).await.0, StatusCode::OK);
    let (landing, _) = h.sign_in_redirect().await;
    assert!(params(&landing)["error_description"].contains("account is suspended"));
    assert_eq!(h.api(Method::POST, &format!("/api/v1/users/{id}/reactivate"), &h.admin, None).await.0, StatusCode::OK);

    assert_eq!(scim_request(Method::DELETE, format!("/Users/{id}"), None).await.0, StatusCode::NO_CONTENT);
    let (status, again) = scim_request(Method::POST, "/Users".into(), Some(user)).await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert_eq!(again["id"], id.as_str(), "a known user signed in through the org's IdP is added, not duplicated");
}

#[tokio::test]
async fn pending_users_belong_to_the_org_that_provisioned_them() {
    let h = start().await;
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs", &h.admin, Some(json!({ "slug": "beta" }))).await.0,
        StatusCode::CREATED
    );
    let sso = json!({
        "issuer": h.idp.issuer(),
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "allowed_domains": ["acme.dev", "evil.test"],
    });
    assert_eq!(h.api(Method::PUT, "/api/v1/orgs/beta/sso", &h.admin, Some(sso)).await.0, StatusCode::OK);
    let mut tokens = HashMap::new();
    for org in ["acme", "beta"] {
        let (_, created) = h.api(Method::POST, &format!("/api/v1/orgs/{org}/scim/token"), &h.admin, None).await;
        tokens.insert(org, created["secret"].as_str().unwrap().to_owned());
    }
    let scim = |org: &'static str, method: Method, path: String, body: Option<Value>| {
        let mut request = h.http.request(method, format!("{}/scim/v2/{org}{path}", h.base)).bearer_auth(&tokens[org]);
        if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/scim+json").body(body.to_string());
        }
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let user = |name: &str| json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name });
    let provision = |name: &'static str| {
        let scim = &scim;
        async move {
            let mut ids = HashMap::new();
            for org in ["acme", "beta"] {
                let (status, created) = scim(org, Method::POST, "/Users".into(), Some(user(name))).await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                ids.insert(org, created["id"].as_str().unwrap().to_owned());
            }
            assert_ne!(ids["acme"], ids["beta"], "each org provisions its own pending user");
            ids
        }
    };

    // beta tries to take over acme's pending user, then points its own at the attacker.
    let ada = provision("ada@acme.dev").await;
    let adopt = format!("/api/v1/orgs/beta/members/{}", ada["acme"]);
    let (status, body) = h.api(Method::PUT, &adopt, &h.admin, Some(json!({ "role": "member" }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "another org's pending user cannot be added: {body}");
    let (status, _) =
        scim("beta", Method::PUT, format!("/Users/{}", ada["acme"]), Some(user("mallory@evil.test"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) =
        scim("beta", Method::PUT, format!("/Users/{}", ada["beta"]), Some(user("mallory@evil.test"))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, members) = h.api(Method::GET, "/api/v1/orgs/acme/members", &h.admin, None).await;
    assert_eq!(
        (members[0]["user"]["email"].clone(), members[0]["pending"].clone()),
        (json!("ada@acme.dev"), json!(true))
    );
    h.idp.set(|s| s.user = json!({ "sub": "mallory", "email": "mallory@evil.test", "email_verified": true }));
    let (mallory, claimed) = h.sign_in_through("beta").await;
    assert_eq!(claimed["id"], ada["beta"].as_str());
    let (_, me) = h.api(Method::GET, "/api/v1/me", &mallory, None).await;
    assert_eq!(me["memberships"].as_array().unwrap().len(), 1);
    assert_eq!(h.api(Method::GET, "/api/v1/orgs/acme", &mallory, None).await.0, StatusCode::NOT_FOUND);
    h.idp.set(|s| s.user = json!({ "sub": "ada", "email": "ada@acme.dev", "email_verified": true, "groups": [] }));
    let (_, signed_in) = h.sign_in().await;
    assert_eq!(signed_in["id"], ada["acme"].as_str(), "ada still claims acme's pending user");

    // Both orgs provision grace; each org's connection claims only its own.
    let grace = provision("grace@acme.dev").await;
    let promote = format!("/api/v1/orgs/acme/members/{}", grace["acme"]);
    assert_eq!(h.api(Method::PUT, &promote, &h.admin, Some(json!({ "role": "admin" }))).await.0, StatusCode::OK);
    let group = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Readers", "members": [{ "value": grace["beta"] }] });
    let (status, readers) = scim("beta", Method::POST, "/Groups".into(), Some(group)).await;
    assert_eq!(status, StatusCode::CREATED, "{readers}");
    h.idp.set(|s| s.user = json!({ "sub": "grace", "email": "grace@acme.dev", "email_verified": true, "groups": [] }));
    let (session, person) = h.sign_in().await;
    assert_eq!(person["id"], grace["acme"].as_str());
    let (_, me) = h.api(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["memberships"].as_array().unwrap().len(), 1, "acme's IdP vouches for grace in acme only");
    let (_, beta) = h.api(Method::GET, "/api/v1/orgs/beta/members", &h.admin, None).await;
    let pending = beta.as_array().unwrap().iter().find(|m| m["user"]["email"] == "grace@acme.dev").unwrap();
    assert_eq!(
        (pending["user"]["id"].as_str(), pending["pending"].clone()),
        (Some(grace["beta"].as_str()), json!(true))
    );

    let (session, again) = h.sign_in_through("beta").await;
    assert_eq!(again["id"], grace["acme"].as_str(), "beta's pending user merges into grace");
    let (_, me) = h.api(Method::GET, "/api/v1/me", &session, None).await;
    let mut roles: Vec<_> = me["memberships"].as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
    roles.sort();
    assert_eq!(roles, ["admin", "member"], "each org keeps its role");
    let (_, team) = h.api(Method::GET, "/api/v1/orgs/beta/teams/readers", &h.admin, None).await;
    assert_eq!(team["members"][0]["id"], grace["acme"].as_str());
    let (status, resource) = scim("beta", Method::GET, format!("/Users/{}", grace["beta"]), None).await;
    assert_eq!(
        (status, resource["id"].as_str()),
        (StatusCode::OK, Some(grace["beta"].as_str())),
        "beta's client keeps its id"
    );
    let (_, group) = scim("beta", Method::GET, format!("/Groups/{}", readers["id"].as_str().unwrap()), None).await;
    assert_eq!(group["members"][0]["value"], grace["beta"].as_str());
    let (_, events) = h.api(Method::GET, "/api/v1/orgs/beta/audit?limit=1000", &h.admin, None).await;
    let claim =
        events.as_array().unwrap().iter().find(|e| e["action"] == "user.claim").expect("a user.claim event in beta");
    assert_eq!(
        (claim["target"].as_str(), claim["details"]["pending_user"].as_str()),
        (Some(grace["acme"].as_str()), Some(grace["beta"].as_str()))
    );
}

#[tokio::test]
async fn sessions_end_at_logout_and_cors_admits_dashboards() {
    let h = start().await;
    let (session, _) = h.sign_in().await;
    let logout = |credential: &str| h.http.post(format!("{}/auth/logout", h.base)).bearer_auth(credential).send();
    assert_eq!(logout(&h.admin).await.unwrap().status(), StatusCode::BAD_REQUEST, "logout is for sessions");
    assert_eq!(logout(&session).await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(h.api(Method::GET, "/api/v1/me", &session, None).await.0, StatusCode::UNAUTHORIZED);
    let actions = h.audit_actions().await;
    assert!(actions.iter().any(|e| e["action"] == "auth.logout" && e["actor"]["kind"] == "user"));

    let preflight = |origin: &str| {
        h.http
            .request(Method::OPTIONS, format!("{}/api/v1/me", h.base))
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .send()
    };
    let allowed = preflight(DASHBOARD).await.unwrap();
    assert_eq!(allowed.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], DASHBOARD);
    let refused = preflight("http://evil.test").await.unwrap();
    assert!(!refused.headers().contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));

    // An endpoint this server lacks is a 404 the dashboard can read, not a CORS failure.
    let missing = h
        .http
        .get(format!("{}/api/v1/orgs/acme/no-such-thing", h.base))
        .header(header::ORIGIN, DASHBOARD)
        .bearer_auth(&h.admin)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], DASHBOARD);
}

#[tokio::test]
async fn idp_key_rotation_is_picked_up() {
    let h = start().await;
    h.sign_in().await;
    h.idp.set(|s| s.keys = vec![signing_key("key-2")]);
    h.sign_in().await;
}

#[tokio::test]
async fn trusted_publishing_exchanges_ci_tokens() {
    let h = start().await;
    let issuer = h.idp.issuer();
    let policy = |claims: Value| {
        json!({
            "name": "github-main",
            "issuer": issuer,
            "claims": claims,
            "grants": [{ "registries": "js", "actions": ["read", "write"] }],
            "ttl_seconds": 600,
        })
    };
    let (status, _) = h
        .api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(policy(json!({ "repository": "*" }))))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a policy must narrow its issuer's workloads");
    let github = |claims: Value| {
        json!({
            "name": "release",
            "issuer": "https://token.actions.githubusercontent.com",
            "claims": claims,
            "grants": [{ "registries": "js", "actions": ["write"] }],
        })
    };
    for refused in [
        json!({ "ref": "refs/heads/main" }),
        json!({ "repository": "*/*", "ref": "refs/heads/main" }),
        json!({ "sub": "repo:*" }),
    ] {
        let (status, body) =
            h.api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(github(refused.clone()))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
        assert!(body["error"]["message"].as_str().unwrap().contains("repository_owner_id"), "{body}");
    }
    for accepted in
        [json!({ "repository_id": "123456", "ref": "refs/heads/main" }), json!({ "repository": "acme/widgets" })]
    {
        let (status, body) =
            h.api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(github(accepted.clone()))).await;
        assert_eq!(status, StatusCode::CREATED, "{accepted}: {body}");
        let path = format!("/api/v1/orgs/acme/trust-policies/{}", body["id"].as_str().unwrap());
        assert_eq!(h.api(Method::DELETE, &path, &h.admin, None).await.0, StatusCode::NO_CONTENT);
    }
    let (status, _) = h
        .api(
            Method::POST,
            "/api/v1/orgs/acme/trust-policies",
            &h.admin,
            Some(policy(json!({ "repository": "acme/*" }))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "other issuers must pin sub");

    let claims = json!({ "sub": "repo:acme/*", "repository": "acme/*", "ref": "refs/heads/main" });
    let (status, created) =
        h.api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(policy(claims))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let ci_token = |overrides: Value| {
        let mut claims = json!({
            "iss": issuer, "aud": h.base, "sub": "repo:acme/widgets:ref:refs/heads/main",
            "repository": "acme/widgets", "ref": "refs/heads/main", "iat": now(), "exp": now() + 300,
        });
        for (k, v) in overrides.as_object().unwrap() {
            claims[k] = v.clone();
        }
        h.idp.sign(&claims)
    };

    let (status, minted) = h.exchange(ci_token(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let token = minted["token"].as_str().unwrap();
    assert!(token.starts_with("cky_") && minted["expires_at"].is_string());
    assert_eq!(h.npm_publish(token, "widgets", "1.0.0").await, StatusCode::CREATED);
    assert_eq!(
        h.push_image(token, "acme/containers/team-api").await,
        StatusCode::FORBIDDEN,
        "only the policy's grants"
    );
    let (_, me) = h.api(Method::GET, "/api/v1/me", token, None).await;
    assert_eq!(me["token"]["kind"], "exchange");

    for (overrides, reason) in [
        (json!({ "ref": "refs/heads/dev" }), "match no trust policy"),
        (json!({ "repository": "mallory/widgets" }), "match no trust policy"),
        (json!({ "aud": "https://elsewhere.example" }), "audience"),
        (json!({ "exp": now() - 600, "iat": now() - 900 }), "expired"),
        (json!({ "iss": "https://token.actions.githubusercontent.com" }), "no trust policy"),
    ] {
        let (status, body) = h.exchange(ci_token(overrides.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{overrides}: {body}");
        assert!(body["error"]["message"].as_str().unwrap().contains(reason), "{overrides}: {body}");
    }
    h.idp.set(|s| s.tamper = Tamper::Signature);
    let (status, body) = h.exchange(ci_token(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"]["message"].as_str().unwrap().contains("signature"), "{body}");

    let events = h.audit_actions().await;
    let exchanged: Vec<_> = events.iter().filter(|e| e["action"] == "token.exchange").collect();
    assert_eq!(exchanged.len(), 1, "only the successful exchange mints a token");
    assert_eq!(
        (&exchanged[0]["actor"]["kind"], &exchanged[0]["actor"]["id"]),
        (&json!("workload"), &json!("repo:acme/widgets:ref:refs/heads/main"))
    );
    assert_eq!(exchanged[0]["details"]["claims"]["ref"], "refs/heads/main");
    assert!(events.iter().any(|e| e["action"] == "trust_policy.create"));
}

/// twine and uv publish send an exchanged token as the basic auth password
/// of `__token__`, so CI uploads Python packages without a stored secret.
#[tokio::test]
async fn trusted_publishing_uploads_python_packages() {
    let h = start().await;
    let registry = json!({ "slug": "py", "format": "pypi" });
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs/acme/registries", &h.admin, Some(registry)).await.0,
        StatusCode::CREATED
    );
    let issuer = h.idp.issuer();
    let policy = json!({
        "name": "pypi-release",
        "issuer": issuer,
        "claims": { "sub": "repo:acme/widgets:*", "repository": "acme/widgets" },
        "grants": [{ "registries": "py", "actions": ["read", "write"] }],
    });
    let (status, body) = h.api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(policy)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let claims = json!({
        "iss": issuer, "aud": h.base, "sub": "repo:acme/widgets:ref:refs/heads/main",
        "repository": "acme/widgets", "iat": now(), "exp": now() + 300,
    });
    let (status, minted) = h.exchange(h.idp.sign(&claims)).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let token = minted["token"].as_str().unwrap();

    let upload = |filename: &'static str| {
        let form = reqwest::multipart::Form::new()
            .text("name", "widgets")
            .text("version", "1.0")
            .part("content", reqwest::multipart::Part::bytes(b"an sdist".to_vec()).file_name(filename));
        h.http.post(format!("{}/pypi/acme/py/legacy/", h.base)).basic_auth("__token__", Some(token)).multipart(form)
    };
    assert_eq!(upload("widgets-1.0.tar.gz").send().await.unwrap().status(), StatusCode::OK);
    let events = h.audit_actions().await;
    let published = events.iter().find(|e| e["action"] == "version.publish").unwrap();
    assert_eq!(published["target"], "acme/py/widgets@widgets-1.0.tar.gz");
    assert_eq!(published["actor"]["kind"], "token", "the exchanged token publishes");
}

/// With per-org SSO, an invitation admits someone outside the allowed
/// domains with its role and teams, an auto-join domain sets the role of
/// new members, and an org's IdP is never trusted for another org's
/// invitations.
#[tokio::test]
async fn invitations_and_domains_with_per_org_sso() {
    let h = start().await;
    let invite = json!({ "email": "Bob@Contractor.test", "role": "admin", "teams": ["platform"] });
    let (status, invitation) = h.api(Method::POST, "/api/v1/orgs/acme/invitations", &h.admin, Some(invite)).await;
    assert_eq!(status, StatusCode::CREATED, "{invitation}");
    let missing = json!({ "email": "x@y.test", "teams": ["nope"] });
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs/acme/invitations", &h.admin, Some(missing)).await.0,
        StatusCode::BAD_REQUEST
    );
    let again = json!({ "email": "bob@contractor.test" });
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs/acme/invitations", &h.admin, Some(again)).await.0,
        StatusCode::CONFLICT
    );

    // Outside the allowed domains and uninvited: refused, as before.
    h.idp.set(|s| {
        s.user = json!({ "sub": "dave", "email": "dave@contractor.test", "email_verified": true, "groups": [] })
    });
    let (landing, _) = h.sign_in_redirect().await;
    assert_eq!(params(&landing).get("error").map(String::as_str), Some("access_denied"));

    h.idp.set(|s| {
        s.user = json!({ "sub": "bob", "email": "bob@contractor.test", "email_verified": true, "groups": [] })
    });
    let (bob, user) = h.sign_in().await;
    let (_, me) = h.api(Method::GET, "/api/v1/me", &bob, None).await;
    assert_eq!(me["memberships"][0]["role"], "admin");
    let (_, platform) = h.api(Method::GET, "/api/v1/orgs/acme/teams/platform", &bob, None).await;
    assert_eq!((&platform["members"][0]["id"], &platform["members"][0]["source"]), (&user["id"], &json!("manual")));
    let (_, open) = h.api(Method::GET, "/api/v1/orgs/acme/invitations", &h.admin, None).await;
    assert_eq!(open, json!([]), "the sign-in accepted the invitation");

    let domains = json!({ "domains": [{ "domain": "acme.dev", "role": "admin" }] });
    assert_eq!(h.api(Method::PUT, "/api/v1/orgs/acme/domains", &h.admin, Some(domains)).await.0, StatusCode::OK);
    h.idp.set(|s| s.user = json!({ "sub": "carl", "email": "carl@acme.dev", "email_verified": true, "groups": [] }));
    let (carl, _) = h.sign_in().await;
    let (_, me) = h.api(Method::GET, "/api/v1/me", &carl, None).await;
    assert_eq!(me["memberships"][0]["role"], "admin", "the domain's role replaces the default");

    // acme's IdP vouches for carl's email in acme only.
    assert_eq!(
        h.api(Method::POST, "/api/v1/orgs", &h.admin, Some(json!({ "slug": "beta" }))).await.0,
        StatusCode::CREATED
    );
    let invite = json!({ "email": "carl@acme.dev" });
    let (_, beta) = h.api(Method::POST, "/api/v1/orgs/beta/invitations", &h.admin, Some(invite)).await;
    assert_eq!(h.api(Method::GET, "/api/v1/invitations", &carl, None).await.1, json!([]));
    let accept = format!("/api/v1/invitations/{}/accept", beta["id"].as_str().unwrap());
    assert_eq!(h.api(Method::POST, &accept, &carl, None).await.0, StatusCode::NOT_FOUND);
    let (_, me) = h.api(Method::GET, "/api/v1/me", &carl, None).await;
    assert_eq!(me["memberships"].as_array().unwrap().len(), 1);
    let events = h.audit_actions().await;
    assert!(events.iter().any(|e| e["action"] == "invitation.accept" && e["actor"]["kind"] == "user"));
}

#[tokio::test]
async fn people_list_and_sign_out_their_sessions() {
    let h = start().await;
    let (laptop, _) = h.sign_in().await;
    let (phone, _) = h.sign_in().await;
    let (tablet, _) = h.sign_in().await;
    let (status, sessions) = h.api(Method::GET, "/api/v1/me/sessions", &laptop, None).await;
    assert_eq!(status, StatusCode::OK);
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 3);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    assert!(sessions.iter().all(|s| s["org"] == "acme"));
    let (_, mine) = h.api(Method::GET, "/api/v1/me/sessions", &phone, None).await;
    let phone_id =
        mine.as_array().unwrap().iter().find(|s| s["current"] == true).unwrap()["id"].as_str().unwrap().to_owned();

    let (status, _) = h.api(Method::DELETE, &format!("/api/v1/me/sessions/{phone_id}"), &laptop, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h.api(Method::GET, "/api/v1/me", &phone, None).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = h.api(Method::DELETE, &format!("/api/v1/me/sessions/{phone_id}"), &laptop, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "only live sessions");
    // Tokens are not sessions, and someone else's sessions are not yours.
    let (status, _) = h.api(Method::GET, "/api/v1/me/sessions", &h.admin, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = h.api(Method::POST, "/api/v1/me/sessions/revoke-others", &laptop, None).await;
    assert_eq!((status, body["revoked"].as_i64()), (StatusCode::OK, Some(1)));
    assert_eq!(h.api(Method::GET, "/api/v1/me", &tablet, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.api(Method::GET, "/api/v1/me", &laptop, None).await.0, StatusCode::OK);
    let (_, left) = h.api(Method::GET, "/api/v1/me/sessions", &laptop, None).await;
    assert_eq!(left.as_array().unwrap().len(), 1);
}

/// `luarocks upload --temp-key=<exchanged token>`: the key is in the path.
#[tokio::test]
async fn trusted_publishing_uploads_rocks() {
    let h = start().await;
    let body = json!({ "slug": "rocks", "format": "luarocks" });
    assert_eq!(h.api(Method::POST, "/api/v1/orgs/acme/registries", &h.admin, Some(body)).await.0, StatusCode::CREATED);
    let policy = json!({
        "name": "rocks", "issuer": h.idp.issuer(), "claims": { "sub": "repo:acme/rock:ref:refs/heads/main" },
        "grants": [{ "registries": "rocks", "actions": ["read", "write"] }],
    });
    let (status, created) = h.api(Method::POST, "/api/v1/orgs/acme/trust-policies", &h.admin, Some(policy)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let claims = json!({
        "iss": h.idp.issuer(), "aud": h.base, "sub": "repo:acme/rock:ref:refs/heads/main", "iat": now(), "exp": now() + 300,
    });
    let (status, minted) = h.exchange(h.idp.sign(&claims)).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let key = minted["token"].as_str().unwrap();
    let spec = "package = \"ci-rock\"\nversion = \"1.0-1\"\nsource = { url = \"https://example.com/x.tar.gz\" }\n";
    let body = format!(
        "--b\r\nContent-Disposition: form-data; name=\"rockspec_file\"; filename=\"ci-rock-1.0-1.rockspec\"\r\n\r\n{spec}\r\n--b--\r\n"
    );
    let response = h
        .http
        .post(format!("{}/luarocks/acme/rocks/api/1/{key}/upload", h.base))
        .header("content-type", "multipart/form-data; boundary=b")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (_, audit) = h.api(Method::GET, "/api/v1/orgs/acme/audit?action=version.publish", &h.admin, None).await;
    assert_eq!(audit[0]["target"], "acme/rocks/ci-rock@1.0-1");
    assert_eq!(audit[0]["actor"]["name"], "trusted publishing: rocks", "{audit}");
}
