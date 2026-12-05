//! SCIM 2.0 provisioning against a real server: every operation and error
//! shape, the payloads Okta and Entra ID send (tests/fixtures/scim), SCIM
//! tokens, and what deactivation does to a user's credentials.

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    audit::{Actor, AuditRecord},
    auth::{Action, Grant, TokenKind},
    blob::{BlobStore, Bucket},
    identity::UserIdentity,
    service::{CarrackConfig, NewToken},
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

struct Server {
    base: String,
    admin: String,
    http: Client,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), carrack, _meta: guard };
    for slug in ["acme", "other"] {
        server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": slug }))).await;
    }
    for (slug, format) in [("containers", "oci"), ("js", "npm"), ("crates", "cargo")] {
        let body = json!({ "slug": slug, "format": format });
        server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    }
    server
}

/// A fixture with `{name}` placeholders filled in.
fn fixture(name: &str, values: &[(&str, &str)]) -> Value {
    let path = format!("{}/tests/fixtures/scim/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    for (name, value) in values {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    serde_json::from_str(&text).unwrap()
}

impl Server {
    async fn request(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.request(method, path, &self.admin, body).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    async fn scim_token(&self, org: &str) -> String {
        let created = self.api(Method::POST, &format!("/api/v1/orgs/{org}/scim/token"), None).await;
        created["secret"].as_str().unwrap().to_owned()
    }

    /// A SCIM request as IdPs send it: `application/scim+json` both ways.
    async fn scim(&self, token: &str, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}/scim/v2/acme{path}", self.base))
            .bearer_auth(token)
            .header(header::ACCEPT, "application/scim+json");
        if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/scim+json").body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        if status != StatusCode::NO_CONTENT {
            let kind = response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
            assert_eq!(kind, "application/scim+json", "{path}: {status}");
        }
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn ok(&self, token: &str, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.scim(token, method, path, body).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    async fn audit(&self) -> Vec<Value> {
        let events = self.api(Method::GET, "/api/v1/orgs/acme/audit?limit=1000", None).await;
        let verify = self.api(Method::GET, "/api/v1/orgs/acme/audit/verify", None).await;
        assert_eq!(verify["broken_at"], Value::Null, "the audit chain verifies");
        events.as_array().unwrap().clone()
    }

    /// A user-bound credential minted for `user_id` as if they had created it.
    async fn credential(&self, user_id: &str, kind: TokenKind) -> String {
        let org = self.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
        let new = NewToken {
            kind,
            org_id: Some(org.id.clone()),
            user_id: Some(user_id.to_owned()),
            name: "laptop".into(),
            description: None,
            grants: if kind == TokenKind::Session {
                Vec::new()
            } else {
                vec![Grant { registries: "*".into(), packages: "*".into(), actions: vec![Action::Read, Action::Write] }]
            },
            instance_admin: false,
            allowed_cidrs: Vec::new(),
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
        self.carrack.mint_token(new, None, audit).await.unwrap().1
    }

    /// Links the user to an identity, as their first sign-in does.
    async fn sign_in(&self, user_id: &str) {
        let identity = UserIdentity {
            issuer: "https://idp.test".into(),
            subject: user_id.into(),
            user_id: user_id.into(),
            created_at: chrono::Utc::now(),
        };
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "user.link".into(),
            target: user_id.into(),
            details: json!({}),
            ip: None,
            user_agent: None,
        };
        self.carrack.meta.add_user_identity(&identity, &audit).await.unwrap();
    }
}

fn assert_error(status: StatusCode, body: &Value, expected: StatusCode, scim_type: Option<&str>) {
    assert_eq!(status, expected, "{body}");
    assert_eq!(body["schemas"], json!([ERROR]), "{body}");
    assert_eq!(body["status"], expected.as_u16().to_string(), "{body}");
    assert_eq!(body["scimType"].as_str(), scim_type, "{body}");
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()), "{body}");
}

#[tokio::test]
async fn scim_tokens_are_shown_once_rotated_and_scoped() {
    let server = start().await;
    let settings = server.api(Method::GET, "/api/v1/orgs/acme/scim", None).await;
    assert_eq!(settings["endpoint_url"], format!("{}/scim/v2/acme", server.base));
    assert_eq!((settings["token"].clone(), settings["served_by"].clone()), (Value::Null, json!("server")));

    let first = server.scim_token("acme").await;
    assert!(first.starts_with("cky_"));
    server.ok(&first, Method::GET, "/Users", None).await;
    let settings = server.api(Method::GET, "/api/v1/orgs/acme/scim", None).await;
    assert!(settings["token"]["id"].is_string() && settings.get("secret").is_none());

    let (status, _) = server.request(Method::GET, "/api/v1/me", &first, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a SCIM token is no API credential");
    let (status, _) = server.request(Method::GET, "/npm/acme/js/left-pad", &first, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "nor a registry credential");
    let tokens = server.api(Method::GET, "/api/v1/orgs/acme/tokens", None).await;
    assert!(tokens.as_array().unwrap().iter().all(|t| t["kind"] != "scim"), "SCIM tokens are not listed as tokens");

    let other = server.scim_token("other").await;
    let (status, body) = server.scim(&other, Method::GET, "/Users", None).await;
    assert_error(status, &body, StatusCode::UNAUTHORIZED, None);

    let second = server.scim_token("acme").await;
    let (status, body) = server.scim(&first, Method::GET, "/Users", None).await;
    assert_error(status, &body, StatusCode::UNAUTHORIZED, None);
    server.ok(&second, Method::POST, "/Users", Some(fixture("okta/create-user", &[]))).await;
    let settings = server.api(Method::GET, "/api/v1/orgs/acme/scim", None).await;
    assert_eq!(settings["last_activity"]["action"], "member.add");

    let reader = json!({ "name": "reader", "user_bound": false, "grants": [{ "actions": ["read"] }] });
    let reader =
        server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(reader)).await["secret"].as_str().unwrap().to_owned();
    let (status, _) = server.request(Method::POST, "/api/v1/orgs/acme/scim/token", &reader, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only org administrators manage SCIM");

    server.api(Method::DELETE, "/api/v1/orgs/acme/scim/token", None).await;
    let (status, _) = server.scim(&second, Method::GET, "/Users", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = server.request(Method::DELETE, "/api/v1/orgs/acme/scim/token", &server.admin, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let events = server.audit().await;
    let created = events.iter().filter(|e| e["action"] == "token.create" && e["details"]["kind"] == "scim").count();
    let revoked = events.iter().filter(|e| e["action"] == "token.revoke" && e["details"]["kind"] == "scim").count();
    assert_eq!((created, revoked), (2, 2));
}

#[tokio::test]
async fn discovery_documents_describe_the_service() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let config = server.ok(&token, Method::GET, "/ServiceProviderConfig", None).await;
    assert_eq!(
        (config["patch"]["supported"].clone(), config["bulk"]["supported"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(config["filter"], json!({ "supported": true, "maxResults": 200 }));
    let types = server.ok(&token, Method::GET, "/ResourceTypes", None).await;
    let ids: Vec<&str> = types["Resources"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["User", "Group"]);
    assert_eq!(
        server.ok(&token, Method::GET, "/ResourceTypes/User", None).await["schemaExtensions"][0]["schema"],
        ENTERPRISE
    );
    let schemas = server.ok(&token, Method::GET, "/Schemas", None).await;
    assert_eq!(schemas["totalResults"], 3);
    let user = server.ok(&token, Method::GET, &format!("/Schemas/{USER}"), None).await;
    let user_name = user["attributes"].as_array().unwrap().iter().find(|a| a["name"] == "userName").unwrap();
    assert_eq!((user_name["required"].clone(), user_name["uniqueness"].clone()), (json!(true), json!("server")));
    let (status, body) = server.scim(&token, Method::GET, "/Schemas/urn:nope", None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);
    let (status, body) = server.scim(&token, Method::POST, "/Bulk", Some(json!({}))).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);
}

#[tokio::test]
async fn okta_provisioning_flow() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let (status, found) = server
        .scim(
            &token,
            Method::GET,
            "/Users?filter=userName%20eq%20%22ada.lovelace%40example.com%22&startIndex=1&count=100",
            None,
        )
        .await;
    assert_eq!(
        (status, found["totalResults"].clone(), found["Resources"].clone()),
        (StatusCode::OK, json!(0), json!([]))
    );

    let response = server
        .http
        .post(format!("{}/scim/v2/acme/Users", server.base))
        .bearer_auth(&token)
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body(fixture("okta/create-user", &[]).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let user: Value = response.json().await.unwrap();
    let id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(location, format!("{}/scim/v2/acme/Users/{id}", server.base));
    assert_eq!(user["meta"]["location"], location);
    assert_eq!(
        (user["userName"].clone(), user["externalId"].clone()),
        (json!("ada.lovelace@example.com"), json!("00ujl29u0le5T6Aj10h7"))
    );
    assert_eq!((user["active"].clone(), user["name"]["familyName"].clone()), (json!(true), json!("Lovelace")));
    assert!(user.get("password").is_none(), "passwords are never stored or returned");
    assert_eq!(user["schemas"], json!([USER]));

    let found =
        server.ok(&token, Method::GET, "/Users?filter=userName%20eq%20%22ADA.LOVELACE%40example.com%22", None).await;
    assert_eq!((found["totalResults"].clone(), found["Resources"][0]["id"].clone()), (json!(1), json!(id)));
    let members = server.api(Method::GET, "/api/v1/orgs/acme/members", None).await;
    let member = &members.as_array().unwrap()[0];
    assert_eq!((member["pending"].clone(), member["role"].clone()), (json!(true), json!("member")));
    assert_eq!(member["scim"]["user_name"], "ada.lovelace@example.com");

    let replaced = server
        .ok(&token, Method::PUT, &format!("/Users/{id}"), Some(fixture("okta/replace-user", &[("id", &id)])))
        .await;
    assert_eq!(
        (replaced["name"]["familyName"].clone(), replaced["displayName"].clone()),
        (json!("King"), json!("Ada King"))
    );
    let members = server.api(Method::GET, "/api/v1/orgs/acme/members", None).await;
    assert_eq!(members[0]["user"]["name"], "Ada King", "a pending user's profile follows SCIM");

    let group = server.ok(&token, Method::POST, "/Groups", Some(fixture("okta/create-group", &[]))).await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    assert_eq!((group["displayName"].clone(), group["members"].clone()), (json!("Platform Engineering"), json!([])));
    let team = server.api(Method::GET, "/api/v1/orgs/acme/teams/platform-engineering", None).await;
    assert_eq!(team["grants"], json!([]));
    let group_path = format!("/Groups/{group_id}");
    server.ok(&token, Method::PATCH, &group_path, Some(fixture("okta/add-members", &[("id", &id)]))).await;
    let group = server.ok(&token, Method::GET, &group_path, None).await;
    assert_eq!(group["members"][0]["value"], id.as_str());
    assert_eq!(group["members"][0]["display"], "ada.lovelace@example.com");
    let team = server.api(Method::GET, "/api/v1/orgs/acme/teams/platform-engineering", None).await;
    assert_eq!(team["members"][0]["source"], "scim");
    let user = server.ok(&token, Method::GET, &format!("/Users/{id}"), None).await;
    assert_eq!(user["groups"][0]["value"], group_id.as_str());

    server.ok(&token, Method::PATCH, &group_path, Some(fixture("okta/remove-member", &[("id", &id)]))).await;
    assert_eq!(server.ok(&token, Method::GET, &group_path, None).await["members"], json!([]));
    server.ok(&token, Method::PATCH, &group_path, Some(fixture("okta/replace-members", &[("id", &id)]))).await;
    let renamed = server
        .ok(&token, Method::PATCH, &group_path, Some(fixture("okta/rename-group", &[("group", &group_id)])))
        .await;
    assert_eq!(renamed["displayName"], "Platform");
    assert_eq!(renamed["members"].as_array().unwrap().len(), 1, "renaming keeps the members");

    let user_path = format!("/Users/{id}");
    let deactivated = server.ok(&token, Method::PATCH, &user_path, Some(fixture("okta/deactivate-user", &[]))).await;
    assert_eq!(deactivated["active"], false);
    let members = server.api(Method::GET, "/api/v1/orgs/acme/members", None).await;
    assert!(members[0]["suspended_at"].is_string(), "suspended members show in the member list");
    let reactivated = server.ok(&token, Method::PATCH, &user_path, Some(fixture("okta/reactivate-user", &[]))).await;
    assert_eq!(reactivated["active"], true);
    assert_eq!(reactivated["groups"].as_array().unwrap().len(), 1, "suspension keeps teams");

    let (status, _) = server.scim(&token, Method::DELETE, &group_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = server.scim(&token, Method::GET, &group_path, None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);
    let (status, _) = server.scim(&token, Method::DELETE, &user_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = server.scim(&token, Method::GET, &user_path, None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);
    assert!(server.api(Method::GET, "/api/v1/orgs/acme/members", None).await.as_array().unwrap().is_empty());

    let events = server.audit().await;
    let mine: Vec<&Value> = events.iter().filter(|e| e["actor"]["name"] == "SCIM").collect();
    let actions: Vec<&str> = mine.iter().rev().map(|e| e["action"].as_str().unwrap()).collect();
    for expected in [
        "member.add",
        "member.update",
        "user.update",
        "team.create",
        "team.member.add",
        "team.member.remove",
        "team.update",
        "member.suspend",
        "member.reactivate",
        "team.delete",
        "member.remove",
    ] {
        assert!(actions.contains(&expected), "{expected} in {actions:?}");
    }
    let add = mine.iter().find(|e| e["action"] == "member.add").unwrap();
    assert_eq!((add["details"]["source"].clone(), add["details"]["provisioned"].clone()), (json!("scim"), json!(true)));
}

#[tokio::test]
async fn entra_provisioning_flow() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let manager = server
        .ok(&token, Method::POST, "/Users", Some(json!({ "schemas": [USER], "userName": "boss@example.com" })))
        .await;
    let manager = manager["id"].as_str().unwrap().to_owned();
    let user = server.ok(&token, Method::POST, "/Users", Some(fixture("entra/create-user", &[]))).await;
    let id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(user["schemas"], json!([USER, ENTERPRISE]));
    assert_eq!(user[ENTERPRISE]["department"], "Compilers");
    assert_eq!(user["addresses"][0]["locality"], "Arlington");
    assert!(user["meta"]["resourceType"] == "User" && user["meta"]["created"].is_string());

    let found = server
        .ok(&token, Method::GET, "/Users?filter=externalId+eq+%220a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef%22", None)
        .await;
    assert_eq!(found["Resources"][0]["id"], id.as_str());
    let found = server
        .ok(&token, Method::GET, "/Users?filter=externalId+eq+%220A21F0F2-8D2A-4F8E-BF98-7363C4AED4EF%22", None)
        .await;
    assert_eq!(found["totalResults"], 0, "externalId is case-exact");

    let path = format!("/Users/{id}");
    let updated =
        server.ok(&token, Method::PATCH, &path, Some(fixture("entra/update-user", &[("manager", &manager)]))).await;
    assert_eq!(updated["displayName"], "Grace B. Hopper");
    assert_eq!(
        (updated["name"]["givenName"].clone(), updated["name"]["familyName"].clone()),
        (json!("Grace Brewster"), json!("Hopper"))
    );
    assert_eq!(updated["emails"], json!([{ "primary": true, "type": "work", "value": "grace@example.com" }]));
    assert_eq!(updated["phoneNumbers"], json!([{ "type": "mobile", "value": "+1 555 0100" }]));
    assert_eq!(
        updated[ENTERPRISE],
        json!({ "department": "Programming Languages", "employeeNumber": "1906", "manager": manager })
    );
    assert!(updated.get("title").is_none());
    let disabled = server.ok(&token, Method::PATCH, &path, Some(fixture("entra/disable-user", &[]))).await;
    assert_eq!(disabled["active"], false);
    let found = server.ok(&token, Method::GET, "/Users?filter=active+eq+false", None).await;
    assert_eq!(found["totalResults"], 1);
    let enabled = server.ok(&token, Method::PATCH, &path, Some(fixture("entra/enable-user", &[]))).await;
    assert_eq!(enabled["active"], true);

    let group = server.ok(&token, Method::POST, "/Groups", Some(fixture("entra/create-group", &[]))).await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    assert_eq!(group["externalId"], "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159");
    let found = server
        .ok(&token, Method::GET, "/Groups?excludedAttributes=members&filter=displayName+eq+%22compilers%22", None)
        .await;
    assert_eq!(found["Resources"][0]["id"], group_id.as_str());
    assert!(found["Resources"][0].get("members").is_none(), "excludedAttributes drops members");
    let group_path = format!("/Groups/{group_id}");
    let (status, _) =
        server.scim(&token, Method::PATCH, &group_path, Some(fixture("entra/add-member", &[("id", &id)]))).await;
    assert_eq!(status, StatusCode::OK);
    let members = server.ok(&token, Method::GET, &format!("{group_path}?attributes=members"), None).await;
    assert_eq!(
        members,
        json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "id": group_id, "members": [{ "value": id, "display": "grace@example.com", "$ref": format!("{}/scim/v2/acme/Users/{id}", server.base), "type": "User" }] })
    );
    let found = server.ok(&token, Method::GET, &format!("/Groups?filter=members.value+eq+%22{id}%22"), None).await;
    assert_eq!(found["totalResults"], 1);
    server.ok(&token, Method::PATCH, &group_path, Some(fixture("entra/remove-member", &[("id", &id)]))).await;
    let renamed = server.ok(&token, Method::PATCH, &group_path, Some(fixture("entra/rename-group", &[]))).await;
    assert_eq!((renamed["displayName"].clone(), renamed["members"].clone()), (json!("Compiler Team"), json!([])));
    let replaced = server
        .ok(&token, Method::PUT, &group_path, Some(json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Compiler Team", "externalId": "new" })))
        .await;
    assert_eq!(replaced["externalId"], "new");
}

#[tokio::test]
async fn errors_follow_rfc_7644() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let (status, body) = server.scim("cky_nope", Method::GET, "/Users", None).await;
    assert_error(status, &body, StatusCode::UNAUTHORIZED, None);
    let response = server.http.get(format!("{}/scim/v2/acme/Users", server.base)).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers()[header::WWW_AUTHENTICATE].to_str().unwrap().starts_with("Bearer"));
    let (status, body) = server.scim(&server.admin, Method::GET, "/Users", None).await;
    assert_error(status, &body, StatusCode::UNAUTHORIZED, None);

    let (status, body) = server.scim(&token, Method::GET, "/Users/01NOPE", None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);
    for method in [Method::PUT, Method::PATCH] {
        let body = if method == Method::PUT {
            json!({ "schemas": [USER], "userName": "x@example.com" })
        } else {
            fixture("okta/deactivate-user", &[])
        };
        let (status, body) = server.scim(&token, method, "/Users/01NOPE", Some(body)).await;
        assert_error(status, &body, StatusCode::NOT_FOUND, None);
    }
    let (status, body) = server.scim(&token, Method::DELETE, "/Groups/01NOPE", None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);

    let ada = json!({ "schemas": [USER], "userName": "ada@example.com" });
    let created = server.ok(&token, Method::POST, "/Users", Some(ada.clone())).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .scim(&token, Method::POST, "/Users", Some(json!({ "schemas": [USER], "userName": "ADA@example.com" })))
        .await;
    assert_error(status, &body, StatusCode::CONFLICT, Some("uniqueness"));
    let bob = server
        .ok(&token, Method::POST, "/Users", Some(json!({ "schemas": [USER], "userName": "bob@example.com" })))
        .await;
    let (status, body) =
        server.scim(&token, Method::PUT, &format!("/Users/{}", bob["id"].as_str().unwrap()), Some(ada.clone())).await;
    assert_error(status, &body, StatusCode::CONFLICT, Some("uniqueness"));
    let group = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Eng" });
    server.ok(&token, Method::POST, "/Groups", Some(group)).await;
    let (status, body) = server
        .scim(
            &token,
            Method::POST,
            "/Groups",
            Some(json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "eng" })),
        )
        .await;
    assert_error(status, &body, StatusCode::CONFLICT, Some("uniqueness"));
    let (status, body) = server
        .scim(&token, Method::POST, "/Groups", Some(json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Ops", "members": [{ "value": "01STRANGER" }] })))
        .await;
    assert_error(status, &body, StatusCode::BAD_REQUEST, Some("invalidValue"));
    let teams = server.api(Method::GET, "/api/v1/orgs/acme/teams", None).await;
    assert_eq!(teams.as_array().unwrap().len(), 1, "a refused group creates nothing");

    for (path, scim_type) in [
        ("/Users?filter=userName+xx+%22a%22", "invalidFilter"),
        ("/Users?filter=userName+eq", "invalidFilter"),
        ("/Users?filter=%28userName+eq+%22a%22", "invalidFilter"),
        ("/Users?count=many", "invalidValue"),
    ] {
        let (status, body) = server.scim(&token, Method::GET, path, None).await;
        assert_error(status, &body, StatusCode::BAD_REQUEST, Some(scim_type));
    }
    let user = format!("/Users/{id}");
    for (method, path, body, scim_type) in [
        (Method::POST, "/Users", json!({ "schemas": [USER] }), "invalidValue"),
        (Method::POST, "/Users", json!({ "userName": "c@example.com" }), "invalidSyntax"),
        (Method::POST, "/Users", json!({ "schemas": [USER], "userName": ["carol"] }), "invalidValue"),
        (
            Method::PATCH,
            user.as_str(),
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "remove", "path": "userName" }] }),
            "mutability",
        ),
        (
            Method::POST,
            "/Users",
            json!({ "schemas": [USER], "userName": "c@example.com", "active": "maybe" }),
            "invalidValue",
        ),
        (Method::PATCH, user.as_str(), json!({ "Operations": [] }), "invalidSyntax"),
        (
            Method::PATCH,
            user.as_str(),
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "remove" }] }),
            "noTarget",
        ),
        (
            Method::PATCH,
            user.as_str(),
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "path": "emails[type eq", "value": "x" }] }),
            "invalidPath",
        ),
        (
            Method::PATCH,
            user.as_str(),
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "add", "path": "groups", "value": [{ "value": "g" }] }] }),
            "mutability",
        ),
        (
            Method::PATCH,
            user.as_str(),
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "path": "active", "value": 3 }] }),
            "invalidValue",
        ),
    ] {
        let (status, response) = server.scim(&token, method, path, Some(body.clone())).await;
        assert_error(status, &response, StatusCode::BAD_REQUEST, Some(scim_type));
    }
    let response = server
        .http
        .post(format!("{}/scim/v2/acme/Users", server.base))
        .bearer_auth(&token)
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    let status = response.status();
    assert_error(status, &response.json().await.unwrap(), StatusCode::BAD_REQUEST, Some("invalidSyntax"));
}

#[tokio::test]
async fn lists_filter_and_page() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    for n in 0..7 {
        let body = json!({ "schemas": [USER], "userName": format!("user{n}@example.com"), "title": if n % 2 == 0 { "even" } else { "odd" } });
        server.ok(&token, Method::POST, "/Users", Some(body)).await;
    }
    let page = server.ok(&token, Method::GET, "/Users?startIndex=3&count=2", None).await;
    assert_eq!(
        (page["totalResults"].clone(), page["startIndex"].clone(), page["itemsPerPage"].clone()),
        (json!(7), json!(3), json!(2))
    );
    assert_eq!(page["Resources"][0]["userName"], "user2@example.com");
    let last = server.ok(&token, Method::GET, "/Users?startIndex=7&count=5", None).await;
    assert_eq!(last["itemsPerPage"], 1);
    let none = server.ok(&token, Method::GET, "/Users?count=0", None).await;
    assert_eq!((none["totalResults"].clone(), none["Resources"].clone()), (json!(7), json!([])));
    let odd = server.ok(&token, Method::GET, "/Users?filter=title+eq+%22odd%22+and+userName+sw+%22user%22", None).await;
    assert_eq!(odd["totalResults"], 3);
    let either = server
        .ok(
            &token,
            Method::GET,
            "/Users?filter=userName+eq+%22user1%40example.com%22+or+userName+eq+%22user2%40example.com%22",
            None,
        )
        .await;
    assert_eq!(either["totalResults"], 2);
    let projected = server.ok(&token, Method::GET, "/Users?attributes=userName&count=1", None).await;
    let keys: Vec<&String> = projected["Resources"][0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["id", "schemas", "userName"]);
    let search = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"], "filter": "title eq \"even\"", "attributes": ["name.givenName", "title"], "count": 2 });
    let found = server.ok(&token, Method::POST, "/Users/.search", Some(search)).await;
    assert_eq!((found["totalResults"].clone(), found["itemsPerPage"].clone()), (json!(4), json!(2)));
    assert_eq!(found["Resources"][0]["title"], "even");
    assert!(found["Resources"][0].get("userName").is_none());
    let everything = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"], "count": 0 });
    assert_eq!(server.ok(&token, Method::POST, "/.search", Some(everything)).await["totalResults"], 7);
    let enterprise = json!({ "schemas": [USER, ENTERPRISE], "userName": "e@example.com", ENTERPRISE: { "department": "R&D", "division": "Labs" } });
    let created = server.ok(&token, Method::POST, "/Users", Some(enterprise)).await;
    let path = format!("/Users/{}?attributes={ENTERPRISE}:department", created["id"].as_str().unwrap());
    assert_eq!(server.ok(&token, Method::GET, &path, None).await[ENTERPRISE], json!({ "department": "R&D" }));
    let path = format!("/Users/{}?excludedAttributes={ENTERPRISE}:department", created["id"].as_str().unwrap());
    assert_eq!(server.ok(&token, Method::GET, &path, None).await[ENTERPRISE], json!({ "division": "Labs" }));
}

#[tokio::test]
async fn deactivation_cuts_off_credentials_at_once() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let user = server.ok(&token, Method::POST, "/Users", Some(fixture("okta/create-user", &[]))).await;
    let id = user["id"].as_str().unwrap().to_owned();
    let group = server.ok(&token, Method::POST, "/Groups", Some(fixture("okta/create-group", &[]))).await;
    let add = fixture("okta/add-members", &[("id", &id)]);
    server.ok(&token, Method::PATCH, &format!("/Groups/{}", group["id"].as_str().unwrap()), Some(add)).await;
    let grants = json!({ "grants": [{ "actions": ["read"] }] });
    server.api(Method::PATCH, "/api/v1/orgs/acme/teams/platform-engineering", Some(grants)).await;
    let api = server.credential(&id, TokenKind::Api).await;
    let session = server.credential(&id, TokenKind::Session).await;
    let handshake =
        server.http.get(format!("{}/v2/token?service=x&scope=repository:acme/containers/app:pull", server.base));
    let handshake: Value = handshake.basic_auth("x", Some(&api)).send().await.unwrap().json().await.unwrap();
    let protocol = handshake["token"].as_str().unwrap().to_owned();

    let checks = |credential: String| {
        let server = &server;
        async move {
            let oci = server.request(Method::GET, "/v2/acme/containers/app/tags/list", &credential, None).await.0;
            let npm = server.request(Method::GET, "/npm/acme/js/left-pad", &credential, None).await.0;
            let cargo = server.request(Method::GET, "/cargo/acme/crates/index/config.json", &credential, None).await.0;
            (oci, npm, cargo)
        }
    };
    assert_eq!(checks(api.clone()).await, (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND, StatusCode::OK));
    assert_eq!(checks(protocol.clone()).await.0, StatusCode::NOT_FOUND, "the protocol session reads");
    assert_eq!(server.request(Method::GET, "/api/v1/me", &session, None).await.0, StatusCode::OK);

    server.ok(&token, Method::PATCH, &format!("/Users/{id}"), Some(fixture("okta/deactivate-user", &[]))).await;
    let refused = (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED);
    assert_eq!(checks(api.clone()).await, refused, "the next request after deactivation is refused");
    assert_eq!(checks(protocol.clone()).await.0, StatusCode::UNAUTHORIZED, "protocol sessions it minted die with it");
    assert_eq!(server.request(Method::GET, "/api/v1/me", &session, None).await.0, StatusCode::UNAUTHORIZED);

    server.ok(&token, Method::PATCH, &format!("/Users/{id}"), Some(fixture("okta/reactivate-user", &[]))).await;
    assert_eq!(checks(api).await, refused, "reactivating does not restore revoked tokens");
    let fresh = server.credential(&id, TokenKind::Api).await;
    assert_eq!(checks(fresh.clone()).await, (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND, StatusCode::OK));

    let (status, _) = server.scim(&token, Method::DELETE, &format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(checks(fresh).await, refused, "deprovisioning revokes too");

    let events = server.audit().await;
    let revocations: Vec<&str> = events
        .iter()
        .filter(|e| e["action"] == "token.revoke")
        .map(|e| e["details"]["reason"].as_str().unwrap())
        .collect();
    assert_eq!(revocations, ["member.remove", "member.suspend", "member.suspend"]);
    assert!(events.iter().filter(|e| e["action"] == "token.revoke").all(|e| e["actor"]["name"] == "SCIM"));
    let kinds = server.api(Method::GET, "/api/v1/webhook-events", None).await;
    for event in ["member.suspend", "member.reactivate", "member.remove", "token.revoke"] {
        assert!(kinds.as_array().unwrap().iter().any(|k| k == event || k["type"] == event), "{event} in {kinds}");
    }
}

#[tokio::test]
async fn org_admins_suspend_reactivate_and_remove_members() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let user = server.ok(&token, Method::POST, "/Users", Some(fixture("okta/create-user", &[]))).await;
    let id = user["id"].as_str().unwrap().to_owned();
    server.api(Method::PUT, &format!("/api/v1/orgs/acme/members/{id}"), Some(json!({ "role": "admin" }))).await;
    let api = server.credential(&id, TokenKind::Api).await;
    let session = server.credential(&id, TokenKind::Session).await;
    assert_eq!(server.request(Method::GET, "/api/v1/orgs/acme/members", &session, None).await.0, StatusCode::OK);

    let (status, body) =
        server.request(Method::POST, &format!("/api/v1/orgs/acme/members/{id}/suspend"), &session, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let suspended = server.api(Method::POST, &format!("/api/v1/orgs/acme/members/{id}/suspend"), None).await;
    assert!(suspended["suspended_at"].is_string());
    assert_eq!(suspended["role"], "admin", "suspension keeps the role");
    assert_eq!(
        server.request(Method::GET, "/api/v1/orgs/acme/members", &session, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &api, None).await.0, StatusCode::UNAUTHORIZED);
    let scim = server.ok(&token, Method::GET, &format!("/Users/{id}"), None).await;
    assert_eq!(scim["active"], false, "SCIM sees a suspension made in the API");
    server.api(Method::POST, &format!("/api/v1/orgs/acme/members/{id}/suspend"), None).await;

    let reactivated = server.api(Method::POST, &format!("/api/v1/orgs/acme/members/{id}/reactivate"), None).await;
    assert_eq!(reactivated["suspended_at"], Value::Null);
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &api, None).await.0, StatusCode::UNAUTHORIZED);
    let fresh = server.credential(&id, TokenKind::Api).await;
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &fresh, None).await.0, StatusCode::NOT_FOUND);

    server.api(Method::DELETE, &format!("/api/v1/orgs/acme/members/{id}"), None).await;
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &fresh, None).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) =
        server.request(Method::POST, &format!("/api/v1/orgs/acme/members/{id}/suspend"), &server.admin, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let events = server.audit().await;
    let actions: Vec<&str> = events.iter().rev().map(|e| e["action"].as_str().unwrap()).collect();
    let tail: Vec<&str> = actions.iter().copied().skip_while(|a| *a != "member.suspend").collect();
    assert_eq!(
        tail,
        [
            "member.suspend",
            "token.revoke",
            "token.revoke",
            "member.reactivate",
            "token.create",
            "member.remove",
            "token.revoke"
        ]
    );
    let suspend = events.iter().find(|e| e["action"] == "member.suspend").unwrap();
    assert_eq!(
        (suspend["details"]["source"].clone(), suspend["actor"]["kind"].clone()),
        (json!("api"), json!("token"))
    );
}

#[tokio::test]
async fn instance_admins_suspend_and_delete_users() {
    let server = start().await;
    let token = server.scim_token("acme").await;
    let user = server.ok(&token, Method::POST, "/Users", Some(fixture("okta/create-user", &[]))).await;
    let id = user["id"].as_str().unwrap().to_owned();
    let adopt = format!("/api/v1/orgs/other/members/{id}");
    let (status, _) = server.request(Method::PUT, &adopt, &server.admin, Some(json!({ "role": "member" }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "a pending user belongs to the org that provisioned them");
    server.sign_in(&id).await;
    server.api(Method::PUT, &adopt, Some(json!({ "role": "member" }))).await;
    let api = server.credential(&id, TokenKind::Api).await;

    let org_admin = json!({ "name": "admin", "user_bound": false, "grants": [{ "actions": ["admin"] }] });
    let org_admin = server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(org_admin)).await["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = server.request(Method::GET, "/api/v1/users", &org_admin, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "org administrators do not manage users server-wide");

    let users = server.api(Method::GET, "/api/v1/users", None).await;
    assert_eq!(users[0]["email"], "ada.lovelace@example.com");
    let detail = server.api(Method::POST, &format!("/api/v1/users/{id}/suspend"), None).await;
    assert!(detail["suspended_at"].is_string());
    assert_eq!(detail["memberships"].as_array().unwrap().len(), 2);
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &api, None).await.0, StatusCode::UNAUTHORIZED);
    let fresh = server.credential(&id, TokenKind::Api).await;
    assert_eq!(
        server.request(Method::GET, "/npm/acme/js/x", &fresh, None).await.0,
        StatusCode::UNAUTHORIZED,
        "a suspended user's credentials never work"
    );
    let members = server.api(Method::GET, "/api/v1/orgs/acme/members", None).await;
    assert!(members[0]["user"]["suspended_at"].is_string());

    server.api(Method::POST, &format!("/api/v1/users/{id}/reactivate"), None).await;
    assert_eq!(
        server.request(Method::GET, "/npm/acme/js/x", &fresh, None).await.0,
        StatusCode::FORBIDDEN,
        "back, with only their own grants"
    );
    server.api(Method::DELETE, &format!("/api/v1/users/{id}"), None).await;
    assert_eq!(
        server.request(Method::GET, &format!("/api/v1/users/{id}"), &server.admin, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(server.request(Method::GET, "/npm/acme/js/x", &fresh, None).await.0, StatusCode::UNAUTHORIZED);
    let (status, body) = server.scim(&token, Method::GET, &format!("/Users/{id}"), None).await;
    assert_error(status, &body, StatusCode::NOT_FOUND, None);

    let instance = server.api(Method::GET, "/api/v1/audit?limit=100", None).await;
    let actions: Vec<&str> = instance.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for action in ["user.suspend", "user.reactivate", "user.delete"] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
    let events = server.audit().await;
    let removed = events.iter().find(|e| e["action"] == "member.remove").unwrap();
    assert_eq!(removed["details"]["reason"], "user.delete");
}
