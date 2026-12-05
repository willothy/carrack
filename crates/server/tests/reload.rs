//! Secrets in files reload under a running `carrack`: swap the file, and the
//! server uses the new value without a restart and without logging it.
//! Postgres needs `CARRACK_TEST_POSTGRES_URL` (a user that may create roles and
//! databases); Turso needs `CARRACK_TEST_TURSO_SYNC_URL`.

use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use carrack_meta_tests::fixtures;
use serde_json::json;
use sqlx::{Connection, PgConnection};

struct Carrack {
    child: Child,
    log: PathBuf,
    base: String,
    admin: String,
    _dir: tempfile::TempDir,
}

impl Drop for Carrack {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Writes a secret file the way Kubernetes updates one: a new file renamed
/// over the old.
fn swap(path: &Path, value: &str) {
    let next = path.with_extension("next");
    std::fs::write(&next, format!("{value}\n")).unwrap();
    std::fs::rename(next, path).unwrap();
}

async fn start(env: &[(&str, String)]) -> Carrack {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let admin = carrack_core::auth::generate_token().2;
    let log = dir.path().join("carrack.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_carrack"));
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "info")
        .env("CARRACK_LISTEN", format!("127.0.0.1:{port}"))
        .env("CARRACK_PUBLIC_URL", &base)
        .env("CARRACK_DATA_DIR", dir.path().join("data"))
        .env("CARRACK_BOOTSTRAP_TOKEN", &admin)
        .stdout(Stdio::from(std::fs::File::create(&log).unwrap()))
        .stderr(Stdio::from(std::fs::File::create(dir.path().join("stderr.log")).unwrap()));
    for (name, value) in env {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    let carrack = Carrack { child, log, base, admin, _dir: dir };
    for _ in 0..300 {
        if reqwest::get(format!("{}/healthz", carrack.base)).await.is_ok_and(|r| r.status().is_success()) {
            return carrack;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("carrack did not start: {}", carrack.logs());
}

impl Carrack {
    fn logs(&self) -> String {
        let stderr = std::fs::read_to_string(self._dir.path().join("stderr.log")).unwrap_or_default();
        std::fs::read_to_string(&self.log).unwrap_or_default() + &stderr
    }

    async fn wait_for_log(&self, needle: &str) {
        for _ in 0..200 {
            if self.logs().contains(needle) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no {needle:?} in the log:\n{}", self.logs());
    }

    /// Creates an org: a write through the metadata store.
    async fn create_org(&self, slug: &str) -> StatusCode {
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/orgs", self.base))
            .bearer_auth(&self.admin)
            .json(&json!({ "slug": slug }))
            .send()
            .await
            .unwrap();
        response.status()
    }
}

#[tokio::test]
async fn a_rotated_postgres_password_takes_effect_without_a_restart() {
    let Ok(admin_url) = std::env::var(fixtures::POSTGRES_URL) else {
        eprintln!("skipped: set {} to run against Postgres", fixtures::POSTGRES_URL);
        return;
    };
    let mut admin = PgConnection::connect(&admin_url).await.unwrap();
    let name = format!("reload_{}", carrack_core::model::new_id().to_lowercase());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {name} LOGIN PASSWORD 'first-password'")))
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER {name}"))).execute(&mut admin).await.unwrap();
    let mut url = url::Url::parse(&admin_url).unwrap();
    url.set_username(&name).unwrap();
    url.set_password(None).unwrap();
    url.set_path(&name);

    let secrets = tempfile::tempdir().unwrap();
    let password = secrets.path().join("db-password");
    swap(&password, "first-password");
    let carrack = start(&[
        ("CARRACK_DATABASE_URL", url.to_string()),
        ("CARRACK_DATABASE_PASSWORD_FILE", password.display().to_string()),
    ])
    .await;
    assert_eq!(carrack.create_org("before").await, StatusCode::CREATED);

    sqlx::query(sqlx::AssertSqlSafe(format!("ALTER ROLE {name} PASSWORD 'second-password'")))
        .execute(&mut admin)
        .await
        .unwrap();
    swap(&password, "second-password");
    carrack.wait_for_log("new Postgres connections use the reloaded credentials").await;
    // Close every connection the server holds, so it has to open new ones
    // with the new password.
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1")
        .bind(&name)
        .execute(&mut admin)
        .await
        .unwrap();
    let mut status = StatusCode::INTERNAL_SERVER_ERROR;
    for attempt in ["after-1", "after-2", "after-3"] {
        status = carrack.create_org(attempt).await;
        if status == StatusCode::CREATED {
            break;
        }
    }
    assert_eq!(status, StatusCode::CREATED, "{}", carrack.logs());
    let logs = carrack.logs();
    assert!(logs.contains("reloaded a secret from its file"), "{logs}");
    assert!(logs.contains("CARRACK_DATABASE_PASSWORD"), "{logs}");
    assert!(!logs.contains("first-password") && !logs.contains("second-password"), "{logs}");
    drop(carrack);
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&mut admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE {name}"))).execute(&mut admin).await.unwrap();
}

/// A sync server that, like Turso Cloud, wants one bearer token.
#[derive(Clone)]
struct Proxy {
    upstream: String,
    token: Arc<Mutex<String>>,
    refused: Arc<Mutex<u32>>,
}

async fn forward(State(proxy): State<Proxy>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let expected = format!("Bearer {}", proxy.token.lock().unwrap());
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        *proxy.refused.lock().unwrap() += 1;
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    let mut request = reqwest::Client::new().request(method, format!("{}{uri}", proxy.upstream)).body(body);
    for (name, value) in &headers {
        if name != "host" && name != "authorization" {
            request = request.header(name, value);
        }
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.bytes().await.unwrap();
    let mut answer = (status, body).into_response();
    for (name, value) in &headers {
        if name != "content-length" && name != "transfer-encoding" {
            answer.headers_mut().insert(name, value.clone());
        }
    }
    answer
}

#[tokio::test]
async fn a_rotated_turso_token_takes_effect_without_a_restart() {
    let Ok(sync) = std::env::var(fixtures::TURSO_SYNC_URL) else {
        eprintln!("skipped: set {} to run against a Turso sync server", fixtures::TURSO_SYNC_URL);
        return;
    };
    let proxy = Proxy {
        upstream: sync.trim_end_matches('/').to_owned(),
        token: Arc::new(Mutex::new("first-token".into())),
        refused: Arc::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(forward).with_state(proxy.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let secrets = tempfile::tempdir().unwrap();
    let token = secrets.path().join("turso-token");
    swap(&token, "first-token");
    let db = format!("{proxy_url}/db/{}", carrack_core::model::new_id());
    let carrack =
        start(&[("CARRACK_TURSO_DATABASE_URL", db), ("CARRACK_TURSO_AUTH_TOKEN_FILE", token.display().to_string())])
            .await;
    assert_eq!(carrack.create_org("before").await, StatusCode::CREATED);
    assert_eq!(*proxy.refused.lock().unwrap(), 0);

    // The remote moves to a new token first: writes fail to push until the
    // server reads the new file.
    *proxy.token.lock().unwrap() = "second-token".into();
    assert_ne!(carrack.create_org("refused").await, StatusCode::CREATED);
    assert!(*proxy.refused.lock().unwrap() > 0);
    swap(&token, "second-token");
    carrack.wait_for_log("reloaded a secret from its file").await;
    assert_eq!(carrack.create_org("after").await, StatusCode::CREATED, "{}", carrack.logs());
    let logs = carrack.logs();
    assert!(logs.contains("CARRACK_TURSO_AUTH_TOKEN"), "{logs}");
    assert!(!logs.contains("first-token") && !logs.contains("second-token"), "{logs}");
}
