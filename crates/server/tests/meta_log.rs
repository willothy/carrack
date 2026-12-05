//! The `carrack` binary with a bucket log: a carrack fenced by a replacement
//! shuts down with an error so its orchestrator restarts it, a restart on
//! the superseded data directory refuses to start and says how to recover,
//! and a graceful shutdown leaves a final snapshot.

use std::{
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::process::{Child, Command};

struct Instance {
    child: Child,
    base: String,
    output: PathBuf,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn spawn(work: &Path, name: &str, token: &str) -> Instance {
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let output = work.join(format!("{name}-{port}.log"));
    let log = std::fs::File::create(&output).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_carrack"))
        .env_clear()
        .env("CARRACK_DATA_DIR", work.join(name))
        .env("CARRACK_STORAGE_URL", format!("file://{}", work.join("bucket").display()))
        .env("CARRACK_META_LOG", "bucket")
        .env("CARRACK_LISTEN", format!("127.0.0.1:{port}"))
        .env("CARRACK_PUBLIC_URL", &base)
        .env("CARRACK_BOOTSTRAP_TOKEN", token)
        .env("CARRACK_DEFAULT_ORG", "acme")
        .env("CARRACK_GC_INTERVAL", "0")
        .env("CARRACK_LOG_JSON", "true")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    Instance { child, base, output }
}

impl Instance {
    async fn healthy(&mut self) {
        for _ in 0..150 {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("carrack exited with {status}: {}", self.output());
            }
            if reqwest::get(format!("{}/healthz", self.base)).await.is_ok_and(|r| r.status().is_success()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("carrack did not become healthy: {}", self.output());
    }

    async fn exits(&mut self) -> ExitStatus {
        match tokio::time::timeout(Duration::from_secs(20), self.child.wait()).await {
            Ok(status) => status.unwrap(),
            Err(_) => panic!("carrack did not exit: {}", self.output()),
        }
    }

    fn output(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap_or_default()
    }

    async fn create_registry(&self, token: &str, slug: &str) -> StatusCode {
        Client::new()
            .post(format!("{}/api/v1/orgs/acme/registries", self.base))
            .bearer_auth(token)
            .json(&json!({ "slug": slug, "format": "npm" }))
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn registries(&self, token: &str) -> Vec<String> {
        let response = Client::new()
            .get(format!("{}/api/v1/orgs/acme/registries", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let list: Vec<Value> = response.json().await.unwrap();
        let mut slugs: Vec<String> = list.iter().map(|r| r["slug"].as_str().unwrap().to_owned()).collect();
        slugs.sort();
        slugs
    }
}

#[tokio::test]
async fn a_fenced_carrack_exits_and_cannot_restart_on_its_old_data() {
    let work = tempfile::tempdir().unwrap();
    let token = carrack_core::auth::generate_token().2;

    let mut old = spawn(work.path(), "old", &token);
    old.healthy().await;
    assert!(old.create_registry(&token, "before").await.is_success());

    // A replacement on an empty disk restores and takes the log over.
    let mut new = spawn(work.path(), "new", &token);
    new.healthy().await;
    assert!(new.output().contains("restored metadata from the bucket"), "{}", new.output());

    // The old one's next write is refused, and it shuts down with an error.
    assert_eq!(old.create_registry(&token, "lost").await, StatusCode::INTERNAL_SERVER_ERROR);
    let status = old.exits().await;
    assert!(!status.success(), "fenced carrack exited with {status}");
    let output = old.output();
    assert!(output.contains("fenced from the metadata log; shutting down"), "{output}");
    assert!(output.contains("another carrack took over the metadata log"), "{output}");

    // Restarted by its orchestrator on the same data directory, it refuses
    // to start and says how to recover.
    let mut restarted = spawn(work.path(), "old", &token);
    let status = restarted.exits().await;
    assert!(!status.success(), "superseded carrack exited with {status}");
    let output = restarted.output();
    assert!(output.contains("superseded"), "{output}");
    assert!(output.contains("Remove meta.db from the data directory"), "{output}");

    // The replacement has every acknowledged write and keeps writing.
    assert_eq!(new.registries(&token).await, ["before"]);
    assert!(new.create_registry(&token, "after").await.is_success());

    // A graceful shutdown leaves a final snapshot, so the next restore
    // replays nothing.
    let pid = new.child.id().unwrap().to_string();
    assert!(std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    let status = new.exits().await;
    assert!(status.success(), "graceful shutdown exited with {status}: {}", new.output());
    assert!(new.output().contains("wrote a final metadata snapshot"), "{}", new.output());

    let mut later = spawn(work.path(), "later", &token);
    later.healthy().await;
    assert_eq!(later.registries(&token).await, ["after", "before"]);
    let restored = later
        .output()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["fields"]["message"] == "restored metadata from the bucket")
        .unwrap();
    let fields = &restored["fields"];
    assert_eq!(fields["generation"], 2, "{restored}");
    assert_eq!(fields["base"], fields["through"], "the restore replayed segments after the final snapshot: {restored}");
}
