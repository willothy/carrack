//! Graceful shutdown of the `carrack` binary: SIGTERM fails /readyz, closes
//! the listener, lets an upload in flight finish, and stops the process; an
//! upload that stalls past CARRACK_SHUTDOWN_TIMEOUT does not hold it up.
//! scripts/operations-e2e.sh drains a docker push.

use std::{
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use bytes::Bytes;
use reqwest::{Client, StatusCode, header};
use serde_json::json;

struct Carrack {
    child: Child,
    base: String,
    metrics: String,
    admin: String,
    dir: tempfile::TempDir,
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

async fn start(env: &[(&str, &str)]) -> Carrack {
    let dir = tempfile::tempdir().unwrap();
    let (port, metrics_port) = (free_port(), free_port());
    let base = format!("http://127.0.0.1:{port}");
    let admin = carrack_core::auth::generate_token().2;
    let mut command = Command::new(env!("CARGO_BIN_EXE_carrack"));
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "info")
        .env("CARRACK_LISTEN", format!("127.0.0.1:{port}"))
        .env("CARRACK_METRICS_LISTEN", format!("127.0.0.1:{metrics_port}"))
        .env("CARRACK_PUBLIC_URL", &base)
        .env("CARRACK_DATA_DIR", dir.path().join("data"))
        .env("CARRACK_BOOTSTRAP_TOKEN", &admin)
        .env("CARRACK_DEFAULT_ORG", "acme")
        .stdout(Stdio::from(std::fs::File::create(dir.path().join("carrack.log")).unwrap()))
        .stderr(Stdio::from(std::fs::File::create(dir.path().join("stderr.log")).unwrap()));
    for (name, value) in env {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    let carrack = Carrack { child, base, metrics: format!("http://127.0.0.1:{metrics_port}"), admin, dir };
    for _ in 0..300 {
        if reqwest::get(format!("{}/readyz", carrack.base)).await.is_ok_and(|r| r.status().is_success()) {
            return carrack;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("carrack did not start: {}", carrack.logs());
}

impl Carrack {
    fn logs(&self) -> String {
        let read = |name| std::fs::read_to_string(self.dir.path().join(name)).unwrap_or_default();
        read("carrack.log") + &read("stderr.log")
    }

    fn terminate(&self) {
        let status = Command::new("kill").args(["-TERM", &self.child.id().to_string()]).status().unwrap();
        assert!(status.success());
    }

    /// Waits for the process to exit and returns whether it succeeded.
    async fn exited(&mut self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("carrack still running after {within:?}:\n{}", self.logs());
    }

    /// Starts a blob upload and sends its first chunk, returning the sender
    /// of the rest and the PATCH in flight.
    async fn upload(
        &self,
    ) -> (
        tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
        tokio::task::JoinHandle<reqwest::Result<reqwest::Response>>,
    ) {
        let http = Client::new();
        let created = http
            .post(format!("{}/api/v1/orgs/acme/registries", self.base))
            .bearer_auth(&self.admin)
            .json(&json!({ "slug": "containers", "format": "oci" }))
            .send()
            .await
            .unwrap();
        assert!(created.status().is_success() || created.status() == StatusCode::CONFLICT);
        let started = http
            .post(format!("{}/v2/acme/containers/app/blobs/uploads/", self.base))
            .basic_auth("admin", Some(&self.admin))
            .send()
            .await
            .unwrap();
        assert_eq!(started.status(), StatusCode::ACCEPTED);
        let location = started.headers()[header::LOCATION].to_str().unwrap().to_owned();
        let (chunks, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        let body = reqwest::Body::wrap_stream(futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|chunk| (chunk, receiver))
        }));
        let patch = http
            .patch(format!("{}{location}", self.base))
            .basic_auth("admin", Some(&self.admin))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send();
        let patch = tokio::spawn(patch);
        chunks.send(Ok(Bytes::from(vec![7u8; 64 * 1024]))).await.unwrap();
        for _ in 0..100 {
            let metrics = reqwest::get(format!("{}/metrics", self.metrics)).await.unwrap().text().await.unwrap();
            if metrics.contains(r#"carrack_uploads_in_flight{format="oci"} 1"#) {
                return (chunks, patch);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the upload never started streaming");
    }
}

#[tokio::test]
async fn sigterm_drains_an_upload_in_flight() {
    let mut carrack = start(&[("CARRACK_SHUTDOWN_DELAY", "1s"), ("CARRACK_SHUTDOWN_TIMEOUT", "30s")]).await;
    let (chunks, patch) = carrack.upload().await;
    carrack.terminate();

    // During the delay the server still serves, and says it is going away.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ready = reqwest::get(format!("{}/readyz", carrack.base)).await.unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready.json::<serde_json::Value>().await.unwrap()["checks"]["shutdown"], "draining");

    // After it, the listener is closed but the metrics listener still answers.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(reqwest::get(format!("{}/healthz", carrack.base)).await.is_err(), "the listener is still open");
    let ready = reqwest::get(format!("{}/readyz", carrack.metrics)).await.unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

    // The upload in flight finishes, and then the process exits cleanly.
    for _ in 0..4 {
        chunks.send(Ok(Bytes::from(vec![7u8; 64 * 1024]))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(chunks);
    let response = patch.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED, "{}", carrack.logs());
    assert_eq!(response.headers()[header::RANGE], format!("0-{}", 5 * 64 * 1024 - 1));
    assert!(carrack.exited(Duration::from_secs(10)).await, "{}", carrack.logs());
    assert!(carrack.logs().contains("waiting for requests in flight"), "{}", carrack.logs());
}

#[tokio::test]
async fn a_stalled_upload_does_not_outlast_the_shutdown_timeout() {
    let mut carrack = start(&[("CARRACK_SHUTDOWN_TIMEOUT", "1s"), ("CARRACK_BODY_IDLE_TIMEOUT", "0")]).await;
    let (_chunks, patch) = carrack.upload().await;
    let terminated = Instant::now();
    carrack.terminate();
    assert!(carrack.exited(Duration::from_secs(10)).await, "{}", carrack.logs());
    assert!(terminated.elapsed() < Duration::from_secs(5), "took {:?}", terminated.elapsed());
    assert!(patch.await.unwrap().is_err(), "the stalled upload was cut off");
    assert!(carrack.logs().contains("still in flight at CARRACK_SHUTDOWN_TIMEOUT"), "{}", carrack.logs());
}
