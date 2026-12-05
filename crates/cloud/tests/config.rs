//! The database URL is required, and a `_FILE` variable or the config file
//! must satisfy it like the variable itself.

use std::process::{Command, Output};

fn config_check(env: &[(&str, &str)], args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_carrack-cloud"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("CARRACK_CLOUD_PUBLIC_URL", "https://cloud.example.com")
        .env("CARRACK_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .env("CARRACK_CLOUD_DEV", "true")
        .envs(env.iter().copied())
        .args(["config", "check"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn the_database_url_comes_from_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("database-url");
    std::fs::write(&secret, "postgres://cloud:hunter2@db.internal/cloud\n").unwrap();
    let secret = secret.to_str().unwrap();

    let missing = config_check(&[], &[]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--database-url"));

    let output = config_check(&[("CARRACK_CLOUD_DATABASE_URL_FILE", secret)], &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}{stdout}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains(&format!("url = \"file:{secret}\"  # CARRACK_CLOUD_DATABASE_URL_FILE")), "{stdout}");
    assert!(!stdout.contains("hunter2"), "{stdout}");

    let file = dir.path().join("carrack-cloud.toml");
    std::fs::write(&file, format!("[database]\nurl = \"file:{secret}\"\n")).unwrap();
    let output = config_check(&[], &["--config", file.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}{stdout}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("# config file"), "{stdout}");
}

#[test]
fn the_signup_allowlist_takes_emails_and_domains() {
    let url = [("CARRACK_CLOUD_DATABASE_URL", "postgres://cloud@db.internal/cloud")];
    let allow = |list: &'static str| {
        let mut env = url.to_vec();
        env.push(("CARRACK_CLOUD_SIGNUP_ALLOWLIST", list));
        config_check(&env, &[])
    };
    let output = allow("Will@Example.com, @corp.example");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    for bad in ["example.com", "@localhost", "a@b@c.com"] {
        let output = allow(bad);
        assert!(!output.status.success(), "{bad} was accepted");
        assert!(String::from_utf8_lossy(&output.stderr).contains("not an email or an @domain"), "{bad}");
    }
}
