//! Checks the settings and reads the secrets they reference, before anything
//! connects. `carrack config check` stops here.

use anyhow::{Context, bail};
use carrack_config::{Secret, SecretRef, keyring::KeyringConfig};
use carrack_core::{
    gc::{GcConfig, Period},
    limits::BodyLimits,
};
use carrack_server::{limits::Limits, webhooks::WebhookConfig};
use chrono::TimeDelta;

use crate::cli::{Redirects, ServeArgs};

/// The secrets the settings name, read and (for files) watched.
pub struct Secrets {
    pub database_url: Option<Secret>,
    pub database_password: Option<Secret>,
    pub turso_auth_token: Option<Secret>,
    pub bootstrap_token: Option<Secret>,
    pub cloud_registration_token: Option<Secret>,
    pub cloud_client_secret: Option<Secret>,
    pub audit_export_token: Option<Secret>,
    pub keyring: KeyringConfig,
}

fn load(reference: &Option<SecretRef>, setting: &str) -> anyhow::Result<Option<Secret>> {
    reference.as_ref().map(|r| r.load(setting)).transpose()
}

/// The Turso database URL, from either variable.
pub fn turso_url(args: &ServeArgs) -> Option<String> {
    args.turso_database_url.clone().or_else(|| std::env::var("TURSO_DATABASE_URL").ok())
}

pub fn gc(args: &ServeArgs) -> anyhow::Result<GcConfig> {
    let gc = GcConfig { grace: args.gc_grace.0, upload_ttl: args.upload_ttl.0 };
    if !args.gc_test_mode && (gc.grace < TimeDelta::hours(1) || gc.upload_ttl < TimeDelta::hours(1)) {
        bail!("CARRACK_GC_GRACE and CARRACK_UPLOAD_TTL must be at least 1h unless CARRACK_GC_TEST_MODE is set");
    }
    Ok(gc)
}

/// The request limits, and the body limits the formats apply.
pub fn limits(args: &ServeArgs) -> (Limits, BodyLimits) {
    let enabled = |period: &Period| period.0.to_std().ok().filter(|duration| !duration.is_zero());
    let limits = Limits {
        api_body: args.api_body_limit.0,
        request_timeout: enabled(&args.request_timeout),
        body_idle_timeout: enabled(&args.body_idle_timeout),
        api_rate: args.api_rate_limit.0,
        auth_failure_rate: args.auth_failure_rate_limit.0,
    };
    let body_limits = BodyLimits {
        manifest: args.manifest_body_limit.0,
        npm_document: args.npm_document_body_limit.0,
        maven_file: args.maven_file_limit.0 as u64,
    };
    (limits, body_limits)
}

/// How long presigned download URLs live, when CARRACK_STORAGE_REDIRECTS is
/// on. Whether the store can presign is known only once it is opened.
pub fn redirect_ttl(args: &ServeArgs) -> anyhow::Result<Option<std::time::Duration>> {
    if args.storage_redirects == Redirects::Off {
        if args.storage_public_base_url.is_some() {
            bail!("CARRACK_STORAGE_PUBLIC_BASE_URL needs CARRACK_STORAGE_REDIRECTS=on");
        }
        return Ok(None);
    }
    if let Some(url) = &args.storage_public_base_url
        && (!matches!(url.scheme(), "http" | "https") || url.query().is_some())
    {
        bail!("CARRACK_STORAGE_PUBLIC_BASE_URL must be an http(s) URL without a query");
    }
    let ttl = args
        .storage_redirect_ttl
        .0
        .to_std()
        .ok()
        .filter(|ttl| (1..=7 * 86_400).contains(&ttl.as_secs()))
        .context("CARRACK_STORAGE_REDIRECT_TTL must be between 1s and 7d")?;
    Ok(Some(ttl))
}

pub fn webhooks(args: &ServeArgs) -> anyhow::Result<WebhookConfig> {
    let config = WebhookConfig {
        retry_for: args.webhook_retry_for.0,
        first_retry: args.webhook_first_retry.0,
        timeout: args
            .webhook_timeout
            .0
            .to_std()
            .ok()
            .filter(|t| (1..=60).contains(&t.as_secs()))
            .context("CARRACK_WEBHOOK_TIMEOUT must be between 1s and 60s")?,
        disable_after_failures: args.webhook_disable_after_failures,
        disable_after: args.webhook_disable_after.0,
        ..WebhookConfig::default()
    };
    if config.first_retry < TimeDelta::seconds(1) || config.retry_for < config.first_retry {
        bail!("CARRACK_WEBHOOK_FIRST_RETRY must be at least 1s and CARRACK_WEBHOOK_RETRY_FOR at least as long");
    }
    if config.disable_after_failures < 1 || config.disable_after < TimeDelta::zero() {
        bail!(
            "CARRACK_WEBHOOK_DISABLE_AFTER_FAILURES must be at least 1 and CARRACK_WEBHOOK_DISABLE_AFTER not negative"
        );
    }
    Ok(config)
}

/// Refuses combinations that cannot work, then reads every secret.
pub fn check(args: &ServeArgs) -> anyhow::Result<Secrets> {
    gc(args)?;
    webhooks(args)?;
    if args.audit_export_roll_events == 0 || args.audit_export_roll_after.0 < TimeDelta::seconds(1) {
        bail!("CARRACK_AUDIT_EXPORT_ROLL_EVENTS must be at least 1 and CARRACK_AUDIT_EXPORT_ROLL_AFTER at least 1s");
    }
    if args.audit_export_token.is_some() && args.audit_export_url.is_none() {
        bail!("CARRACK_AUDIT_EXPORT_TOKEN needs CARRACK_AUDIT_EXPORT_URL");
    }
    if let Some(url) = &args.audit_export_url
        && !matches!(url.scheme(), "http" | "https")
    {
        bail!("CARRACK_AUDIT_EXPORT_URL must be an http(s) URL");
    }
    redirect_ttl(args)?;
    if args.session_key_rotation.0 < TimeDelta::minutes(5) {
        bail!("CARRACK_SESSION_KEY_ROTATION must be at least 5m");
    }
    let turso_url = turso_url(args);
    if args.meta_log.is_some() && (args.database_url.is_some() || turso_url.is_some()) {
        bail!(
            "CARRACK_META_LOG makes the embedded database durable in a bucket; it cannot be combined with \
             CARRACK_DATABASE_URL (Postgres) or a Turso database URL (Turso Cloud sync)"
        );
    }
    if args.database_url.is_some() && turso_url.is_some() {
        bail!("set CARRACK_DATABASE_URL (Postgres) or a Turso database URL, not both");
    }
    if args.database_password.is_some() && args.database_url.is_none() {
        bail!("CARRACK_DATABASE_PASSWORD needs CARRACK_DATABASE_URL");
    }
    let database_url = load(&args.database_url, "CARRACK_DATABASE_URL")?;
    if let Some(url) = &database_url {
        let scheme = url::Url::parse(&url.get()).context("parsing CARRACK_DATABASE_URL")?.scheme().to_owned();
        if !matches!(scheme.as_str(), "postgres" | "postgresql") {
            bail!("CARRACK_DATABASE_URL must be a postgres:// URL, not {scheme}://");
        }
    }
    let turso_token = match &args.turso_auth_token {
        Some(token) => Some(token.clone()),
        None if std::env::var_os("TURSO_AUTH_TOKEN").is_some() => Some(SecretRef::Env("TURSO_AUTH_TOKEN".into())),
        None => None,
    };
    let keyring = args.keyring.load()?;
    let secrets = Secrets {
        database_url,
        database_password: load(&args.database_password, "CARRACK_DATABASE_PASSWORD")?,
        turso_auth_token: load(&turso_token, "CARRACK_TURSO_AUTH_TOKEN")?,
        bootstrap_token: load(&args.bootstrap_token, "CARRACK_BOOTSTRAP_TOKEN")?,
        cloud_registration_token: load(&args.cloud_registration_token, "CARRACK_CLOUD_REGISTRATION_TOKEN")?,
        cloud_client_secret: load(&args.cloud_client_secret, "CARRACK_CLOUD_CLIENT_SECRET")?,
        audit_export_token: load(&args.audit_export_token, "CARRACK_AUDIT_EXPORT_TOKEN")?,
        keyring,
    };
    check_cloud(args, &secrets)?;
    Ok(secrets)
}

fn check_cloud(args: &ServeArgs, secrets: &Secrets) -> anyhow::Result<()> {
    if args.cloud_url.is_none() {
        if args.cloud_registration_token.is_some() || args.cloud_primary {
            bail!("CARRACK_CLOUD_REGISTRATION_TOKEN and CARRACK_CLOUD_PRIMARY need CARRACK_CLOUD_URL");
        }
        return Ok(());
    }
    if args.cloud_primary && (args.cloud_client_id.is_none() || args.cloud_client_secret.is_none()) {
        bail!("CARRACK_CLOUD_PRIMARY needs CARRACK_CLOUD_CLIENT_ID and CARRACK_CLOUD_CLIENT_SECRET");
    }
    match (args.cloud_primary, &args.cloud_registration_token) {
        (true, Some(_)) => bail!("set CARRACK_CLOUD_PRIMARY or CARRACK_CLOUD_REGISTRATION_TOKEN, not both"),
        (false, None) => bail!("CARRACK_CLOUD_URL needs CARRACK_CLOUD_REGISTRATION_TOKEN (or CARRACK_CLOUD_PRIMARY)"),
        (false, Some(_)) if secrets.keyring.is_empty() => {
            bail!("CARRACK_CLOUD_REGISTRATION_TOKEN needs an encryption key to store the cloud credentials")
        }
        _ => Ok(()),
    }
}
