//! Checks the settings and reads the secrets they reference, before anything
//! connects. `gantry config check` stops here.

use anyhow::{Context, bail};
use chrono::TimeDelta;
use gantry_config::{
    Secret, SecretRef,
    keyring::KeyringConfig,
    kms::{Kms, KmsKey, KmsOptions},
};
use gantry_core::gc::GcConfig;

use crate::cli::ServeArgs;

/// The secrets the settings name, read and (for files) watched.
pub struct Secrets {
    pub database_url: Option<Secret>,
    pub database_password: Option<Secret>,
    pub turso_auth_token: Option<Secret>,
    pub bootstrap_token: Option<Secret>,
    pub cloud_registration_token: Option<Secret>,
    pub cloud_client_secret: Option<Secret>,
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
        bail!("GANTRY_GC_GRACE and GANTRY_UPLOAD_TTL must be at least 1h unless GANTRY_GC_TEST_MODE is set");
    }
    Ok(gc)
}

/// Refuses combinations that cannot work, then reads every secret.
pub fn check(args: &ServeArgs) -> anyhow::Result<Secrets> {
    gc(args)?;
    if args.session_key_rotation.0 < TimeDelta::minutes(5) {
        bail!("GANTRY_SESSION_KEY_ROTATION must be at least 5m");
    }
    let turso_url = turso_url(args);
    if args.meta_log.is_some() && (args.database_url.is_some() || turso_url.is_some()) {
        bail!(
            "GANTRY_META_LOG makes the embedded database durable in a bucket; it cannot be combined with \
             GANTRY_DATABASE_URL (Postgres) or a Turso database URL (Turso Cloud sync)"
        );
    }
    if args.database_url.is_some() && turso_url.is_some() {
        bail!("set GANTRY_DATABASE_URL (Postgres) or a Turso database URL, not both");
    }
    if args.database_password.is_some() && args.database_url.is_none() {
        bail!("GANTRY_DATABASE_PASSWORD needs GANTRY_DATABASE_URL");
    }
    let database_url = load(&args.database_url, "GANTRY_DATABASE_URL")?;
    if let Some(url) = &database_url {
        let scheme = url::Url::parse(&url.get()).context("parsing GANTRY_DATABASE_URL")?.scheme().to_owned();
        if !matches!(scheme.as_str(), "postgres" | "postgresql") {
            bail!("GANTRY_DATABASE_URL must be a postgres:// URL, not {scheme}://");
        }
    }
    let turso_token = match &args.turso_auth_token {
        Some(token) => Some(token.clone()),
        None if std::env::var_os("TURSO_AUTH_TOKEN").is_some() => Some(SecretRef::Env("TURSO_AUTH_TOKEN".into())),
        None => None,
    };
    let kms = match args.kms_key.as_slice() {
        [] => None,
        keys => {
            let keys = keys
                .iter()
                .map(|k| k.parse::<KmsKey>().map_err(anyhow::Error::msg))
                .collect::<anyhow::Result<Vec<_>>>()
                .context("GANTRY_KMS_KEY")?;
            let options = KmsOptions {
                endpoint: args.kms_endpoint.clone(),
                vault_token: load(&args.vault_token, "GANTRY_VAULT_TOKEN")?,
                vault_kubernetes_role: args.vault_kubernetes_role.clone(),
            };
            Some(Kms::new(keys, options)?)
        }
    };
    let keyring = KeyringConfig {
        legacy: load(&args.encryption_key, "GANTRY_ENCRYPTION_KEY")?,
        keys: load(&args.encryption_keys, "GANTRY_ENCRYPTION_KEYS")?,
        active: args.encryption_active_key.clone(),
        kms,
    };
    if keyring.is_empty() && args.encryption_active_key.is_some() {
        bail!("GANTRY_ENCRYPTION_ACTIVE_KEY needs keys: GANTRY_ENCRYPTION_KEYS or GANTRY_KMS_KEY");
    }
    if !keyring.is_empty() {
        keyring.check()?;
    }
    let secrets = Secrets {
        database_url,
        database_password: load(&args.database_password, "GANTRY_DATABASE_PASSWORD")?,
        turso_auth_token: load(&turso_token, "GANTRY_TURSO_AUTH_TOKEN")?,
        bootstrap_token: load(&args.bootstrap_token, "GANTRY_BOOTSTRAP_TOKEN")?,
        cloud_registration_token: load(&args.cloud_registration_token, "GANTRY_CLOUD_REGISTRATION_TOKEN")?,
        cloud_client_secret: load(&args.cloud_client_secret, "GANTRY_CLOUD_CLIENT_SECRET")?,
        keyring,
    };
    check_cloud(args, &secrets)?;
    Ok(secrets)
}

fn check_cloud(args: &ServeArgs, secrets: &Secrets) -> anyhow::Result<()> {
    if args.cloud_url.is_none() {
        if args.cloud_registration_token.is_some() || args.cloud_primary {
            bail!("GANTRY_CLOUD_REGISTRATION_TOKEN and GANTRY_CLOUD_PRIMARY need GANTRY_CLOUD_URL");
        }
        return Ok(());
    }
    if args.cloud_primary && (args.cloud_client_id.is_none() || args.cloud_client_secret.is_none()) {
        bail!("GANTRY_CLOUD_PRIMARY needs GANTRY_CLOUD_CLIENT_ID and GANTRY_CLOUD_CLIENT_SECRET");
    }
    match (args.cloud_primary, &args.cloud_registration_token) {
        (true, Some(_)) => bail!("set GANTRY_CLOUD_PRIMARY or GANTRY_CLOUD_REGISTRATION_TOKEN, not both"),
        (false, None) => bail!("GANTRY_CLOUD_URL needs GANTRY_CLOUD_REGISTRATION_TOKEN (or GANTRY_CLOUD_PRIMARY)"),
        (false, Some(_)) if secrets.keyring.is_empty() => {
            bail!("GANTRY_CLOUD_REGISTRATION_TOKEN needs an encryption key to store the cloud credentials")
        }
        _ => Ok(()),
    }
}
