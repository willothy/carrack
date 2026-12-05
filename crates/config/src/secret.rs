//! Secret settings. A secret's value may be written inline, or as a
//! reference to a file (`file:/run/secrets/db-password`) or an environment
//! variable (`env:DB_PASSWORD`). A file is read again when it changes, so a
//! rotated Kubernetes or Docker secret takes effect without a restart.

use std::{fmt, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use tokio::sync::watch;

/// How often files behind secrets are checked for changes.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

/// A secret setting as configured: its value, or where to read it.
#[derive(Clone, PartialEq, Eq)]
pub enum SecretRef {
    Literal(String),
    File(PathBuf),
    Env(String),
}

impl FromStr for SecretRef {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(path) = s.strip_prefix("file:") {
            if path.is_empty() {
                return Err("file: needs a path".to_owned());
            }
            return Ok(Self::File(path.into()));
        }
        if let Some(name) = s.strip_prefix("env:") {
            if name.is_empty() {
                return Err("env: needs a variable name".to_owned());
            }
            return Ok(Self::Env(name.to_owned()));
        }
        Ok(Self::Literal(s.to_owned()))
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

impl SecretRef {
    /// Where the value comes from, without the value.
    pub fn describe(&self) -> String {
        match self {
            Self::Literal(_) => "<redacted>".to_owned(),
            Self::File(path) => format!("file:{}", path.display()),
            Self::Env(name) => format!("env:{name}"),
        }
    }

    /// Reads the value now. Files lose their trailing line break, which
    /// `echo` and most secret tooling add.
    pub fn read(&self) -> anyhow::Result<String> {
        match self {
            Self::Literal(value) => Ok(value.clone()),
            Self::Env(name) => std::env::var(name).with_context(|| format!("reading the environment variable {name}")),
            Self::File(path) => {
                let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
                Ok(text.trim_end_matches(['\n', '\r']).to_owned())
            }
        }
    }

    /// Reads the value and, for a file, keeps reading it every
    /// [`RELOAD_INTERVAL`] while the returned secret is in use. `setting`
    /// names it in the logs.
    pub fn load(&self, setting: &str) -> anyhow::Result<Secret> {
        self.load_every(setting, RELOAD_INTERVAL)
    }

    pub fn load_every(&self, setting: &str, interval: Duration) -> anyhow::Result<Secret> {
        let value = self.read().with_context(|| format!("reading {setting}"))?;
        if value.is_empty() {
            bail!("{setting} is empty ({})", self.describe());
        }
        let (tx, rx) = watch::channel(Arc::<str>::from(value));
        if let Self::File(path) = self {
            tokio::spawn(watch_file(setting.to_owned(), path.clone(), tx, interval));
        }
        Ok(Secret { setting: setting.into(), rx })
    }
}

/// Re-reads `path` until every [`Secret`] watching it is dropped.
async fn watch_file(setting: String, path: PathBuf, tx: watch::Sender<Arc<str>>, interval: Duration) {
    let reference = SecretRef::File(path.clone());
    let mut failing = false;
    loop {
        tokio::select! {
            () = tx.closed() => return,
            () = tokio::time::sleep(interval) => {}
        }
        match reference.read() {
            Ok(value) if value.is_empty() => {
                if !failing {
                    tracing::warn!(setting, path = %path.display(), "the secret file is empty; keeping the previous value");
                }
                failing = true;
            }
            Ok(value) => {
                failing = false;
                let changed = tx.send_if_modified(|current| {
                    if **current == *value {
                        return false;
                    }
                    *current = value.into();
                    true
                });
                if changed {
                    tracing::info!(setting, path = %path.display(), "reloaded a secret from its file");
                }
            }
            Err(err) => {
                if !failing {
                    tracing::warn!(setting, error = %format!("{err:#}"), "the secret file cannot be read; keeping the previous value");
                }
                failing = true;
            }
        }
    }
}

/// A secret's current value, which changes when its file does.
#[derive(Clone)]
pub struct Secret {
    setting: Arc<str>,
    rx: watch::Receiver<Arc<str>>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({}: <redacted>)", self.setting)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::fixed("a literal", value)
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::fixed("a literal", value)
    }
}

impl Secret {
    /// A value that never changes.
    pub fn fixed(setting: &str, value: impl Into<Arc<str>>) -> Self {
        let (tx, rx) = watch::channel(value.into());
        // The value stays readable after the sender is gone.
        drop(tx);
        Self { setting: setting.into(), rx }
    }

    pub fn setting(&self) -> &str {
        &self.setting
    }

    pub fn get(&self) -> Arc<str> {
        self.rx.borrow().clone()
    }

    /// Runs `apply` with each new value, until every clone of this secret
    /// is dropped. `apply` does not run for the current value.
    pub fn on_change(&self, mut apply: impl FnMut(&str) + Send + 'static) {
        let mut rx = self.rx.clone();
        rx.mark_unchanged();
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let value = rx.borrow_and_update().clone();
                apply(&value);
            }
        });
    }

    /// Resolves when the value next changes; never, for a fixed value.
    pub async fn changed(&mut self) {
        if self.rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_references() {
        assert_eq!("file:/run/secrets/x".parse(), Ok(SecretRef::File("/run/secrets/x".into())));
        assert_eq!("env:DB_PASSWORD".parse(), Ok(SecretRef::Env("DB_PASSWORD".into())));
        assert_eq!("hunter2".parse(), Ok(SecretRef::Literal("hunter2".into())));
        assert_eq!("postgres://u:p@h/db".parse(), Ok(SecretRef::Literal("postgres://u:p@h/db".into())));
        assert!("file:".parse::<SecretRef>().is_err());
        assert!("env:".parse::<SecretRef>().is_err());
        assert_eq!(format!("{:?}", SecretRef::Literal("hunter2".into())), "<redacted>");
    }

    #[test]
    fn reads_files_without_the_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "s3cret\n").unwrap();
        assert_eq!(SecretRef::File(path).read().unwrap(), "s3cret");
        assert!(SecretRef::File(dir.path().join("missing")).read().is_err());
        assert!(SecretRef::Env("CARRACK_TEST_SURELY_UNSET".into()).read().is_err());
    }

    #[tokio::test]
    async fn reloads_a_changed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "one").unwrap();
        let mut secret = SecretRef::File(path.clone()).load_every("TEST", Duration::from_millis(20)).unwrap();
        assert_eq!(&*secret.get(), "one");
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        secret.on_change(move |value| seen_tx.send(value.to_owned()).unwrap());
        // An empty or missing file keeps the old value.
        std::fs::write(&path, "").unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(&*secret.get(), "one");
        // Kubernetes swaps a symlinked directory; a rename is the same to us.
        std::fs::write(dir.path().join("next"), "two\n").unwrap();
        std::fs::rename(dir.path().join("next"), &path).unwrap();
        tokio::time::timeout(Duration::from_secs(2), secret.changed()).await.unwrap();
        assert_eq!(&*secret.get(), "two");
        assert_eq!(seen.recv().await.unwrap(), "two");
    }
}
