//! Rotating the keys that sign protocol sessions (`gts_`, OCI's bearer
//! tokens). The keyring lives in the metadata store, so every replica signs
//! and verifies with the same keys. One replica at a time, holding a lease,
//! adds a new key once the signing key is older than the rotation period; the
//! key it replaces verifies only until the sessions it may have signed have
//! expired. Replicas reload the keyring every refresh interval, and at once
//! when a session names a key they do not have.

use std::{sync::Arc, time::Duration};

use chrono::{TimeDelta, Utc};
use serde_json::json;

use crate::{
    Carrack, Result,
    audit::{Actor, AuditRecord},
    auth::{MAX_SESSION_TTL, SessionKey},
    model::new_id,
};

const LEASE: &str = "session-keys";

#[derive(Clone, Debug)]
pub struct SessionKeyPolicy {
    /// How long a key signs before the next takes over.
    pub rotation: TimeDelta,
    /// How often replicas reload the keyring.
    pub refresh: Duration,
    /// The longest session a key signs; a replaced key verifies this long
    /// after it stops signing, plus `refresh`.
    pub max_ttl: Duration,
}

impl Default for SessionKeyPolicy {
    fn default() -> Self {
        Self { rotation: TimeDelta::hours(24), refresh: Duration::from_secs(60), max_ttl: MAX_SESSION_TTL }
    }
}

impl SessionKeyPolicy {
    /// How long a replaced key keeps verifying.
    fn grace(&self) -> TimeDelta {
        TimeDelta::from_std(self.max_ttl + self.refresh).expect("a short grace")
    }
}

impl Carrack {
    /// Loads the session keyring from the metadata store, adding the first
    /// key when none signs.
    pub async fn load_session_keys(&self) -> Result<()> {
        let mut keys = self.meta.session_keys().await?;
        if !keys.iter().any(|k| k.verify_until.is_none()) {
            self.add_session_key(&SessionKeyPolicy::default()).await?;
            keys = self.meta.session_keys().await?;
        }
        self.sessions.replace(keys);
        Ok(())
    }

    async fn add_session_key(&self, policy: &SessionKeyPolicy) -> Result<()> {
        let key = SessionKey {
            id: new_id(),
            secret: rand::random::<[u8; 32]>().to_vec(),
            created_at: Utc::now(),
            verify_until: None,
        };
        let previous_until = key.created_at + policy.grace();
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "session_key.rotate".to_owned(),
            target: key.id.clone(),
            details: json!({ "previous_verify_until": previous_until }),
            ip: None,
            user_agent: None,
        };
        self.meta.add_session_key(&key, previous_until, &audit).await?;
        tracing::info!(key = key.id, "rotated the session signing key");
        Ok(())
    }

    /// Adds a key if the signing key is older than the rotation period,
    /// under the lease so replicas do not rotate together, then reloads the
    /// keyring. Returns whether this call rotated.
    pub async fn rotate_session_key_if_due(&self, policy: &SessionKeyPolicy) -> Result<bool> {
        let due = |keys: &[SessionKey]| {
            keys.iter()
                .filter(|k| k.verify_until.is_none())
                .map(|k| k.created_at)
                .max()
                .is_none_or(|newest| Utc::now() - newest >= policy.rotation)
        };
        let mut rotated = false;
        if due(&self.meta.session_keys().await?)
            && self.meta.acquire_lease(LEASE, &self.instance_id, TimeDelta::minutes(1)).await?
        {
            // Another replica may have rotated while we took the lease.
            let result = async {
                if due(&self.meta.session_keys().await?) {
                    self.add_session_key(policy).await?;
                    rotated = true;
                }
                Ok::<_, crate::Error>(())
            }
            .await;
            self.meta.release_lease(LEASE, &self.instance_id).await?;
            result?;
        }
        self.sessions.replace(self.meta.session_keys().await?);
        Ok(rotated)
    }

    /// Rotates when due and reloads the keyring every `policy.refresh`.
    pub async fn rotate_session_keys_every(self: Arc<Self>, policy: SessionKeyPolicy) {
        loop {
            if let Err(err) = self.rotate_session_key_if_due(&policy).await {
                tracing::warn!(error = %err, "rotating session signing keys failed");
            }
            tokio::time::sleep(policy.refresh).await;
        }
    }

    /// Reloads the keyring for a session signed with a key this replica has
    /// not seen, at most once a second.
    pub(crate) async fn reload_session_keys_for_unknown_key(&self) -> Result<()> {
        {
            let mut last = self.session_keys_reloaded.lock().expect("reload time lock poisoned");
            if last.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
                return Ok(());
            }
            *last = Some(std::time::Instant::now());
        }
        self.sessions.replace(self.meta.session_keys().await?);
        Ok(())
    }
}
