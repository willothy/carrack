//! Cloud mode: Gantry Cloud is the identity provider for every org on this
//! server. A linked server registers itself with a registration token on
//! startup; the hosted server is configured with its client credentials.
//! Authorization (members, teams, roles, tokens) stays here.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Json,
    extract::{Query, State},
};
use chrono::Utc;
use gantry_core::{
    Error, Gantry,
    audit::{Actor, AuditRecord},
    auth::hash_secret,
    encryption::EncryptionKey,
    identity::CloudLink,
    outbound::Policy,
};
use gantry_oidc::Oidc;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use url::Url;

use crate::api::{ApiState, error::ApiError};

/// Associated data for the stored client secret.
const SECRET_CONTEXT: &str = "cloud-link";
/// The longest wait between registration attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// How this server reaches Gantry Cloud.
#[derive(Clone, Debug)]
pub struct CloudConfig {
    /// `GANTRY_CLOUD_URL`, also the OIDC issuer.
    pub url: Url,
    /// `GANTRY_CLOUD_REGISTRATION_TOKEN`: a linked server registers with it.
    pub registration_token: Option<String>,
    /// The hosted server's client credentials (`GANTRY_CLOUD_PRIMARY` with
    /// `GANTRY_CLOUD_CLIENT_ID` and `GANTRY_CLOUD_CLIENT_SECRET`); on the
    /// hosted server any signed-in user may create an org.
    pub primary: Option<(String, String)>,
}

/// This server's OIDC client at Gantry Cloud.
#[derive(Clone, Debug)]
pub struct CloudClient {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// The tenant's dashboard, allowed for CORS and sign-in redirects.
    pub dashboard_origin: Option<Url>,
}

pub struct CloudMode {
    pub config: CloudConfig,
    client: RwLock<Option<CloudClient>>,
    /// Talks to the cloud only, which the operator configured, so it may
    /// reach any address (a cloud on the private network included).
    pub(crate) oidc: Oidc,
}

#[derive(Deserialize)]
struct Registration {
    tenant: Value,
    client_id: String,
    client_secret: String,
    issuer: String,
    dashboard_origin: Option<String>,
}

impl CloudMode {
    pub fn new(config: CloudConfig) -> Self {
        let any = ["0.0.0.0/0", "::/0"].map(|net| net.parse().expect("a valid network")).to_vec();
        let client = config.primary.as_ref().map(|(id, secret)| CloudClient {
            issuer: issuer(&config.url),
            client_id: id.clone(),
            client_secret: secret.clone(),
            dashboard_origin: None,
        });
        Self { config, client: RwLock::new(client), oidc: Oidc::new(&Policy::new(any)) }
    }

    /// The client to sign in with, once registered.
    pub fn client(&self) -> Option<CloudClient> {
        self.client.read().expect("cloud client lock poisoned").clone()
    }

    /// Replaces the hosted server's client secret (a reloaded secret file).
    pub fn set_client_secret(&self, secret: &str) {
        if let Some(client) = self.client.write().expect("cloud client lock poisoned").as_mut() {
            client.client_secret = secret.to_owned();
        }
    }

    pub fn is_primary(&self) -> bool {
        self.config.primary.is_some()
    }

    /// Whether `origin` is the registered tenant's dashboard.
    pub fn is_dashboard_origin(&self, origin: &url::Origin) -> bool {
        self.client().and_then(|c| c.dashboard_origin).is_some_and(|url| &url.origin() == origin)
    }

    /// Uses the stored registration when it was made with the configured
    /// token for this cloud and public URL, and otherwise registers in the
    /// background, retrying with backoff until the cloud accepts. Call it
    /// once the listener is bound: the cloud calls back before it answers.
    pub async fn start(self: &Arc<Self>, gantry: Arc<Gantry>, key: EncryptionKey) -> gantry_core::Result<()> {
        let Some(token) = self.config.registration_token.clone() else {
            return Ok(());
        };
        if let Some(link) = gantry.meta.cloud_link().await?
            && link.cloud_url == self.config.url.as_str()
            && link.token_hash == hash_secret(&token)
            && link.public_url == gantry.config.public_url.as_str()
        {
            let secret = key.decrypt(SECRET_CONTEXT, &link.client_secret)?;
            let client = CloudClient {
                issuer: link.issuer,
                client_id: link.client_id,
                client_secret: String::from_utf8(secret).map_err(Error::internal)?,
                dashboard_origin: link.dashboard_origin.and_then(|o| o.parse().ok()),
            };
            tracing::info!(tenant = link.tenant, cloud = %self.config.url, "linked to Gantry Cloud");
            *self.client.write().expect("cloud client lock poisoned") = Some(client);
            return Ok(());
        }
        let cloud = self.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                match cloud.register(&gantry, &key, &token).await {
                    Ok(()) => return,
                    Err(err) => {
                        tracing::warn!(error = %err, retry_in = ?backoff, "registering with Gantry Cloud failed");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
            }
        });
        Ok(())
    }

    async fn register(&self, gantry: &Gantry, key: &EncryptionKey, token: &str) -> Result<(), String> {
        let url = self.config.url.join("v1/servers/register").map_err(|e| e.to_string())?;
        let public_url = gantry.config.public_url.as_str();
        let response = reqwest::Client::new()
            .post(url)
            .timeout(Duration::from_secs(30))
            .json(&json!({ "registration_token": token, "public_url": public_url }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status();
        if !status.is_success() {
            let body: Value = response.json().await.unwrap_or_default();
            let message = body["error"]["message"].as_str().unwrap_or("no details").to_owned();
            return Err(format!("the cloud answered {status}: {message}"));
        }
        let registration: Registration = response.json().await.map_err(|e| e.to_string())?;
        let tenant = registration.tenant["slug"].as_str().unwrap_or_default().to_owned();
        let dashboard_origin =
            registration.dashboard_origin.as_deref().map(Url::parse).transpose().map_err(|e| e.to_string())?;
        let link = CloudLink {
            cloud_url: self.config.url.to_string(),
            token_hash: hash_secret(token),
            public_url: public_url.to_owned(),
            tenant: tenant.clone(),
            issuer: registration.issuer.clone(),
            client_id: registration.client_id.clone(),
            client_secret: key
                .encrypt(SECRET_CONTEXT, registration.client_secret.as_bytes())
                .map_err(|e| e.to_string())?,
            private_key: None,
            dashboard_origin: dashboard_origin.as_ref().map(|o| o.origin().ascii_serialization()),
            registered_at: Utc::now(),
        };
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "cloud.register".to_owned(),
            target: tenant.clone(),
            details: json!({ "cloud_url": link.cloud_url, "client_id": link.client_id, "public_url": public_url }),
            ip: None,
            user_agent: None,
        };
        gantry.meta.put_cloud_link(&link, &audit).await.map_err(|e| e.to_string())?;
        tracing::info!(tenant, cloud = %self.config.url, "registered with Gantry Cloud");
        *self.client.write().expect("cloud client lock poisoned") = Some(CloudClient {
            issuer: registration.issuer,
            client_id: registration.client_id,
            client_secret: registration.client_secret,
            dashboard_origin,
        });
        Ok(())
    }

    /// Proves to the cloud that whoever holds the registration token
    /// answers at this public URL.
    fn challenge_response(&self, nonce: &str) -> Option<String> {
        let token = self.config.registration_token.as_ref()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC takes any key");
        mac.update(nonce.as_bytes());
        Some(hex::encode(mac.finalize().into_bytes()))
    }
}

/// The issuer for a cloud URL: the URL without a trailing slash.
pub fn issuer(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_owned()
}

#[derive(Deserialize)]
pub(crate) struct ChallengeParams {
    nonce: String,
}

/// `GET /cloud/challenge?nonce=`: HMAC-SHA256 of the nonce keyed with the
/// registration token.
pub(crate) async fn challenge(
    State(state): State<ApiState>,
    Query(params): Query<ChallengeParams>,
) -> Result<Json<Value>, ApiError> {
    if params.nonce.is_empty() || params.nonce.len() > 256 {
        return Err(Error::invalid("nonce must be 1 to 256 characters").into());
    }
    let response = state
        .settings
        .cloud
        .as_ref()
        .and_then(|cloud| cloud.challenge_response(&params.nonce))
        .ok_or_else(|| Error::not_found("this server is not registering with Gantry Cloud"))?;
    Ok(Json(json!({ "response": response })))
}
