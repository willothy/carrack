//! Cloud mode: Carrack Cloud is the identity provider for every org on this
//! server. A linked server registers itself with a registration token on
//! startup; the hosted server is configured with its client credentials.
//! Authorization (members, teams, roles, tokens) stays here.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Query, State},
};
use carrack_core::{
    Carrack, Error,
    audit::{Actor, AuditRecord},
    auth::hash_secret,
    encryption::{CLOUD_KEY_CONTEXT, CLOUD_SECRET_CONTEXT, EncryptionKey},
    identity::CloudLink,
    outbound::Policy,
    security::CloudSessions,
};
use carrack_oidc::{ClientAuth, Oidc};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use url::Url;

pub use self::key::{ASSERTION_TYPE, ClientKey};
use crate::api::{ApiState, error::ApiError};

mod key;

/// The longest wait between registration attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// How long the cloud's answer about a cloud session holds: signing one out
/// at the cloud ends the sessions it opened here within this long.
const SESSION_CHECK_TTL: Duration = Duration::from_secs(60);

/// How this server reaches Carrack Cloud.
#[derive(Clone, Debug)]
pub struct CloudConfig {
    /// `CARRACK_CLOUD_URL`, also the OIDC issuer.
    pub url: Url,
    /// `CARRACK_CLOUD_REGISTRATION_TOKEN`: a linked server registers with it.
    pub registration_token: Option<String>,
    /// The hosted server's client credentials (`CARRACK_CLOUD_PRIMARY` with
    /// `CARRACK_CLOUD_CLIENT_ID` and `CARRACK_CLOUD_CLIENT_SECRET`); on the
    /// hosted server any signed-in user may create an org.
    pub primary: Option<(String, String)>,
}

/// How this server authenticates to the cloud's token endpoint.
#[derive(Clone, Debug)]
pub enum Credentials {
    /// `private_key_jwt`, with the key made at registration.
    Key(Arc<ClientKey>),
    /// A client secret: the hosted server's, or a linked server's from
    /// before keys until it rolls to one.
    Secret(String),
}

/// This server's OIDC client at Carrack Cloud.
#[derive(Clone, Debug)]
pub struct CloudClient {
    pub issuer: String,
    pub client_id: String,
    pub credentials: Credentials,
    /// The tenant's dashboard, allowed for CORS and sign-in redirects.
    pub dashboard_origin: Option<Url>,
}

impl CloudClient {
    /// Redeems a sign-in code at the cloud, returning the unverified ID token.
    pub(crate) async fn exchange_code(
        &self,
        oidc: &Oidc,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> carrack_oidc::Result<String> {
        match &self.credentials {
            Credentials::Secret(secret) => {
                oidc.exchange_code(&self.issuer, (&self.client_id, secret), code, redirect_uri, verifier).await
            }
            Credentials::Key(key) => {
                let sign = |endpoint: &str| key.assertion(&self.client_id, endpoint).map_err(|e| e.to_string());
                let auth = ClientAuth::Assertion(&sign);
                oidc.exchange_code_as(&self.issuer, &self.client_id, auth, code, redirect_uri, verifier).await
            }
        }
    }
}

pub struct CloudMode {
    pub config: CloudConfig,
    client: RwLock<Option<CloudClient>>,
    /// Talks to the cloud only, which the operator configured, so it may
    /// reach any address (a cloud on the private network included).
    pub(crate) oidc: Oidc,
    /// The cloud's latest answers about cloud sessions, by session id, and
    /// how long each holds.
    sessions: Mutex<HashMap<String, (Instant, bool)>>,
    session_check_ttl: Duration,
}

#[derive(Deserialize)]
struct Registration {
    tenant: Value,
    client_id: String,
    /// Only from a cloud that predates keys.
    client_secret: Option<String>,
    issuer: String,
    dashboard_origin: Option<String>,
}

impl CloudMode {
    pub fn new(config: CloudConfig) -> Self {
        let any = ["0.0.0.0/0", "::/0"].map(|net| net.parse().expect("a valid network")).to_vec();
        let client = config.primary.as_ref().map(|(id, secret)| CloudClient {
            issuer: issuer(&config.url),
            client_id: id.clone(),
            credentials: Credentials::Secret(secret.clone()),
            dashboard_origin: None,
        });
        Self {
            config,
            client: RwLock::new(client),
            oidc: Oidc::new(&Policy::new(any)),
            sessions: Mutex::default(),
            session_check_ttl: SESSION_CHECK_TTL,
        }
    }

    /// How long the cloud's answer about a cloud session holds (a minute by
    /// default).
    pub fn with_session_check_ttl(mut self, ttl: Duration) -> Self {
        self.session_check_ttl = ttl;
        self
    }

    /// The client to sign in with, once registered.
    pub fn client(&self) -> Option<CloudClient> {
        self.client.read().expect("cloud client lock poisoned").clone()
    }

    fn set_client(&self, client: CloudClient) {
        *self.client.write().expect("cloud client lock poisoned") = Some(client);
    }

    /// Replaces the hosted server's client secret (a reloaded secret file).
    pub fn set_client_secret(&self, secret: &str) {
        if let Some(client) = self.client.write().expect("cloud client lock poisoned").as_mut() {
            client.credentials = Credentials::Secret(secret.to_owned());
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
    /// A registration from before keys rolls to a key in the background.
    pub async fn start(self: &Arc<Self>, carrack: Arc<Carrack>, key: EncryptionKey) -> carrack_core::Result<()> {
        let Some(token) = self.config.registration_token.clone() else {
            return Ok(());
        };
        if let Some(link) = carrack.meta.cloud_link().await?
            && link.cloud_url == self.config.url.as_str()
            && link.token_hash == hash_secret(&token)
            && link.public_url == carrack.config.public_url.as_str()
        {
            let credentials = stored_credentials(&link, &key)?;
            let legacy = matches!(credentials, Credentials::Secret(_));
            self.set_client(CloudClient {
                issuer: link.issuer.clone(),
                client_id: link.client_id.clone(),
                credentials,
                dashboard_origin: link.dashboard_origin.as_deref().and_then(|o| o.parse().ok()),
            });
            tracing::info!(tenant = link.tenant, cloud = %self.config.url, "linked to Carrack Cloud");
            if legacy {
                let cloud = self.clone();
                tokio::spawn(async move {
                    match cloud.roll_key(&carrack, &key).await {
                        Ok(()) => tracing::info!("moved from a client secret to a key for Carrack Cloud"),
                        Err(err) => {
                            tracing::warn!(error = %err, "rolling to a key for Carrack Cloud failed; keeping the client secret")
                        }
                    }
                });
            }
            return Ok(());
        }
        let cloud = self.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                match cloud.register(&carrack, &key, &token).await {
                    Ok(()) => return,
                    Err(err) => {
                        tracing::warn!(error = %err, retry_in = ?backoff, "registering with Carrack Cloud failed");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
            }
        });
        Ok(())
    }

    async fn register(&self, carrack: &Carrack, key: &EncryptionKey, token: &str) -> Result<(), String> {
        let url = self.config.url.join("v1/servers/register").map_err(|e| e.to_string())?;
        let public_url = carrack.config.public_url.as_str();
        let client_key = ClientKey::generate().map_err(|e| e.to_string())?;
        let body = json!({ "registration_token": token, "public_url": public_url, "jwks": client_key.jwks() });
        let response = reqwest::Client::new()
            .post(url)
            .timeout(Duration::from_secs(30))
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let registration: Registration = answer(response).await?;
        let tenant = registration.tenant["slug"].as_str().unwrap_or_default().to_owned();
        let dashboard_origin =
            registration.dashboard_origin.as_deref().map(Url::parse).transpose().map_err(|e| e.to_string())?;
        let (credentials, client_secret, private_key) = match registration.client_secret {
            Some(secret) => {
                let sealed = key.encrypt(CLOUD_SECRET_CONTEXT, secret.as_bytes()).map_err(|e| e.to_string())?;
                (Credentials::Secret(secret), sealed, None)
            }
            None => {
                let sealed = key.encrypt(CLOUD_KEY_CONTEXT, client_key.der()).map_err(|e| e.to_string())?;
                (Credentials::Key(Arc::new(client_key)), Vec::new(), Some(sealed))
            }
        };
        let link = CloudLink {
            cloud_url: self.config.url.to_string(),
            token_hash: hash_secret(token),
            public_url: public_url.to_owned(),
            tenant: tenant.clone(),
            issuer: registration.issuer.clone(),
            client_id: registration.client_id.clone(),
            client_secret,
            private_key,
            dashboard_origin: dashboard_origin.as_ref().map(|o| o.origin().ascii_serialization()),
            registered_at: Utc::now(),
        };
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "cloud.register".to_owned(),
            target: tenant.clone(),
            details: json!({
                "cloud_url": link.cloud_url,
                "client_id": link.client_id,
                "public_url": public_url,
                "key_id": client_key_id(&credentials),
            }),
            ip: None,
            user_agent: None,
        };
        carrack.meta.put_cloud_link(&link, &audit).await.map_err(|e| e.to_string())?;
        tracing::info!(tenant, cloud = %self.config.url, "registered with Carrack Cloud");
        self.set_client(CloudClient {
            issuer: registration.issuer,
            client_id: registration.client_id,
            credentials,
            dashboard_origin,
        });
        Ok(())
    }

    /// Replaces this server's key at the cloud with a new one, proving
    /// itself with the current key (or the client secret it registered with
    /// before keys), then stores the new key sealed and uses it.
    pub async fn roll_key(&self, carrack: &Carrack, key: &EncryptionKey) -> Result<(), String> {
        let client = self.client().ok_or("not registered with Carrack Cloud")?;
        let mut link = carrack.meta.cloud_link().await.map_err(|e| e.to_string())?.ok_or("no stored registration")?;
        let new_key = ClientKey::generate().map_err(|e| e.to_string())?;
        let url = self.config.url.join("v1/servers/keys").map_err(|e| e.to_string())?;
        let mut body = json!({ "jwks": new_key.jwks() });
        let mut request = reqwest::Client::new().post(url).timeout(Duration::from_secs(30));
        match &client.credentials {
            Credentials::Secret(secret) => request = request.basic_auth(&client.client_id, Some(secret)),
            Credentials::Key(current) => {
                let audience = format!("{}/oauth/token", client.issuer);
                body["client_assertion_type"] = json!(ASSERTION_TYPE);
                body["client_assertion"] =
                    json!(current.assertion(&client.client_id, &audience).map_err(|e| e.to_string())?);
            }
        }
        let _: Value = answer(request.json(&body).send().await.map_err(|e| e.to_string())?).await?;
        link.private_key = Some(key.encrypt(CLOUD_KEY_CONTEXT, new_key.der()).map_err(|e| e.to_string())?);
        link.client_secret = Vec::new();
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "cloud.key.roll".to_owned(),
            target: link.tenant.clone(),
            details: json!({ "client_id": link.client_id, "key_id": new_key.kid() }),
            ip: None,
            user_agent: None,
        };
        carrack.meta.put_cloud_link(&link, &audit).await.map_err(|e| e.to_string())?;
        self.set_client(CloudClient { credentials: Credentials::Key(Arc::new(new_key)), ..client });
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

impl CloudMode {
    /// Asks the cloud whether the session `sid`, which signed in to this
    /// server, is still signed in.
    async fn session_active(&self, sid: &str) -> Result<bool, String> {
        let client = self.client().ok_or("not registered with Carrack Cloud")?;
        let url = self.config.url.join("v1/servers/sessions").map_err(|e| e.to_string())?;
        let mut body = json!({ "sid": sid });
        let mut request = reqwest::Client::new().post(url).timeout(Duration::from_secs(10));
        match &client.credentials {
            Credentials::Secret(secret) => request = request.basic_auth(&client.client_id, Some(secret)),
            Credentials::Key(key) => {
                body["client_assertion_type"] = json!(ASSERTION_TYPE);
                body["client_assertion"] =
                    json!(key.assertion(&client.client_id, &client.issuer).map_err(|e| e.to_string())?);
            }
        }
        let answer: Value = answer(request.json(&body).send().await.map_err(|e| e.to_string())?).await?;
        answer["active"].as_bool().ok_or_else(|| "the cloud's answer has no active".to_owned())
    }
}

#[async_trait::async_trait]
impl CloudSessions for CloudMode {
    async fn live(&self, sid: &str) -> bool {
        let now = Instant::now();
        if let Some((at, live)) = self.sessions.lock().expect("session cache poisoned").get(sid)
            && now.duration_since(*at) < self.session_check_ttl
        {
            return *live;
        }
        let live = match self.session_active(sid).await {
            Ok(live) => live,
            Err(err) => {
                tracing::warn!(error = err, "could not ask Carrack Cloud whether a session is live; keeping it");
                return true;
            }
        };
        let mut sessions = self.sessions.lock().expect("session cache poisoned");
        sessions.retain(|_, (at, _)| now.duration_since(*at) < self.session_check_ttl);
        sessions.insert(sid.to_owned(), (now, live));
        live
    }
}

/// The credentials a stored registration holds.
pub fn stored_credentials(link: &CloudLink, key: &EncryptionKey) -> carrack_core::Result<Credentials> {
    Ok(match &link.private_key {
        Some(sealed) => Credentials::Key(Arc::new(ClientKey::from_der(key.decrypt(CLOUD_KEY_CONTEXT, sealed)?)?)),
        None => {
            let secret = key.decrypt(CLOUD_SECRET_CONTEXT, &link.client_secret)?;
            Credentials::Secret(String::from_utf8(secret).map_err(Error::internal)?)
        }
    })
}

fn client_key_id(credentials: &Credentials) -> Option<String> {
    match credentials {
        Credentials::Key(key) => Some(key.kid().to_owned()),
        Credentials::Secret(_) => None,
    }
}

/// The JSON of a successful answer from the cloud, or its error message.
async fn answer<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T, String> {
    let status = response.status();
    if !status.is_success() {
        let body: Value = response.json().await.unwrap_or_default();
        let message = body["error"]["message"].as_str().unwrap_or("no details").to_owned();
        return Err(format!("the cloud answered {status}: {message}"));
    }
    response.json().await.map_err(|e| e.to_string())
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
        .ok_or_else(|| Error::not_found("this server is not registering with Carrack Cloud"))?;
    Ok(Json(json!({ "response": response })))
}
