//! What the cloud is configured with; `main` fills it from the environment.

use carrack_config::Secret;
use carrack_core::{client_ip::ClientIp, encryption::EncryptionKey};
use carrack_outbound::dns::Dns;
use chrono::TimeDelta;
use url::Url;

use crate::mail::Mailer;

pub struct Config {
    /// Where people and servers reach the cloud; also the OIDC issuer.
    pub public_url: Url,
    /// Seals signing keys and company IdP client secrets; a keyring that
    /// reloads its key files.
    pub encryption_key: EncryptionKey,
    pub github: Option<GitHub>,
    pub google: Option<Google>,
    pub mailer: Mailer,
    /// Looks up TXT records for company domain verification.
    pub dns: Dns,
    /// Which addresses outbound requests may reach (upstream IdPs, GitHub,
    /// and registry servers' registration callbacks).
    pub outbound: carrack_outbound::Policy,
    /// The hosted dashboard's host, such as `app.carrack.dev`: its
    /// `/cloud/callback` is the dashboard client's redirect URI, and its origin
    /// may call `/v1` and `/oauth/token` from a browser.
    pub primary_host: Option<String>,
    /// The hosted registry server, if this cloud runs one.
    pub primary_server: Option<PrimaryServer>,
    /// Tenants' dashboards live at `https://<slug>.<tenant_domain>`.
    pub tenant_domain: Option<String>,
    /// Development: dashboards on `http://localhost:*` may sign in and call
    /// the API, and the session cookie is not `Secure`.
    pub dev: bool,
    /// Where client addresses (audit events, sign-in link limits) come from.
    pub client_ip: ClientIp,
    /// How long a signing key signs before the next one takes over.
    pub key_rotation: TimeDelta,
    /// Who may create an account: lowercase emails (`ada@example.com`) and
    /// domains (`@example.com`). Empty, anyone may. Existing users always
    /// sign in.
    pub signup_allowlist: Vec<String>,
    /// The WebAuthn relying party id passkeys are bound to: the public URL's
    /// host (the default) or a domain it is under. Changing it orphans every
    /// registered passkey.
    pub webauthn_rp_id: Option<String>,
}

pub struct GitHub {
    pub client_id: String,
    /// Reloads when its file changes.
    pub client_secret: Secret,
    /// `https://github.com`, or GitHub Enterprise.
    pub url: Url,
    /// `https://api.github.com`.
    pub api_url: Url,
}

pub struct Google {
    pub client_id: String,
    /// Reloads when its file changes.
    pub client_secret: Secret,
    /// `https://accounts.google.com`.
    pub issuer: String,
}

pub struct PrimaryServer {
    pub api_url: Url,
    pub registry_url: Url,
    pub client_id: String,
    /// Reloads when its file changes.
    pub client_secret: Secret,
}

impl Config {
    /// Origins of dashboards that may call the API from a browser.
    pub fn dashboard_origins(&self) -> Vec<Url> {
        self.primary_host.iter().filter_map(|host| Url::parse(&format!("https://{host}")).ok()).collect()
    }

    /// A tenant's dashboard origin.
    pub fn tenant_dashboard(&self, slug: &str) -> Option<String> {
        self.tenant_domain.as_ref().map(|domain| format!("https://{slug}.{domain}"))
    }

    /// Whether `email` (lowercase) may create an account.
    pub fn may_sign_up(&self, email: &str) -> bool {
        self.signup_allowlist.is_empty()
            || self.signup_allowlist.iter().any(|entry| match entry.strip_prefix('@') {
                Some(domain) => email.rsplit_once('@').is_some_and(|(_, d)| d == domain),
                None => entry == email,
            })
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.scheme() == "https" && !self.dev
    }
}

pub fn is_localhost(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}
