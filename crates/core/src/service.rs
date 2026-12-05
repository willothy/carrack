use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    extract::ConnectInfo,
    http::{Extensions, HeaderMap, HeaderValue, header},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde_json::Value;
use url::Url;

use crate::{
    Error, Result,
    audit::{Actor, AuditRecord},
    auth::{
        Credential, Grant, Principal, SESSION_PREFIX, SessionError, SessionSigner, Token, TokenKind, UserAccess,
        generate_token, generate_user_session, hash_secret, parse_token, parse_user_session, secret_matches,
    },
    blob::BlobStore,
    client_ip::ClientIp,
    encryption::EncryptionKey,
    identity::{Role, SignIn, User},
    limits::{BodyLimits, UploadSlots},
    meta::MetaStore,
    model::{BlobLink, Org, Package, Registry, new_id, validate_slug},
    security::{CloudSessions, OrgSecurity, SecurityBlock},
    upstream::Upstreams,
};
use carrack_outbound::Policy;

#[derive(Clone, Debug)]
pub struct CarrackConfig {
    /// The externally reachable base URL, used in auth challenges and links.
    pub public_url: Url,
    /// Trust the last `X-Forwarded-For` entry for client IPs; enable only
    /// behind a proxy. [`Carrack::with_client_ip`] chooses another source.
    pub trust_proxy_headers: bool,
}

/// Shared state every format and the management API build on.
pub struct Carrack {
    pub meta: Arc<dyn MetaStore>,
    pub blobs: BlobStore,
    pub sessions: SessionSigner,
    pub config: CarrackConfig,
    /// Which addresses requests to user-configured URLs may reach.
    pub outbound: Policy,
    /// What pull-through cache registries share: see [`crate::upstream`].
    pub upstream: Upstreams,
    /// Largest documents the formats read whole.
    pub body_limits: BodyLimits,
    /// How many uploads stream at once on this instance.
    pub uploads: UploadSlots,
    /// Where client addresses come from: rate limits, token CIDRs, and audit
    /// events all use it.
    pub client_ip: ClientIp,
    last_touched: Mutex<HashMap<String, DateTime<Utc>>>,
    /// Names this process when it takes leases.
    pub(crate) instance_id: String,
    pub(crate) session_keys_reloaded: Mutex<Option<std::time::Instant>>,
    /// The linked Carrack Cloud, asked whether cloud sessions are still live.
    cloud_sessions: OnceLock<Arc<dyn CloudSessions>>,
}

/// Who is making a request and from where.
#[derive(Clone, Debug)]
pub struct Ctx {
    pub principal: Principal,
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

impl Ctx {
    pub fn audit(&self, org_id: Option<&str>, action: &str, target: impl Into<String>, details: Value) -> AuditRecord {
        AuditRecord {
            org_id: org_id.map(str::to_owned),
            actor: self.principal.actor(),
            action: action.to_owned(),
            target: target.into(),
            details,
            ip: self.ip.map(|ip| ip.to_string()),
            user_agent: self.user_agent.clone(),
        }
    }

    pub fn actor_id(&self) -> Option<String> {
        self.principal.token().map(|t| t.id.clone())
    }
}

pub struct NewToken {
    pub kind: TokenKind,
    pub org_id: Option<String>,
    pub user_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub grants: Vec<Grant>,
    pub instance_admin: bool,
    pub allowed_cidrs: Vec<IpNet>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl Carrack {
    pub async fn new(meta: Arc<dyn MetaStore>, blobs: BlobStore, config: CarrackConfig) -> Result<Self> {
        let client_ip = if config.trust_proxy_headers { ClientIp::ForwardedFor } else { ClientIp::Peer };
        let carrack = Self {
            meta,
            blobs,
            sessions: SessionSigner::from_keys(Vec::new()),
            config,
            outbound: Policy::default(),
            upstream: Upstreams::new(None, &Policy::default()),
            body_limits: BodyLimits::default(),
            uploads: UploadSlots::default(),
            client_ip,
            last_touched: Mutex::default(),
            instance_id: new_id(),
            session_keys_reloaded: Mutex::default(),
            cloud_sessions: OnceLock::new(),
        };
        carrack.load_session_keys().await?;
        Ok(carrack)
    }

    /// Sets the key upstream passwords are sealed with (`CARRACK_ENCRYPTION_KEY`).
    pub fn with_encryption_key(mut self, key: EncryptionKey) -> Self {
        self.upstream = Upstreams::new(Some(key), &self.outbound);
        self
    }

    /// Lets requests to user-configured URLs reach the policy's allowed
    /// ranges (`CARRACK_OUTBOUND_ALLOW_CIDRS`) besides public addresses.
    pub fn with_outbound(mut self, policy: Policy) -> Self {
        self.upstream = Upstreams::new(self.upstream.key.take(), &policy);
        self.outbound = policy;
        self
    }

    /// Sets the body limits (`CARRACK_MANIFEST_BODY_LIMIT`,
    /// `CARRACK_NPM_DOCUMENT_BODY_LIMIT`) and upload slots
    /// (`CARRACK_UPLOAD_CONCURRENCY`).
    pub fn with_limits(mut self, body_limits: BodyLimits, uploads: UploadSlots) -> Self {
        self.body_limits = body_limits;
        self.uploads = uploads;
        self
    }

    /// Ends sessions signed in through Carrack Cloud once the cloud session
    /// that opened them is signed out there. Set once, by cloud mode.
    pub fn set_cloud_sessions(&self, cloud: Arc<dyn CloudSessions>) {
        let _ = self.cloud_sessions.set(cloud);
    }

    /// Sets where client addresses come from (`CARRACK_CLIENT_IP_HEADER`).
    pub fn with_client_ip(mut self, client_ip: ClientIp) -> Self {
        self.client_ip = client_ip;
        self
    }

    /// The request's client address, for rate limits, token CIDRs, and audit
    /// events.
    pub fn client_ip(&self, headers: &HeaderMap, extensions: &Extensions) -> Option<IpAddr> {
        self.client_ip.resolve(headers, extensions.get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip()))
    }

    /// Authenticates a request. Missing credentials yield an anonymous
    /// context; present but invalid credentials are an error.
    pub async fn context(&self, headers: &HeaderMap, extensions: &Extensions) -> Result<Ctx> {
        let ip = self.client_ip(headers, extensions);
        let principal = self.authenticate(headers.get(header::AUTHORIZATION), ip).await?;
        Ok(Ctx {
            principal,
            ip,
            user_agent: headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned),
        })
    }

    /// Accepts `Bearer <token>`, `Basic base64(user:token)`, or a bare token
    /// (cargo sends the token as the whole header).
    pub async fn authenticate(&self, header: Option<&HeaderValue>, ip: Option<IpAddr>) -> Result<Principal> {
        let Some(header) = header else {
            return Ok(Principal::Anonymous);
        };
        let value = header.to_str().map_err(|_| Error::Unauthenticated)?.trim();
        let (scheme, rest) = value.split_once(' ').unwrap_or(("", value));
        let credential = if scheme.eq_ignore_ascii_case("bearer") {
            rest.trim().to_owned()
        } else if scheme.eq_ignore_ascii_case("basic") {
            let decoded = B64.decode(rest.trim()).map_err(|_| Error::Unauthenticated)?;
            let decoded = String::from_utf8(decoded).map_err(|_| Error::Unauthenticated)?;
            let (user, password) = decoded.split_once(':').unwrap_or((decoded.as_str(), ""));
            if password.is_empty() { user } else { password }.to_owned()
        } else {
            value.to_owned()
        };
        self.authenticate_credential(&credential, ip).await
    }

    pub async fn authenticate_credential(&self, credential: &str, ip: Option<IpAddr>) -> Result<Principal> {
        if credential.starts_with(SESSION_PREFIX) {
            let claims = match self.sessions.check(credential) {
                Ok(claims) => claims,
                Err(SessionError::UnknownKey) => {
                    self.reload_session_keys_for_unknown_key().await?;
                    self.sessions.verify(credential).ok_or(Error::Unauthenticated)?
                }
                Err(SessionError::Invalid) => return Err(Error::Unauthenticated),
            };
            return match claims.tid {
                None => Ok(Principal::Anonymous),
                Some(id) => self.load_credential(&id, None, ip).await,
            };
        }
        let (id, secret, session) = match parse_user_session(credential) {
            Some((id, secret)) => (id, secret, true),
            None => {
                let (id, secret) = parse_token(credential).ok_or(Error::Unauthenticated)?;
                (id, secret, false)
            }
        };
        self.load_credential(id, Some((secret, session)), ip).await
    }

    /// Loads a token or session by id. `secret` is the presented secret and
    /// whether it came with the session prefix; it is `None` for credentials
    /// already proven by a signed protocol session.
    async fn load_credential(&self, id: &str, secret: Option<(&str, bool)>, ip: Option<IpAddr>) -> Result<Principal> {
        let (mut token, hash) = self.meta.token(id).await?.ok_or(Error::Unauthenticated)?;
        if matches!(token.kind, TokenKind::Setup | TokenKind::Scim) {
            return Err(Error::Unauthenticated);
        }
        if let Some((secret, session)) = secret
            && (!secret_matches(secret, &hash) || session != (token.kind == TokenKind::Session))
        {
            return Err(Error::Unauthenticated);
        }
        let now = Utc::now();
        if !token.is_usable(now, ip) {
            return Err(Error::Unauthenticated);
        }
        let stale = {
            let mut touched = self.last_touched.lock().expect("touch map poisoned");
            let stale = touched.get(id).is_none_or(|at| now - *at > chrono::Duration::minutes(1));
            if stale {
                touched.insert(id.to_owned(), now);
            }
            stale
        };
        if stale && let Err(err) = self.meta.touch_token(id, now).await {
            tracing::warn!(token = id, error = %err, "failed to record token use");
        }
        // A session of someone holding the instance administrator role acts
        // as an instance administrator, checked on every request so revoking
        // the role takes effect at once. Their API tokens keep their grants.
        if token.kind == TokenKind::Session
            && let Some(user_id) = &token.user_id
            && self.meta.is_instance_admin(user_id).await?
        {
            token.instance_admin = true;
        }
        let mut orgs = HashMap::new();
        let mut sign_in = None;
        let user = match (&token.user_id, &token.org_id) {
            (Some(user_id), Some(org_id)) => {
                let mut access = self.user_access(org_id, user_id).await?;
                if matches!(token.kind, TokenKind::Session | TokenKind::Api)
                    && self.sso_blocks(org_id, &token, &access.user, &mut sign_in).await?
                {
                    if token.kind == TokenKind::Api {
                        let org = self.meta.org_by_id(org_id).await?;
                        let slug = org.as_ref().map_or(org_id.as_str(), |o| o.slug.as_str());
                        return Err(Error::forbidden(format!(
                            "org {slug} enforces SSO and token {} is not authorized for it; sign in through \
                             {slug}'s SSO, then authorize the token (POST /api/v1/orgs/{slug}/tokens/{}/sso, or \
                             Authorize on the org's Tokens page) or create a new one",
                            token.id, token.id
                        )));
                    }
                    access.role = None;
                    access.grants.clear();
                }
                Some(access)
            }
            (Some(user_id), None) if token.kind == TokenKind::Session => {
                let user = self.meta.user(user_id).await?.ok_or(Error::Unauthenticated)?;
                if user.suspended_at.is_some() {
                    return Err(Error::Unauthenticated);
                }
                if let Some(cloud) = self.cloud_sessions.get() {
                    let record = self.sign_in_of(&token, &mut sign_in).await?;
                    if let Some(sid) = record.and_then(|r| r.cloud_session.clone())
                        && !cloud.live(&sid).await
                    {
                        let audit = AuditRecord {
                            org_id: None,
                            actor: Actor::system(),
                            action: "token.revoke".into(),
                            target: token.id.clone(),
                            details: serde_json::json!({ "reason": "cloud.session.ended" }),
                            ip: ip.map(|ip| ip.to_string()),
                            user_agent: None,
                        };
                        self.meta.revoke_token(&token.id, &audit).await?;
                        return Err(Error::Unauthenticated);
                    }
                }
                for membership in self.meta.user_memberships(user_id).await? {
                    if membership.suspended_at.is_some() {
                        continue;
                    }
                    let mut access = self.user_access(&membership.org_id, user_id).await?;
                    if self.sso_blocks(&membership.org_id, &token, &user, &mut sign_in).await?
                        || self.org_security_blocks(&membership.org_id, &token, &mut sign_in).await?.is_some()
                    {
                        access.role = None;
                        access.grants.clear();
                    }
                    orgs.insert(membership.org_id, access);
                }
                Some(UserAccess { user, role: None, grants: Vec::new() })
            }
            _ => None,
        };
        Ok(Principal::Token(Arc::new(Credential { token, user, orgs })))
    }

    /// How the credential signed in, loaded once into `sign_in`.
    async fn sign_in_of<'a>(
        &self,
        token: &Token,
        sign_in: &'a mut Option<Option<SignIn>>,
    ) -> Result<Option<&'a SignIn>> {
        if sign_in.is_none() {
            *sign_in = Some(self.meta.session_sign_in(&token.id).await?);
        }
        Ok(sign_in.as_ref().and_then(Option::as_ref))
    }

    /// What the org's sign-in rules keep out, when the org has any: see
    /// [`Carrack::security_blocks`].
    pub async fn org_security_blocks(
        &self,
        org_id: &str,
        token: &Token,
        sign_in: &mut Option<Option<SignIn>>,
    ) -> Result<Option<SecurityBlock>> {
        match self.meta.org_security(org_id).await? {
            Some(security) => self.security_blocks(&security, token, sign_in).await,
            None => Ok(None),
        }
    }

    /// Whether `security` keeps a session out of its org. Only Carrack Cloud
    /// sessions (which act in every membership) are held to sign-in rules:
    /// per-org SSO sessions answer to the org's IdP, and API tokens are not
    /// sign-ins. `sign_in` caches the session's record across orgs.
    pub async fn security_blocks(
        &self,
        security: &OrgSecurity,
        token: &Token,
        sign_in: &mut Option<Option<SignIn>>,
    ) -> Result<Option<SecurityBlock>> {
        if token.kind != TokenKind::Session || token.org_id.is_some() {
            return Ok(None);
        }
        Ok(security.blocks(self.sign_in_of(token, sign_in).await?))
    }

    /// Whether SSO enforcement keeps a session or user-bound token out of an
    /// org: the org enforces SSO and [`Carrack::sso_required`] says the
    /// credential did not come through it. `sign_in` caches the
    /// credential's record across orgs.
    pub async fn sso_blocks(
        &self,
        org_id: &str,
        token: &Token,
        user: &User,
        sign_in: &mut Option<Option<SignIn>>,
    ) -> Result<bool> {
        if !self.meta.sso_policy(org_id).await?.is_some_and(|policy| policy.enforced) {
            return Ok(false);
        }
        self.sso_required(org_id, token, user, sign_in).await
    }

    /// Whether the org's SSO enforcement, when on, would keep this session
    /// out: the user's email is at one of the org's verified domains and the
    /// session was not signed in through the org's SSO (its current
    /// connection, or for a Carrack Cloud session, the SSO of the company that
    /// verified the domain at the cloud). Sessions with no record of how they
    /// were signed in count as signed in some other way. A user-bound token
    /// carries the record of the session that created or last authorized it,
    /// so tokens without one need authorizing through the org's SSO.
    pub async fn sso_required(
        &self,
        org_id: &str,
        token: &Token,
        user: &User,
        sign_in: &mut Option<Option<SignIn>>,
    ) -> Result<bool> {
        let Some(domain) = self.verified_domain_of(org_id, &user.email).await? else { return Ok(false) };
        let record = self.sign_in_of(token, sign_in).await?;
        Ok(!self.sign_in_satisfies(org_id, &domain, record).await?)
    }

    /// Whether the org's SSO enforcement keeps out a sign-in, recorded as
    /// `sign_in`, of someone with `email`: the org enforces SSO, the email
    /// is at one of its verified domains, and the sign-in did not come
    /// through its SSO.
    pub async fn sso_shuts_out(&self, org_id: &str, email: &str, sign_in: &SignIn) -> Result<bool> {
        if !self.meta.sso_policy(org_id).await?.is_some_and(|policy| policy.enforced) {
            return Ok(false);
        }
        let Some(domain) = self.verified_domain_of(org_id, email).await? else { return Ok(false) };
        Ok(!self.sign_in_satisfies(org_id, &domain, Some(sign_in)).await?)
    }

    /// The domain of `email` when the org verified it.
    async fn verified_domain_of(&self, org_id: &str, email: &str) -> Result<Option<String>> {
        let domain = email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
        let verified = self.meta.verified_domains(org_id).await?;
        Ok(verified.iter().any(|d| d.verified_at.is_some() && d.domain == domain).then(|| domain.to_owned()))
    }

    /// Whether a sign-in came through the org's SSO for someone at `domain`:
    /// its current connection, or the Carrack Cloud company SSO that verified
    /// the domain.
    async fn sign_in_satisfies(&self, org_id: &str, domain: &str, record: Option<&SignIn>) -> Result<bool> {
        let Some(record) = record else { return Ok(false) };
        Ok(match (record.method.as_str(), record.connection.as_deref()) {
            ("cloud", _) => record.sso_domains.iter().any(|d| d == domain),
            ("oidc", Some(issuer)) => self.meta.sso_connection(org_id).await?.is_some_and(|c| c.issuer == issuer),
            ("saml", Some(entity)) => {
                self.meta.saml_connection(org_id).await?.is_some_and(|c| c.idp_entity_id == entity)
            }
            _ => false,
        })
    }

    /// What a user may do in an org right now, from their role and teams. A
    /// suspended user is refused outright; a member suspended in the org has
    /// no role there.
    pub async fn user_access(&self, org_id: &str, user_id: &str) -> Result<UserAccess> {
        let user = self.meta.user(user_id).await?.ok_or(Error::Unauthenticated)?;
        if user.suspended_at.is_some() {
            return Err(Error::Unauthenticated);
        }
        let role = self.meta.membership(org_id, user_id).await?.filter(|m| m.suspended_at.is_none()).map(|m| m.role);
        let grants = match role {
            Some(_) => {
                self.meta.user_teams(org_id, user_id).await?.into_iter().flat_map(|(team, _)| team.grants).collect()
            }
            None => Vec::new(),
        };
        Ok(UserAccess { user, role, grants })
    }

    pub async fn resolve(&self, org_slug: &str, registry_slug: &str) -> Result<(Org, Registry)> {
        let org = self.meta.org_by_slug(org_slug).await?.ok_or_else(|| Error::not_found(format!("org {org_slug}")))?;
        let registry = self
            .meta
            .registry(&org.id, registry_slug)
            .await?
            .ok_or_else(|| Error::not_found(format!("registry {org_slug}/{registry_slug}")))?;
        Ok((org, registry))
    }

    pub async fn create_org(&self, ctx: &Ctx, slug: &str, name: Option<String>) -> Result<Org> {
        validate_slug("org", slug)?;
        let org = Org {
            id: new_id(),
            slug: slug.to_owned(),
            name: name.unwrap_or_else(|| slug.to_owned()),
            created_at: Utc::now(),
        };
        let audit = ctx.audit(None, "org.create", slug, serde_json::json!({ "org_id": org.id, "name": org.name }));
        self.meta.create_org(&org, &audit).await?;
        Ok(org)
    }

    /// Creates an org administered by `user`, in one transaction.
    pub async fn create_org_with_admin(&self, ctx: &Ctx, slug: &str, name: Option<String>, user: &User) -> Result<Org> {
        validate_slug("org", slug)?;
        let org = Org {
            id: new_id(),
            slug: slug.to_owned(),
            name: name.unwrap_or_else(|| slug.to_owned()),
            created_at: Utc::now(),
        };
        let org_audit = ctx.audit(None, "org.create", slug, serde_json::json!({ "org_id": org.id, "name": org.name }));
        let details = serde_json::json!({ "email": user.email, "role": Role::Admin, "source": "org.create" });
        let member_audit = ctx.audit(Some(&org.id), "member.add", &user.id, details);
        self.meta.create_org_with_admin(&org, &user.id, &org_audit, &member_audit).await?;
        Ok(org)
    }

    /// Creates a token and returns it with its secret, which is never stored.
    pub async fn issue_token(&self, ctx: &Ctx, new: NewToken) -> Result<(Token, String)> {
        let details = serde_json::json!({
            "name": new.name,
            "kind": new.kind,
            "user_id": new.user_id,
            "grants": new.grants,
            "instance_admin": new.instance_admin,
            "allowed_cidrs": new.allowed_cidrs,
            "expires_at": new.expires_at,
        });
        let audit = ctx.audit(new.org_id.as_deref(), "token.create", "", details);
        self.mint_token(new, ctx.actor_id(), audit).await
    }

    /// Creates a token or session recorded with `audit`, whose target is set
    /// to the new id. Returns it with its secret, which is never stored.
    pub async fn mint_token(
        &self,
        new: NewToken,
        created_by: Option<String>,
        mut audit: AuditRecord,
    ) -> Result<(Token, String)> {
        let (id, secret, full) =
            if new.kind == TokenKind::Session { generate_user_session() } else { generate_token() };
        let token = new_token(id, new, created_by);
        audit.target = token.id.clone();
        self.meta.create_token(&token, &hash_secret(&secret), &audit).await?;
        Ok((token, full))
    }

    /// Links a blob whose object the caller just wrote or found to a package,
    /// then checks that the object is still there. A garbage collection that
    /// deleted the object between the caller's write (or existence check) and
    /// the link would otherwise leave the package linking missing content; in
    /// that case the link is undone and the upload fails with
    /// `Error::Conflict`, so the client uploads the blob again.
    pub async fn link_blob(&self, registry: &Registry, package_name: &str, link: &BlobLink) -> Result<Package> {
        let package = self.meta.link_blob(&registry.id, package_name, link).await?;
        if self.blobs.size(&link.digest).await?.is_some() {
            return Ok(package);
        }
        let audit = AuditRecord {
            org_id: Some(registry.org_id.clone()),
            actor: Actor::system(),
            action: "blob.delete".to_owned(),
            target: format!("{package_name}@{}", link.digest),
            details: serde_json::json!({ "reason": "collected during upload" }),
            ip: None,
            user_agent: None,
        };
        self.meta.unlink_blob(&package.id, &link.digest, &audit).await?;
        Err(Error::conflict(format!("blob {} was garbage collected during the upload; upload it again", link.digest)))
    }

    /// Makes sure the operator-supplied bootstrap token exists as an
    /// instance administrator token.
    pub async fn ensure_bootstrap_token(&self, full: &str) -> Result<()> {
        self.ensure_bootstrap_token_until(full, None).await
    }

    /// Like [`Carrack::ensure_bootstrap_token`], creating it to expire at
    /// `expires_at`. A token that exists keeps its expiry: revoked or
    /// expired, it stays so.
    pub async fn ensure_bootstrap_token_until(&self, full: &str, expires_at: Option<DateTime<Utc>>) -> Result<()> {
        let (id, secret) = parse_token(full)
            .ok_or_else(|| Error::invalid("the bootstrap token must come from `carrack token generate`"))?;
        if let Some((token, hash)) = self.meta.token(id).await? {
            if !secret_matches(secret, &hash) {
                return Err(Error::conflict("a different token already uses the bootstrap token's id"));
            }
            if expires_at.is_some() && token.expires_at.is_none() {
                tracing::warn!(
                    "the bootstrap token was created without an expiry; revoke it, or keep it knowing it never expires"
                );
            }
            return Ok(());
        }
        let token = new_token(
            id.to_owned(),
            NewToken {
                kind: TokenKind::Api,
                org_id: None,
                user_id: None,
                name: "bootstrap".to_owned(),
                description: Some("Instance administrator token from CARRACK_BOOTSTRAP_TOKEN".to_owned()),
                grants: Vec::new(),
                instance_admin: true,
                allowed_cidrs: Vec::new(),
                expires_at,
            },
            None,
        );
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "token.create".to_owned(),
            target: token.id.clone(),
            details: serde_json::json!({ "name": token.name, "instance_admin": true, "expires_at": expires_at }),
            ip: None,
            user_agent: None,
        };
        self.meta.create_token(&token, &hash_secret(secret), &audit).await
    }
}

fn new_token(id: String, new: NewToken, created_by: Option<String>) -> Token {
    Token {
        id,
        kind: new.kind,
        org_id: new.org_id,
        user_id: new.user_id,
        name: new.name,
        description: new.description,
        grants: new.grants,
        instance_admin: new.instance_admin,
        allowed_cidrs: new.allowed_cidrs,
        expires_at: new.expires_at,
        created_at: Utc::now(),
        created_by,
        last_used_at: None,
        revoked_at: None,
    }
}
