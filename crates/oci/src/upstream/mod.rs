//! Pull-through caching of another OCI registry (Docker Hub, GHCR, ECR, a
//! distribution registry). Package `<name>` is the upstream repository
//! `<name>`, except that single-component names on Docker Hub get its
//! `library/` prefix, so `hub/alpine` and `hub/library/alpine` both work.
//!
//! - Manifests by digest and blobs are immutable: fetched once, cached
//!   forever as versions and linked blobs.
//! - Manifests by tag are revalidated with a `HEAD` once the tag's entry is
//!   older than the registry's TTL, and served stale when the upstream fails.

mod blobs;
mod manifests;
mod signatures;

pub(crate) use signatures::sync_signatures;

use std::{collections::HashMap, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack, Error, Result,
    model::{Registry, RegistryFormat},
    outbound,
    upstream::{self, Credentials},
};
use reqwest::{Method, StatusCode, header};
use serde::Deserialize;

use crate::names::RepoName;

/// Every manifest type Carrack stores, so the upstream never downgrades one.
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";

const DOCKER_HUB: &str = "https://registry-1.docker.io";
const DOCKER_HUB_HOSTS: &[&str] = &["docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"];

/// One upstream repository, with what fetching from it and recording what
/// it sent needs. Owned, so fetches can run as tasks of their own.
#[derive(Clone)]
pub(crate) struct Remote {
    carrack: Arc<Carrack>,
    registry: Registry,
    base: String,
    repository: String,
    package: String,
    /// The repository's full name in Carrack, `org/registry/package`.
    full: String,
}

impl Remote {
    pub fn new(carrack: &Arc<Carrack>, registry: &Registry, name: &RepoName<'_>) -> Result<Self> {
        let upstream = registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
        let (base, repository) = locate(&upstream.url, name.package)?;
        Ok(Self {
            carrack: carrack.clone(),
            registry: registry.clone(),
            base,
            repository,
            package: name.package.to_owned(),
            full: name.full.to_owned(),
        })
    }

    /// Sends `method` to `/v2/<repository>/<path>`, answering the upstream's
    /// auth challenge: a bearer token from its realm (anonymous, or with the
    /// registry's credentials), or Basic credentials. Tokens are cached for
    /// their lifetime.
    async fn send(&self, method: Method, path: &str, accept: Option<&str>) -> Result<reqwest::Response> {
        let url = format!("{}/v2/{}/{path}", self.base, self.repository);
        let scope = format!("repository:{}:pull", self.repository);
        let token_key = format!("{}|{scope}", self.registry.id);
        let send = |authorization: Option<String>| {
            let request = self.carrack.upstream.http.request(method.clone(), &url);
            async move {
                let mut request = request.map_err(Error::upstream)?;
                if let Some(accept) = accept {
                    request = request.header(header::ACCEPT, accept);
                }
                if let Some(authorization) = authorization {
                    request = request.header(header::AUTHORIZATION, authorization);
                }
                upstream::send(RegistryFormat::Oci, request).await
            }
        };
        let cached = self.carrack.upstream.cached_token(&token_key).map(|token| format!("Bearer {token}"));
        let response = send(cached).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let challenge = response.headers().get(header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()).unwrap_or("");
        let (scheme, params) = parse_challenge(challenge);
        let credentials = self.carrack.upstream.credentials(&self.registry)?;
        let authorization = if scheme.eq_ignore_ascii_case("bearer") {
            let token = self.token(&params, &scope, credentials.as_ref()).await?;
            self.carrack.upstream.cache_token(&token_key, &token.0, token.1);
            format!("Bearer {}", token.0)
        } else if let (true, Some(credentials)) = (scheme.eq_ignore_ascii_case("basic"), credentials.as_ref()) {
            basic(credentials)
        } else {
            return Err(Error::upstream(format!("{} needs credentials the registry does not have", self.base)));
        };
        let response = send(Some(authorization)).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(Error::upstream(format!("{} refused the registry's credentials", self.base)));
        }
        Ok(response)
    }

    /// Redeems a bearer challenge at its realm (the Docker token flow).
    async fn token(
        &self,
        params: &HashMap<String, String>,
        scope: &str,
        credentials: Option<&Credentials>,
    ) -> Result<(String, Duration)> {
        #[derive(Deserialize)]
        struct TokenResponse {
            token: Option<String>,
            access_token: Option<String>,
            expires_in: Option<u64>,
        }
        let realm = params.get("realm").ok_or_else(|| Error::upstream("the upstream's challenge names no realm"))?;
        let mut query = vec![("scope", params.get("scope").map_or(scope, String::as_str))];
        if let Some(service) = params.get("service") {
            query.push(("service", service));
        }
        let mut request = self.carrack.upstream.http.get(realm).map_err(Error::upstream)?.query(&query);
        if let Some(credentials) = credentials {
            request = request.header(header::AUTHORIZATION, basic(credentials));
        }
        let response = upstream::send(RegistryFormat::Oci, request).await?;
        if !response.status().is_success() {
            return Err(Error::upstream(format!("the upstream's token endpoint answered {}", response.status())));
        }
        let body: TokenResponse = response.json().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        let token =
            body.token.or(body.access_token).ok_or_else(|| Error::upstream("the token endpoint sent no token"))?;
        // Renew a little early so a token does not expire in flight.
        let lifetime = body.expires_in.unwrap_or(60).saturating_sub(10).max(1);
        Ok((token, Duration::from_secs(lifetime)))
    }
}

/// The body of an upstream response, given up as soon as it passes `limit`
/// bytes: by its declared length, or while it streams, so neither a large
/// body nor one that keeps going after the limit is buffered or waited for.
async fn read_capped(response: reqwest::Response, limit: usize, what: &str) -> Result<axum::body::Bytes> {
    use futures::StreamExt;
    let too_large = || Error::upstream(format!("{what} is larger than {limit} bytes"));
    if response.content_length().is_some_and(|length| length > limit as u64) {
        return Err(too_large());
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| Error::upstream(outbound::describe(err)))?;
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.into())
}

/// The upstream's base URL and repository for a package. Docker Hub is
/// reached at its registry host whichever of its names the URL uses, and
/// its official images live under `library/`.
pub(crate) fn locate(url: &str, package: &str) -> Result<(String, String)> {
    let parsed: url::Url = url.parse().map_err(|_| Error::internal("an upstream url does not parse"))?;
    if !parsed.host_str().is_some_and(|host| DOCKER_HUB_HOSTS.contains(&host)) {
        return Ok((url.trim_end_matches('/').to_owned(), package.to_owned()));
    }
    let repository = if package.contains('/') { package.to_owned() } else { format!("library/{package}") };
    Ok((DOCKER_HUB.to_owned(), repository))
}

fn basic(credentials: &Credentials) -> String {
    let user = credentials.username.as_deref().unwrap_or_default();
    format!("Basic {}", B64.encode(format!("{user}:{}", credentials.password)))
}

/// Splits `Bearer realm="…",service="…",scope="…"` into its scheme and
/// parameters. Quoted values may contain commas (`scope="…:pull,push"`).
fn parse_challenge(header: &str) -> (&str, HashMap<String, String>) {
    let header = header.trim();
    let (scheme, mut rest) = header.split_once(' ').unwrap_or((header, ""));
    let mut params = HashMap::new();
    while let Some((key, after)) = rest.split_once('=') {
        let (value, remaining) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => after.split_once(',').unwrap_or((after, "")),
        };
        params.insert(key.trim().to_ascii_lowercase(), value.to_owned());
        rest = remaining.trim_start_matches([',', ' ']);
    }
    (scheme, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations() {
        let located = |url, package| locate(url, package).unwrap();
        let hub = |repository: &str| (DOCKER_HUB.to_owned(), repository.to_owned());
        assert_eq!(located("https://docker.io", "alpine"), hub("library/alpine"));
        assert_eq!(located("https://registry-1.docker.io/", "library/alpine"), hub("library/alpine"));
        assert_eq!(located("https://index.docker.io", "bitnami/redis"), hub("bitnami/redis"));
        let ghcr = located("https://ghcr.io/", "alpine");
        assert_eq!(ghcr, ("https://ghcr.io".to_owned(), "alpine".to_owned()));
    }

    #[test]
    fn challenges() {
        let (scheme, params) = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull,push""#,
        );
        assert_eq!(scheme, "Bearer");
        assert_eq!(params["realm"], "https://auth.docker.io/token");
        assert_eq!(params["service"], "registry.docker.io");
        assert_eq!(params["scope"], "repository:library/alpine:pull,push");
        let (scheme, params) = parse_challenge(r#"Basic realm="registry", charset=UTF-8"#);
        assert_eq!((scheme, params["realm"].as_str(), params["charset"].as_str()), ("Basic", "registry", "UTF-8"));
        assert!(parse_challenge("Bearer").1.is_empty());
    }
}
