//! luarocks.org's upload API, which `luarocks upload --server=<registry>`
//! uses: `api/tool_version`, then `api/1/<key>/<method>` with the API key in
//! the path (or `bearer` in its place and the key in `Authorization`, as
//! luarocks.org also accepts). Any Carrack token, including one exchanged
//! through trusted publishing, is an API key.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use axum::{
    Json,
    extract::{FromRequest, Multipart, Request},
    http::{HeaderMap, header},
};
use bytes::Bytes;
use carrack_core::{Ctx, Error, auth::Action, model::Version};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{
    LuaRocksError, Result, Server,
    names::{self, File, RockFile},
    publish::{MAX_ROCK, MAX_SIGNATURE},
    registry::Access,
    upload,
};

/// The newest upload client, which luarocks compares with its own to warn
/// about updates. Carrack has no opinion, so it answers with the caller's.
pub fn tool_version(query: &HashMap<String, String>) -> Json<Value> {
    Json(json!({ "version": query.get("current").cloned().unwrap_or_else(|| "3.0.0".to_owned()) }))
}

/// The number luarocks.org would give the version, which `luarocks upload`
/// sends back in `upload_rock/<id>`. It is derived from the version, so it
/// needs no storage; the rock's file name says which version it is for, and
/// the number has to match it.
fn version_number(version: &Version) -> u32 {
    let hash = Sha256::digest(version.id.as_bytes());
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) & 0x7fff_ffff
}

/// Authenticates the key and resolves the registry.
pub async fn access(
    server: &Arc<Server>,
    org: &str,
    registry: &str,
    key: &str,
    headers: &HeaderMap,
    ip: Option<IpAddr>,
) -> Result<Access> {
    let carrack = &server.carrack;
    let credential = if key == "bearer" {
        let value = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
        match value.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim().to_owned(),
            _ => {
                return Err(LuaRocksError::new(
                    axum::http::StatusCode::UNAUTHORIZED,
                    "Missing or malformed Authorization header",
                ));
            }
        }
    } else {
        key.to_owned()
    };
    let principal = carrack.authenticate_credential(&credential, ip).await.map_err(|err| match err {
        Error::Unauthenticated => LuaRocksError::invalid_key(),
        err => err.into(),
    })?;
    if principal.token().is_none() {
        return Err(LuaRocksError::invalid_key());
    }
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
    Access::resolve(server, org, registry, Ctx { principal, ip, user_agent }).await
}

/// `status`: whether the key works, which `luarocks upload --api-key`
/// checks before saving the key.
pub fn status(access: &Access) -> Json<Value> {
    let actor = access.ctx.principal.actor();
    Json(json!({ "user_id": actor.id, "name": actor.name }))
}

fn module_json(access: &Access, name: &str) -> Value {
    json!({ "name": name, "url": access.base_url() })
}

fn version_json(version: &Version) -> Value {
    json!({ "id": version_number(version), "version_name": version.version })
}

/// `check_rockspec?package=&version=`: what of the upload exists already.
pub async fn check_rockspec(access: &Access, query: &HashMap<String, String>) -> Result<Json<Value>> {
    let field = |key: &str| {
        query
            .get(key)
            .map(|v| v.to_ascii_lowercase())
            .ok_or_else(|| LuaRocksError::invalid(format!("{key} must be provided")))
    };
    let (name, number) = (field("package")?, field("version")?);
    access.authorize(Some(&name), Action::Write)?;
    let mut answer = json!({});
    if let Some(package) = access.package(&name).await? {
        answer["module"] = module_json(access, &package.name);
        if let Some(version) = access.carrack().meta.version(&package.id, &number).await? {
            answer["version"] = version_json(&version);
        }
    }
    Ok(Json(answer))
}

/// The fields of a multipart upload: name to (file name, content).
async fn fields(request: Request, limit: usize) -> Result<HashMap<String, (Option<String>, Bytes)>> {
    let mut multipart = Multipart::from_request(request, &())
        .await
        .map_err(|err| LuaRocksError::invalid(format!("expected a multipart upload: {}", err.body_text())))?;
    let mut fields = HashMap::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|err| LuaRocksError::new(err.status(), format!("reading the upload: {}", err.body_text())))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        let file = field.file_name().map(str::to_owned);
        let content = field
            .bytes()
            .await
            .map_err(|err| LuaRocksError::new(err.status(), format!("reading {name}: {}", err.body_text())))?;
        if content.len() > limit {
            return Err(LuaRocksError::new(axum::http::StatusCode::PAYLOAD_TOO_LARGE, format!("{name} is too large")));
        }
        fields.insert(name, (file, content));
    }
    Ok(fields)
}

/// `upload`: the rockspec (`rockspec_file`) and its signature (`rockspec_sig`).
pub async fn upload_rockspec(access: &Access, request: Request) -> Result<Json<Value>> {
    let mut fields = fields(request, crate::lua::MAX_SOURCE).await?;
    let (_, text) = fields.remove("rockspec_file").ok_or_else(|| LuaRocksError::invalid("rockspec_file is missing"))?;
    let spec = crate::rockspec::Rockspec::parse(&text).map_err(LuaRocksError::invalid)?;
    access.authorize(Some(&spec.name()), Action::Write)?;
    let is_new = access.package(&spec.name()).await?.is_none();
    let version = upload::rockspec(access, text, &spec).await?;
    let name = spec.name();
    if let Some((_, signature)) = fields.remove("rockspec_sig") {
        let file = RockFile { name: name.clone(), version: version.version.clone(), key: "rockspec.asc".to_owned() };
        upload::signature(access, &file, signature).await?;
    }
    Ok(Json(json!({
        "module": module_json(access, &name),
        "version": version_json(&version),
        "module_url": access.base_url(),
        "manifests": ["root"],
        "is_new": is_new,
    })))
}

/// `upload_rock/<id>`: a rock (`rock_file`) and its signature (`rock_sig`)
/// for the version `upload` answered with.
pub async fn upload_rock(access: &Access, id: &str, request: Request) -> Result<Json<Value>> {
    let mut fields = fields(request, MAX_ROCK).await?;
    let (file_name, content) =
        fields.remove("rock_file").ok_or_else(|| LuaRocksError::invalid("rock_file is missing"))?;
    let file_name = file_name.unwrap_or_default();
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let Some(File::Rock(file)) =
        names::parse(base).filter(|f| matches!(f, File::Rock(r) if r.key != "rockspec" && !r.is_signature()))
    else {
        return Err(LuaRocksError::invalid(format!("{base:?} is not a rock file name (<name>-<version>.<arch>.rock)")));
    };
    access.authorize(Some(&file.name), Action::Write)?;
    let found = access.version(&file.name, &file.version).await?;
    let matches = found.as_ref().is_some_and(|(_, v)| id.parse::<u32>().ok() == Some(version_number(v)));
    if !matches {
        return Err(LuaRocksError::new(axum::http::StatusCode::NOT_FOUND, "invalid version"));
    }
    upload::rock(access, &file, content).await?;
    if let Some((_, signature)) = fields.remove("rock_sig") {
        if signature.len() > MAX_SIGNATURE {
            return Err(LuaRocksError::invalid("rock_sig is too large"));
        }
        let sig = RockFile { key: format!("{}.asc", file.key), ..file.clone() };
        upload::signature(access, &sig, signature).await?;
    }
    Ok(Json(json!({ "rock": { "arch": file.key, "file": file.file_name() }, "module_url": access.base_url() })))
}
