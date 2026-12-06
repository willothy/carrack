//! The manifests clients read to find rocks: `manifest`, `manifest-<lua>`
//! (only versions whose `lua` dependency allows that Lua), and their `.zip`
//! and `.json` forms.
//!
//! A registry's manifest is kept up to date as things change rather than
//! built by listing every package: the org's audit chain is its change feed.
//! Every change to a package (a publish, a rock, a delete from any client,
//! the API, or retention, a cached version) appends an event targeting
//! `<org>/<registry>/<package>...` in the same transaction, and appends to a
//! chain are serialized, so events become visible in sequence order. A
//! manifest is a state at an audit sequence number; bringing it up to date
//! reads the chain's newer events and re-reads only the packages they name.
//! The state is stored as a blob named by the registry's `luarocks/manifest`
//! entry (kept from garbage collection like a cache's documents), so a
//! restart or another replica starts from it, and each replica keeps it in
//! memory with the manifests rendered from it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use carrack_core::{
    Carrack, Digest,
    audit::AuditQuery,
    digest::Algorithm,
    model::{Registry, Version},
    upstream::UpstreamEntry,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    Result,
    lua::quote,
    names::Form,
    publish::VersionMeta,
    rock,
    rockspec::Rockspec,
    vers::{self, Dependency},
};

/// The upstream entry naming a registry's stored manifest state.
const STATE_KEY: &str = "luarocks/manifest";
const PAGE: usize = 500;
/// Store the state once the sequence it has read moved this far, even when
/// none of the events were this registry's.
const PERSIST_EVERY: i64 = 1000;

/// A manifest's contents: per package, per version, what is listed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    seq: i64,
    updated_at: DateTime<Utc>,
    packages: BTreeMap<String, BTreeMap<String, Entry>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Entry {
    arches: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lua: Option<String>,
}

impl Entry {
    fn of(version: &Version) -> Option<Self> {
        let meta = VersionMeta::of(version)?;
        Some(Self { arches: meta.arches(), lua: Rockspec::lua(&meta.dependencies) })
    }

    fn allows(&self, lua: &vers::Version) -> bool {
        self.lua.as_deref().and_then(Dependency::parse).is_none_or(|d| d.matches(lua))
    }
}

struct Snapshot {
    state: State,
    persisted_seq: i64,
    rendered: Mutex<HashMap<(Option<String>, Form), Rendered>>,
}

/// A manifest file as served.
#[derive(Clone)]
pub struct Rendered {
    pub body: Bytes,
    pub etag: String,
    pub last_modified: DateTime<Utc>,
}

type Slot = Arc<tokio::sync::Mutex<Option<Arc<Snapshot>>>>;

/// Every registry's manifest state on this replica.
#[derive(Default)]
pub struct Manifests {
    slots: Mutex<HashMap<String, Slot>>,
}

impl Manifests {
    /// The manifest of `registry` for `lua` (every version when `None`) in
    /// `form`, as of now, listing only the packages `readable` allows. A
    /// manifest listing every package is rendered once per state; one the
    /// caller's grants narrow is rendered for the request.
    pub async fn get(
        &self,
        carrack: &Arc<Carrack>,
        org: &str,
        registry: &Registry,
        lua: Option<&str>,
        form: Form,
        readable: impl Fn(&str) -> bool,
    ) -> Result<Rendered> {
        let snapshot = self.snapshot(carrack, org, registry).await?;
        if snapshot.state.packages.keys().any(|name| !readable(name)) {
            let packages = snapshot.state.packages.iter().filter(|(name, _)| readable(name));
            let state = State {
                seq: snapshot.state.seq,
                updated_at: snapshot.state.updated_at,
                packages: packages.map(|(name, versions)| (name.clone(), versions.clone())).collect(),
            };
            return Ok(render(&state, lua, form));
        }
        let key = (lua.map(str::to_owned), form);
        if let Some(rendered) = snapshot.rendered.lock().expect("render cache poisoned").get(&key) {
            return Ok(rendered.clone());
        }
        let rendered = render(&snapshot.state, lua, form);
        snapshot.rendered.lock().expect("render cache poisoned").insert(key, rendered.clone());
        Ok(rendered)
    }

    /// Brings the registry's manifest up to date with its audit events.
    pub async fn refresh(&self, carrack: &Arc<Carrack>, org: &str, registry: &Registry) -> Result<()> {
        self.snapshot(carrack, org, registry).await.map(drop)
    }

    async fn snapshot(&self, carrack: &Arc<Carrack>, org: &str, registry: &Registry) -> Result<Arc<Snapshot>> {
        let slot = self.slots.lock().expect("manifest slots poisoned").entry(registry.id.clone()).or_default().clone();
        let mut held = slot.lock().await;
        let base = match held.take() {
            Some(snapshot) => snapshot,
            None => Arc::new(load(carrack, registry).await?),
        };
        match catch_up(carrack, org, registry, &base).await {
            Ok(next) => {
                *held = Some(next.clone());
                Ok(next)
            }
            Err(err) => {
                *held = Some(base);
                Err(err)
            }
        }
    }
}

/// The stored state, or one built from the registry's packages when none is
/// stored yet (a new registry has none).
async fn load(carrack: &Arc<Carrack>, registry: &Registry) -> Result<Snapshot> {
    if let Some(entry) = carrack.meta.upstream_entry(&registry.id, STATE_KEY).await? {
        match carrack.blobs.read(&entry.digest).await.map(|body| serde_json::from_slice::<State>(&body)) {
            Ok(Ok(state)) => {
                let persisted_seq = state.seq;
                return Ok(Snapshot { state, persisted_seq, rendered: Mutex::default() });
            }
            Ok(Err(err)) => tracing::warn!(registry = %registry.id, error = %err, "rebuilding an unreadable manifest"),
            Err(err) => tracing::warn!(registry = %registry.id, error = %err, "rebuilding a missing manifest"),
        }
    }
    // Events after this one are applied later, so a change made while the
    // packages are listed is not lost.
    let latest = AuditQuery { org_id: Some(registry.org_id.clone()), limit: 1, ..Default::default() };
    let seq = carrack.meta.list_audit(&latest).await?.first().map_or(0, |e| e.seq);
    let mut state = State { seq, updated_at: Utc::now(), packages: BTreeMap::new() };
    let mut after: Option<String> = None;
    loop {
        let packages = carrack.meta.list_packages(&registry.id, after.as_deref(), PAGE).await?;
        for package in &packages {
            let entries = entries(carrack.meta.list_versions(&package.id).await?);
            if !entries.is_empty() {
                state.packages.insert(package.name.clone(), entries);
            }
        }
        if packages.len() < PAGE {
            break;
        }
        after = packages.last().map(|p| p.name.clone());
    }
    persist(carrack, registry, &state).await;
    Ok(Snapshot { persisted_seq: state.seq, state, rendered: Mutex::default() })
}

fn entries(versions: Vec<Version>) -> BTreeMap<String, Entry> {
    versions.iter().filter_map(|v| Some((v.version.clone(), Entry::of(v)?))).collect()
}

async fn catch_up(
    carrack: &Arc<Carrack>,
    org: &str,
    registry: &Registry,
    base: &Arc<Snapshot>,
) -> Result<Arc<Snapshot>> {
    let prefix = format!("{org}/{}/", registry.slug);
    let mut seq = base.state.seq;
    let mut changed = BTreeSet::new();
    loop {
        let query = AuditQuery {
            org_id: Some(registry.org_id.clone()),
            after: Some(seq),
            ascending: true,
            limit: PAGE,
            ..Default::default()
        };
        let events = carrack.meta.list_audit(&query).await?;
        for event in &events {
            seq = seq.max(event.seq);
            if let Some(rest) = event.target.strip_prefix(&prefix) {
                let name = rest.split(['@', ':']).next().unwrap_or_default();
                if !name.is_empty() {
                    changed.insert(name.to_owned());
                }
            }
        }
        if events.len() < PAGE {
            break;
        }
    }
    if seq == base.state.seq {
        return Ok(base.clone());
    }
    let mut state = base.state.clone();
    state.seq = seq;
    let mut modified = false;
    for name in &changed {
        let entries = match carrack.meta.package(&registry.id, name).await? {
            Some(package) => entries(carrack.meta.list_versions(&package.id).await?),
            None => BTreeMap::new(),
        };
        let previous = if entries.is_empty() {
            state.packages.remove(name)
        } else {
            state.packages.insert(name.clone(), entries.clone())
        };
        modified |= previous.as_ref() != Some(&entries).filter(|e| !e.is_empty());
    }
    if !modified {
        // Only the sequence moved: keep what was rendered.
        let mut persisted_seq = base.persisted_seq;
        if seq - persisted_seq >= PERSIST_EVERY {
            persist(carrack, registry, &state).await;
            persisted_seq = seq;
        }
        let rendered = Mutex::new(base.rendered.lock().expect("render cache poisoned").clone());
        return Ok(Arc::new(Snapshot { state, persisted_seq, rendered }));
    }
    // Last-Modified has whole seconds, and clients compare it for equality.
    state.updated_at = Utc::now().max(base.state.updated_at + TimeDelta::seconds(1));
    persist(carrack, registry, &state).await;
    Ok(Arc::new(Snapshot { persisted_seq: seq, state, rendered: Mutex::default() }))
}

/// Stores the state for restarts and other replicas. A failure only costs
/// rereading events later, so it is logged rather than failing the request.
async fn persist(carrack: &Arc<Carrack>, registry: &Registry, state: &State) {
    let result = async {
        let body = Bytes::from(serde_json::to_vec(state).map_err(carrack_core::Error::internal)?);
        let digest = carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
        let entry = UpstreamEntry {
            registry_id: registry.id.clone(),
            key: STATE_KEY.to_owned(),
            digest,
            size: body.len() as i64,
            etag: None,
            fetched_at: Utc::now(),
        };
        carrack.meta.put_upstream_entry(&entry).await?;
        // A sweep may have collected an identical, unreferenced object between
        // the write and the entry; now that the entry references it, put it back.
        carrack.blobs.put_bytes(body, Algorithm::Sha256).await?;
        Ok::<_, carrack_core::Error>(())
    }
    .await;
    if let Err(err) = result {
        tracing::warn!(registry = %registry.id, error = %err, "could not store the LuaRocks manifest");
    }
}

fn render(state: &State, lua: Option<&str>, form: Form) -> Rendered {
    let lua_version = lua.map(vers::Version::parse);
    let mut packages: Vec<(&String, Vec<(&String, &Entry)>)> = Vec::new();
    for (name, versions) in &state.packages {
        let mut listed: Vec<(&String, &Entry)> =
            versions.iter().filter(|(_, e)| lua_version.as_ref().is_none_or(|l| e.allows(l))).collect();
        listed.sort_by(|a, b| vers::compare(b.0, a.0));
        if !listed.is_empty() {
            packages.push((name, listed));
        }
    }
    let file = match lua {
        Some(lua) => format!("manifest-{lua}"),
        None => "manifest".to_owned(),
    };
    let body = match form {
        Form::Json => {
            let repository: Map<String, Value> = packages
                .iter()
                .map(|(name, versions)| {
                    let versions: Map<String, Value> = versions
                        .iter()
                        .map(|(v, e)| ((*v).clone(), e.arches.iter().map(|a| json!({ "arch": a })).collect()))
                        .collect();
                    ((*name).clone(), Value::Object(versions))
                })
                .collect();
            Bytes::from(json!({ "commands": {}, "modules": {}, "repository": repository }).to_string())
        }
        Form::Lua | Form::Zip => {
            let mut text = String::from("commands = {}\nmodules = {}\nrepository = {\n");
            for (name, versions) in &packages {
                text.push_str(&format!("   [{}] = {{\n", quote(name)));
                for (version, entry) in versions {
                    text.push_str(&format!("      [{}] = {{\n", quote(version)));
                    for arch in &entry.arches {
                        text.push_str(&format!("         {{\n            arch = {}\n         }},\n", quote(arch)));
                    }
                    text.push_str("      },\n");
                }
                text.push_str("   },\n");
            }
            text.push_str("}\n");
            match form {
                Form::Zip => rock::zip(&file, text.as_bytes()),
                _ => Bytes::from(text),
            }
        }
    };
    let etag = format!("\"{}\"", Digest::sha256(&body).hex());
    Rendered { body, etag, last_modified: state.updated_at }
}

pub fn content_type(form: Form) -> &'static str {
    match form {
        Form::Lua => "text/x-lua",
        Form::Json => "application/json",
        Form::Zip => "application/zip",
    }
}

/// A manifest response, or 304 for a client that has it: curl sends
/// `If-Modified-Since`, LuaSocket compares `Last-Modified` from a `HEAD`.
pub fn respond(rendered: &Rendered, form: Form, headers: &HeaderMap) -> Response {
    let last_modified = rendered.last_modified.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    let response = Response::builder()
        .header(header::ETAG, &rendered.etag)
        .header(header::LAST_MODIFIED, &last_modified)
        .header(header::CACHE_CONTROL, "no-cache");
    let unchanged = match headers.get(header::IF_NONE_MATCH) {
        Some(tag) => tag.as_bytes() == rendered.etag.as_bytes(),
        None => headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| DateTime::parse_from_rfc2822(&v.replace("GMT", "+0000")).ok())
            .is_some_and(|since| rendered.last_modified.timestamp() <= since.timestamp()),
    };
    if unchanged {
        return response.status(StatusCode::NOT_MODIFIED).body(Body::empty()).expect("valid response");
    }
    response
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type(form)))
        .header(header::CONTENT_LENGTH, rendered.body.len())
        .body(Body::from(rendered.body.clone()))
        .expect("valid response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua;

    fn state() -> State {
        let entry = |arches: &[&str], lua: Option<&str>| Entry {
            arches: arches.iter().map(|a| a.to_string()).collect(),
            lua: lua.map(str::to_owned),
        };
        let mut packages = BTreeMap::new();
        packages.insert(
            "old".to_owned(),
            BTreeMap::from([("1.0-1".to_owned(), entry(&["rockspec", "src"], Some("lua >= 5.1, < 5.2")))]),
        );
        packages.insert(
            "new".to_owned(),
            BTreeMap::from([
                ("2.0-1".to_owned(), entry(&["rockspec", "linux-x86_64"], Some("lua >= 5.3"))),
                ("1.0-1".to_owned(), entry(&["rockspec"], None)),
            ]),
        );
        State { seq: 1, updated_at: Utc::now(), packages }
    }

    fn repository(rendered: &Rendered) -> lua::Table {
        let table = lua::eval(&rendered.body).unwrap();
        table.get("repository").and_then(lua::Lua::as_table).unwrap().clone()
    }

    #[test]
    fn filters_by_lua_version() {
        let all = repository(&render(&state(), None, Form::Lua));
        assert_eq!(all.fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["new", "old"]);
        let five_one = repository(&render(&state(), Some("5.1"), Form::Lua));
        let new = five_one.get("new").and_then(lua::Lua::as_table).unwrap();
        assert_eq!(new.fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["1.0-1"]);
        assert!(five_one.get("old").is_some());
        let five_four = repository(&render(&state(), Some("5.4"), Form::Lua));
        assert!(five_four.get("old").is_none());
        let two = five_four.get("new").and_then(lua::Lua::as_table).unwrap().get("2.0-1").cloned().unwrap();
        let lua::Lua::Table(two) = two else { panic!() };
        let arches: Vec<_> = two.array.iter().map(|e| e.as_table().unwrap().get("arch").cloned().unwrap()).collect();
        assert_eq!(arches, [lua::Lua::Str("rockspec".into()), lua::Lua::Str("linux-x86_64".into())]);
    }

    #[test]
    fn json_and_zip() {
        let json: Value = serde_json::from_slice(&render(&state(), Some("5.4"), Form::Json).body).unwrap();
        assert_eq!(json["repository"]["new"]["2.0-1"], json!([{ "arch": "rockspec" }, { "arch": "linux-x86_64" }]));
        assert_eq!(json["modules"], json!({}));
        let zipped = render(&state(), Some("5.4"), Form::Zip);
        assert_eq!(&zipped.body[..2], b"PK");
    }
}
