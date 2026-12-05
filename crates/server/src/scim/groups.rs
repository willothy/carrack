//! `/Groups`: teams. A group's members are the team's members; SCIM adds them
//! with the `scim` source, and replacing a group's members makes the team hold
//! exactly those. Teams SCIM creates have no grants: an org administrator
//! gives them grants in the dashboard or API.

use std::collections::{BTreeSet, HashMap};

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    identity::{Team, TeamSource},
    model::new_id,
    scim::{ScimGroup, ScimMemberFilter},
};
use chrono::Utc;
use serde_json::{Map, Value, json};

use super::{
    ListParams, Projection, Scim, ScimAuth, ScimError, body, filter::key, location, patch, reference, require_schema,
    schemas, users::resource_id,
};
use crate::api::ApiState;

struct GroupInput {
    display_name: String,
    external_id: Option<String>,
    /// The members' resource ids (`super::users::resource_id`), when the body
    /// lists members.
    members: Option<BTreeSet<String>>,
}

fn parse(body: &Value) -> Result<GroupInput, ScimError> {
    let object = body.as_object().ok_or_else(|| ScimError::invalid_syntax("a group must be an object"))?;
    let field = |name: &str| key(object, name).and_then(|k| object.get(&k)).filter(|v| !v.is_null());
    let display_name = match field("displayName") {
        Some(Value::String(name)) if !name.trim().is_empty() => name.trim().to_owned(),
        Some(_) => return Err(ScimError::invalid_value("displayName must be a non-empty string")),
        None => return Err(ScimError::invalid_value("displayName is required")),
    };
    let external_id = match field("externalId") {
        Some(Value::String(id)) => Some(id.clone()),
        None => None,
        Some(_) => return Err(ScimError::invalid_value("externalId must be a string")),
    };
    let members = match field("members") {
        None => None,
        Some(Value::Array(members)) => Some(
            members
                .iter()
                .map(|m| {
                    m.as_object()
                        .and_then(|o| key(o, "value").and_then(|k| o.get(&k)))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| ScimError::invalid_value("each member needs a value (a user id)"))
                })
                .collect::<Result<_, _>>()?,
        ),
        Some(_) => return Err(ScimError::invalid_value("members must be a list")),
    };
    Ok(GroupInput { display_name, external_id, members })
}

/// A slug for a team named `name`, unused in the org.
fn slug(name: &str, teams: &[Team]) -> String {
    let mut base = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            base.push(c.to_ascii_lowercase());
        } else if !base.ends_with('-') && !base.is_empty() {
            base.push('-');
        }
    }
    let mut base = base.trim_end_matches('-').chars().take(56).collect::<String>().trim_end_matches('-').to_owned();
    if base.is_empty() {
        base = "team".into();
    }
    let taken = |slug: &str| teams.iter().any(|t| t.slug == slug);
    (1..).map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") }).find(|s| !taken(s)).expect("a free slug")
}

/// A team as a SCIM Group; `members` as (resource id, email), when loaded.
fn resource(team: &Team, group: Option<&ScimGroup>, members: Option<&[(String, String)]>, base: &str) -> Value {
    let mut object = Map::new();
    object.insert("schemas".into(), json!([schemas::GROUP]));
    object.insert("id".into(), team.id.clone().into());
    object.insert("displayName".into(), team.name.clone().into());
    if let Some(id) = group.and_then(|g| g.external_id.clone()) {
        object.insert("externalId".into(), id.into());
    }
    if let Some(members) = members {
        let members: Vec<Value> = members.iter().map(|(id, email)| reference(base, "User", id, email)).collect();
        object.insert("members".into(), members.into());
    }
    object.insert(
        "meta".into(),
        json!({
            "resourceType": "Group",
            "created": team.created_at,
            "lastModified": team.updated_at.max(group.map_or(team.updated_at, |g| g.updated_at)),
            "location": location(base, "Groups", &team.id),
        }),
    );
    Value::Object(object)
}

/// Each org member's resource id, by user id.
async fn resource_ids(state: &ApiState, org_id: &str) -> Result<HashMap<String, String>, ScimError> {
    let members = state.carrack.meta.scim_members(org_id, &ScimMemberFilter::All).await?;
    Ok(members.iter().map(|m| (m.user.id.clone(), resource_id(m).to_owned())).collect())
}

/// A team's members as (resource id, email).
async fn members(
    state: &ApiState,
    ids: &HashMap<String, String>,
    team_id: &str,
) -> Result<Vec<(String, String)>, ScimError> {
    let members = state.carrack.meta.team_members(team_id).await?;
    Ok(members.into_iter().map(|m| (ids.get(&m.user.id).cloned().unwrap_or(m.user.id), m.user.email)).collect())
}

async fn find(state: &ApiState, org_id: &str, id: &str) -> Result<(Team, Option<ScimGroup>), ScimError> {
    let meta = &state.carrack.meta;
    let team = meta.list_teams(org_id).await?.into_iter().find(|t| t.id == id);
    let team = team.ok_or_else(|| ScimError::not_found(format!("group {id} not found")))?;
    let group = meta.scim_groups(org_id).await?.into_iter().find(|g| g.team_id == id);
    Ok((team, group))
}

async fn respond(
    state: &ApiState,
    auth: &ScimAuth,
    id: &str,
    status: StatusCode,
    projection: &Projection,
) -> Result<Response, ScimError> {
    let (team, group) = find(state, &auth.org.id, id).await?;
    let members = if projection.wants("members") {
        Some(members(state, &resource_ids(state, &auth.org.id).await?, id).await?)
    } else {
        None
    };
    let mut resource = resource(&team, group.as_ref(), members.as_deref(), &auth.base);
    projection.apply(&mut resource);
    let mut response = Scim(status, resource).into_response();
    if status == StatusCode::CREATED
        && let Ok(location) = HeaderValue::from_str(&location(&auth.base, "Groups", id))
    {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

/// The teams a list request matches, as resources, oldest first.
pub(super) async fn resources(state: &ApiState, auth: &ScimAuth, params: &ListParams) -> Result<Vec<Value>, ScimError> {
    let filter = params.filter()?;
    let meta = &state.carrack.meta;
    let groups: HashMap<String, ScimGroup> =
        meta.scim_groups(&auth.org.id).await?.into_iter().map(|g| (g.team_id.clone(), g)).collect();
    let ids = if params.projection.wants("members") { Some(resource_ids(state, &auth.org.id).await?) } else { None };
    let mut resources = Vec::new();
    for team in meta.list_teams(&auth.org.id).await? {
        let members = match &ids {
            Some(ids) => Some(members(state, ids, &team.id).await?),
            None => None,
        };
        let resource = resource(&team, groups.get(&team.id), members.as_deref(), &auth.base);
        if filter.as_ref().is_none_or(|f| f.matches(&resource)) {
            resources.push((team.created_at, team.id.clone(), resource));
        }
    }
    resources.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    Ok(resources.into_iter().map(|(_, _, r)| r).collect())
}

pub(super) async fn list(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Query(params): Query<ListParams>,
) -> Result<Scim, ScimError> {
    params.respond(resources(&state, &auth, &params).await?)
}

/// `POST /Groups/.search`: a list request in the body.
pub(super) async fn search(state: State<ApiState>, auth: ScimAuth, bytes: Bytes) -> Result<Scim, ScimError> {
    list(state, auth, Query(ListParams::from_search(&bytes)?)).await
}

pub(super) async fn show(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Path((_, id)): Path<(String, String)>,
    Query(projection): Query<Projection>,
) -> Result<Response, ScimError> {
    respond(&state, &auth, &id, StatusCode::OK, &projection).await
}

/// The user ids of the members a body lists, refusing ids that are not org
/// members before anything changes.
async fn user_ids(
    state: &ApiState,
    auth: &ScimAuth,
    input: &GroupInput,
) -> Result<Option<BTreeSet<String>>, ScimError> {
    let Some(wanted) = &input.members else { return Ok(None) };
    if wanted.is_empty() {
        return Ok(Some(BTreeSet::new()));
    }
    let members = state.carrack.meta.scim_members(&auth.org.id, &ScimMemberFilter::All).await?;
    wanted
        .iter()
        .map(|id| {
            members
                .iter()
                .find(|m| resource_id(m) == id)
                .map(|m| m.user.id.clone())
                .ok_or_else(|| ScimError::invalid_value(format!("member {id} is not a user of this org")))
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// Refuses a display name another team has, ignoring case.
async fn check_name(
    state: &ApiState,
    auth: &ScimAuth,
    name: &str,
    except: Option<&str>,
) -> Result<Vec<Team>, ScimError> {
    let teams = state.carrack.meta.list_teams(&auth.org.id).await?;
    if teams.iter().any(|t| Some(t.id.as_str()) != except && t.name.eq_ignore_ascii_case(name)) {
        return Err(ScimError::uniqueness(format!("a group named {name:?} exists")));
    }
    Ok(teams)
}

/// Makes the team's members exactly `wanted`.
async fn sync_members(
    state: &ApiState,
    auth: &ScimAuth,
    team: &Team,
    wanted: &BTreeSet<String>,
) -> Result<(), ScimError> {
    let meta = &state.carrack.meta;
    let current: BTreeSet<String> = meta.team_members(&team.id).await?.into_iter().map(|m| m.user.id).collect();
    let target = format!("{}/{}", auth.org.slug, team.slug);
    for id in wanted.difference(&current) {
        let details = json!({ "user_id": id, "source": TeamSource::Scim });
        let audit = auth.ctx.audit(Some(&auth.org.id), "team.member.add", &target, details);
        meta.add_team_member(&team.id, id, TeamSource::Scim, &audit).await?;
    }
    for id in current.difference(wanted) {
        let details = json!({ "user_id": id, "source": TeamSource::Scim });
        let audit = auth.ctx.audit(Some(&auth.org.id), "team.member.remove", &target, details);
        meta.remove_team_member(&team.id, id, &audit).await?;
    }
    Ok(())
}

async fn put_external_id(
    state: &ApiState,
    auth: &ScimAuth,
    team: &Team,
    previous: Option<&ScimGroup>,
    external_id: Option<String>,
) -> Result<(), ScimError> {
    if previous.and_then(|g| g.external_id.clone()) == external_id {
        return Ok(());
    }
    let now = Utc::now();
    let group = ScimGroup {
        team_id: team.id.clone(),
        org_id: auth.org.id.clone(),
        external_id,
        created_at: previous.map_or(now, |g| g.created_at),
        updated_at: now,
    };
    let details = json!({ "external_id": group.external_id, "source": "scim" });
    let audit = auth.ctx.audit(Some(&auth.org.id), "team.update", format!("{}/{}", auth.org.slug, team.slug), details);
    state.carrack.meta.put_scim_group(&group, &audit).await?;
    Ok(())
}

pub(super) async fn create(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Query(projection): Query<Projection>,
    bytes: Bytes,
) -> Result<Response, ScimError> {
    let body = body(&bytes)?;
    require_schema(&body, schemas::GROUP)?;
    let input = parse(&body)?;
    let teams = check_name(&state, &auth, &input.display_name, None).await?;
    let wanted = user_ids(&state, &auth, &input).await?;
    let now = Utc::now();
    let team = Team {
        id: new_id(),
        org_id: auth.org.id.clone(),
        slug: slug(&input.display_name, &teams),
        name: input.display_name.clone(),
        idp_group: None,
        grants: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let details = json!({ "name": team.name, "idp_group": null, "grants": [], "source": "scim" });
    let audit = auth.ctx.audit(Some(&auth.org.id), "team.create", format!("{}/{}", auth.org.slug, team.slug), details);
    state.carrack.meta.create_team(&team, &audit).await?;
    put_external_id(&state, &auth, &team, None, input.external_id).await?;
    if let Some(wanted) = &wanted {
        sync_members(&state, &auth, &team, wanted).await?;
    }
    respond(&state, &auth, &team.id, StatusCode::CREATED, &projection).await
}

/// Makes a team match a group body: its name, external id, and members when
/// the body lists them (a PUT without members leaves them alone, as Entra
/// expects).
async fn apply(
    state: &ApiState,
    auth: &ScimAuth,
    mut team: Team,
    group: Option<ScimGroup>,
    input: GroupInput,
) -> Result<(), ScimError> {
    let wanted = user_ids(state, auth, &input).await?;
    if team.name != input.display_name {
        check_name(state, auth, &input.display_name, Some(&team.id)).await?;
        team.name = input.display_name.clone();
        team.updated_at = Utc::now();
        let details =
            json!({ "name": team.name, "idp_group": team.idp_group, "grants": team.grants, "source": "scim" });
        let target = format!("{}/{}", auth.org.slug, team.slug);
        state
            .carrack
            .meta
            .update_team(&team, &auth.ctx.audit(Some(&auth.org.id), "team.update", target, details))
            .await?;
    }
    put_external_id(state, auth, &team, group.as_ref(), input.external_id).await?;
    if let Some(wanted) = &wanted {
        sync_members(state, auth, &team, wanted).await?;
    }
    Ok(())
}

pub(super) async fn replace(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Path((_, id)): Path<(String, String)>,
    Query(projection): Query<Projection>,
    bytes: Bytes,
) -> Result<Response, ScimError> {
    let body = body(&bytes)?;
    require_schema(&body, schemas::GROUP)?;
    let (team, group) = find(&state, &auth.org.id, &id).await?;
    apply(&state, &auth, team, group, parse(&body)?).await?;
    respond(&state, &auth, &id, StatusCode::OK, &projection).await
}

pub(super) async fn update(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Path((_, id)): Path<(String, String)>,
    Query(projection): Query<Projection>,
    bytes: Bytes,
) -> Result<Response, ScimError> {
    let operations = patch::operations(&body(&bytes)?)?;
    let (team, group) = find(&state, &auth.org.id, &id).await?;
    let current = members(&state, &resource_ids(&state, &auth.org.id).await?, &id).await?;
    let mut patched = resource(&team, group.as_ref(), Some(&current), &auth.base);
    patch::apply(&mut patched, &operations)?;
    if key(patched.as_object().expect("a resource is an object"), "displayName").is_none() {
        return Err(ScimError::mutability("displayName is required and cannot be removed"));
    }
    let mut input = parse(&patched)?;
    input.members.get_or_insert_with(BTreeSet::new);
    apply(&state, &auth, team, group, input).await?;
    respond(&state, &auth, &id, StatusCode::OK, &projection).await
}

pub(super) async fn remove(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Path((_, id)): Path<(String, String)>,
) -> Result<StatusCode, ScimError> {
    let (team, _) = find(&state, &auth.org.id, &id).await?;
    let details = json!({ "source": "scim" });
    let audit = auth.ctx.audit(Some(&auth.org.id), "team.delete", format!("{}/{}", auth.org.slug, team.slug), details);
    state.carrack.meta.delete_team(&team.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn team(slug: &str) -> Team {
        let now = Utc::now();
        Team {
            id: new_id(),
            org_id: "o".into(),
            slug: slug.into(),
            name: slug.into(),
            idp_group: None,
            grants: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn slugs_follow_names() {
        assert_eq!(slug("Platform Eng (EU)", &[]), "platform-eng-eu");
        assert_eq!(slug("Platform Eng", &[team("platform-eng")]), "platform-eng-2");
        assert_eq!(slug("!!!", &[]), "team");
        assert_eq!(slug(&"x".repeat(80), &[]).len(), 56);
    }
}
