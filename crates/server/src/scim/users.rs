//! `/Users`: org members. A member's SCIM record keeps what the client sent;
//! `active` is the membership's suspension. Creating a user adds the person
//! with that email if one is already known through an issuer the org trusts
//! (`super::trusted_issuers`), and otherwise provisions a pending user that
//! belongs to this org alone until the person signs in with that email
//! verified and claims it (`crate::auth::provision`). A member is addressed
//! by their record's id, which stays when the pending user is merged into the
//! person.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    identity::{Role, User},
    model::new_id,
    scim::{NewScimMember, ScimMember, ScimMemberFilter, ScimUser},
};
use chrono::Utc;
use serde_json::{Map, Value, json};

use super::{
    ListParams, Projection, Scim, ScimAuth, ScimError, body, filter::key, location, patch, reference, require_schema,
    schemas,
};
use crate::api::ApiState;

/// Attributes Carrack derives or never stores; the rest of a body is kept.
const DERIVED: &[&str] = &["schemas", "id", "meta", "externalid", "username", "active", "groups", "password"];

/// What a user body says, read and checked.
struct UserInput {
    user_name: String,
    external_id: Option<String>,
    active: bool,
    /// The primary (or first) email, else the user name: what a pending user
    /// is claimed by when they sign in with it verified.
    email: String,
    name: Option<String>,
    attributes: Value,
}

fn field<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    key(object, name).and_then(|k| object.get(&k)).filter(|v| !v.is_null())
}

fn parse(body: &Value) -> Result<UserInput, ScimError> {
    let object = body.as_object().ok_or_else(|| ScimError::invalid_syntax("a user must be an object"))?;
    let user_name = match field(object, "userName") {
        Some(Value::String(name)) if !name.trim().is_empty() => name.trim().to_owned(),
        Some(_) => return Err(ScimError::invalid_value("userName must be a non-empty string")),
        None => return Err(ScimError::invalid_value("userName is required")),
    };
    let external_id = match field(object, "externalId") {
        Some(Value::String(id)) => Some(id.clone()),
        None => None,
        Some(_) => return Err(ScimError::invalid_value("externalId must be a string")),
    };
    let active = match field(object, "active") {
        None => true,
        Some(Value::Bool(active)) => *active,
        Some(Value::String(text)) if text.eq_ignore_ascii_case("true") => true,
        Some(Value::String(text)) if text.eq_ignore_ascii_case("false") => false,
        Some(other) => return Err(ScimError::invalid_value(format!("active must be a boolean, not {other}"))),
    };
    let emails = match field(object, "emails") {
        None => Vec::new(),
        Some(Value::Array(emails)) => emails.iter().filter_map(Value::as_object).collect(),
        Some(_) => return Err(ScimError::invalid_value("emails must be a list")),
    };
    let email = emails
        .iter()
        .find(|e| matches!(field(e, "primary"), Some(Value::Bool(true))))
        .or(emails.first())
        .and_then(|e| field(e, "value"))
        .and_then(Value::as_str)
        .unwrap_or(&user_name)
        .trim()
        .to_ascii_lowercase();
    fn text(value: Option<&Value>) -> Option<&str> {
        value.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
    }
    let structured = field(object, "name").and_then(Value::as_object);
    let formatted = structured.and_then(|n| text(field(n, "formatted")));
    let given = structured.map(|n| {
        [text(field(n, "givenName")), text(field(n, "familyName"))].into_iter().flatten().collect::<Vec<_>>().join(" ")
    });
    let name = text(field(object, "displayName")).or(formatted).map(str::to_owned).or(given.filter(|g| !g.is_empty()));
    let mut attributes = object.clone();
    attributes.retain(|k, _| !DERIVED.contains(&k.to_ascii_lowercase().as_str()));
    Ok(UserInput { user_name, external_id, active, email, name, attributes: Value::Object(attributes) })
}

/// The teams of every member, as (team id, team name), for `groups`.
async fn memberships(state: &ApiState, org_id: &str) -> Result<HashMap<String, Vec<(String, String)>>, ScimError> {
    let meta = &state.carrack.meta;
    let mut teams: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for team in meta.list_teams(org_id).await? {
        for member in meta.team_members(&team.id).await? {
            teams.entry(member.user.id).or_default().push((team.id.clone(), team.name.clone()));
        }
    }
    Ok(teams)
}

/// A member as a SCIM User.
fn resource(member: &ScimMember, groups: &[(String, String)], base: &str) -> Value {
    let user = &member.user;
    let mut object = match member.scim.as_ref().map(|s| &s.attributes) {
        Some(Value::Object(attributes)) => attributes.clone(),
        _ => {
            let mut object = Map::new();
            if let Some(name) = &user.name {
                object.insert("displayName".into(), name.clone().into());
                object.insert("name".into(), json!({ "formatted": name }));
            }
            object.insert("emails".into(), json!([{ "value": user.email, "type": "work", "primary": true }]));
            object
        }
    };
    let enterprise = key(&object, schemas::ENTERPRISE_USER).is_some();
    let mut schemas = vec![schemas::USER];
    if enterprise {
        schemas.push(schemas::ENTERPRISE_USER);
    }
    object.insert("schemas".into(), json!(schemas));
    object.insert("id".into(), resource_id(member).into());
    if let Some(id) = member.scim.as_ref().and_then(|s| s.external_id.clone()) {
        object.insert("externalId".into(), id.into());
    }
    let user_name = member.scim.as_ref().map_or(&user.email, |s| &s.user_name);
    object.insert("userName".into(), user_name.clone().into());
    object.insert("active".into(), member.membership.suspended_at.is_none().into());
    let groups: Vec<Value> = groups.iter().map(|(id, name)| reference(base, "Group", id, name)).collect();
    object.insert("groups".into(), groups.into());
    let modified = member.scim.as_ref().map_or(member.membership.created_at, |s| s.updated_at);
    let modified = member.membership.suspended_at.map_or(modified, |at| at.max(modified));
    object.insert(
        "meta".into(),
        json!({
            "resourceType": "User",
            "created": member.membership.created_at,
            "lastModified": modified,
            "location": location(base, "Users", resource_id(member)),
        }),
    );
    Value::Object(object)
}

/// The id the org's SCIM client knows a member by.
pub(super) fn resource_id(member: &ScimMember) -> &str {
    member.scim.as_ref().map_or(&member.user.id, |s| &s.id)
}

async fn member(state: &ApiState, org_id: &str, id: &str) -> Result<ScimMember, ScimError> {
    state
        .carrack
        .meta
        .scim_members(org_id, &ScimMemberFilter::ResourceId(id.to_owned()))
        .await?
        .pop()
        .ok_or_else(|| ScimError::not_found(format!("user {id} not found")))
}

/// A member's resource, freshly loaded.
async fn respond(
    state: &ApiState,
    auth: &ScimAuth,
    id: &str,
    status: StatusCode,
    projection: &Projection,
) -> Result<Response, ScimError> {
    let member = member(state, &auth.org.id, id).await?;
    let teams = memberships(state, &auth.org.id).await?;
    let mut resource = resource(&member, teams.get(&member.user.id).map_or(&[][..], Vec::as_slice), &auth.base);
    projection.apply(&mut resource);
    let mut response = Scim(status, resource).into_response();
    if status == StatusCode::CREATED
        && let Ok(location) = HeaderValue::from_str(&location(&auth.base, "Users", id))
    {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

/// The members a list request matches, as resources, oldest first.
pub(super) async fn resources(state: &ApiState, auth: &ScimAuth, params: &ListParams) -> Result<Vec<Value>, ScimError> {
    let filter = params.filter()?;
    let lookup = filter
        .as_ref()
        .and_then(|f| {
            f.equality("userName")
                .map(|v| ScimMemberFilter::UserName(v.to_owned()))
                .or_else(|| f.equality("externalId").map(|v| ScimMemberFilter::ExternalId(v.to_owned())))
                .or_else(|| f.equality("id").map(|v| ScimMemberFilter::ResourceId(v.to_owned())))
        })
        .unwrap_or(ScimMemberFilter::All);
    let members = state.carrack.meta.scim_members(&auth.org.id, &lookup).await?;
    let teams = if params.projection.wants("groups") || filter.is_some() {
        memberships(state, &auth.org.id).await?
    } else {
        HashMap::new()
    };
    Ok(members
        .iter()
        .map(|m| resource(m, teams.get(&m.user.id).map_or(&[][..], Vec::as_slice), &auth.base))
        .filter(|r| filter.as_ref().is_none_or(|f| f.matches(r)))
        .collect())
}

pub(super) async fn list(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Query(params): Query<ListParams>,
) -> Result<Scim, ScimError> {
    params.respond(resources(&state, &auth, &params).await?)
}

/// `POST /Users/.search`: a list request in the body.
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

pub(super) async fn create(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Query(projection): Query<Projection>,
    bytes: Bytes,
) -> Result<Response, ScimError> {
    let body = body(&bytes)?;
    require_schema(&body, schemas::USER)?;
    let input = parse(&body)?;
    let meta = &state.carrack.meta;
    let org = &auth.org;
    if !meta.scim_members(&org.id, &ScimMemberFilter::UserName(input.user_name.clone())).await?.is_empty() {
        return Err(ScimError::uniqueness(format!("a member with userName {:?} exists", input.user_name)));
    }
    let known = meta.users_by_email(&input.email).await?;
    let trusted = super::trusted_issuers(&state, org).await?;
    let existing =
        known.iter().find(|(_, issuers)| issuers.iter().any(|i| trusted.contains(i))).map(|(user, _)| user.clone());
    let now = Utc::now();
    let (user, create_user) = match existing {
        Some(user) => (user, false),
        None => (
            User {
                id: new_id(),
                email: input.email.clone(),
                name: input.name.clone(),
                created_at: now,
                last_login_at: None,
                suspended_at: None,
            },
            true,
        ),
    };
    let scim = ScimUser {
        id: user.id.clone(),
        org_id: org.id.clone(),
        user_id: user.id.clone(),
        user_name: input.user_name.clone(),
        external_id: input.external_id.clone(),
        attributes: input.attributes.clone(),
        created_at: now,
        updated_at: now,
    };
    let details = json!({
        "email": user.email,
        "role": Role::Member,
        "source": "scim",
        "user_name": scim.user_name,
        "external_id": scim.external_id,
        "provisioned": create_user,
        "active": input.active,
    });
    let audit = auth.ctx.audit(Some(&org.id), "member.add", &user.id, details);
    let member = NewScimMember { user: user.clone(), create_user, role: Role::Member, suspended: !input.active, scim };
    meta.create_scim_member(&member, &audit).await?;
    respond(&state, &auth, &member.scim.id, StatusCode::CREATED, &projection).await
}

/// Makes a member match a user body: their SCIM record, their profile if
/// they are pending (a pending user belongs to this org alone), and their
/// suspension.
async fn apply(state: &ApiState, auth: &ScimAuth, member: &ScimMember, input: UserInput) -> Result<(), ScimError> {
    let meta = &state.carrack.meta;
    let org = &auth.org;
    let user = &member.user;
    let clash = meta.scim_members(&org.id, &ScimMemberFilter::UserName(input.user_name.clone())).await?;
    if clash.iter().any(|m| m.user.id != user.id) {
        return Err(ScimError::uniqueness(format!("another member has userName {:?}", input.user_name)));
    }
    let unchanged = member.scim.as_ref().is_some_and(|s| {
        s.user_name == input.user_name && s.external_id == input.external_id && s.attributes == input.attributes
    });
    if !unchanged {
        let now = Utc::now();
        let scim = ScimUser {
            id: resource_id(member).to_owned(),
            org_id: org.id.clone(),
            user_id: user.id.clone(),
            user_name: input.user_name.clone(),
            external_id: input.external_id.clone(),
            attributes: input.attributes,
            created_at: member.scim.as_ref().map_or(now, |s| s.created_at),
            updated_at: now,
        };
        let details = json!({
            "email": user.email,
            "source": "scim",
            "user_name": scim.user_name,
            "external_id": scim.external_id,
        });
        meta.put_scim_user(&scim, &auth.ctx.audit(Some(&org.id), "member.update", &user.id, details)).await?;
    }
    if !member.linked && (user.email != input.email || user.name != input.name) {
        let updated = User { email: input.email, name: input.name, ..user.clone() };
        let details = json!({ "email": updated.email, "name": updated.name, "source": "scim" });
        meta.update_user(&updated, Some(&auth.ctx.audit(Some(&org.id), "user.update", &user.id, details))).await?;
    }
    if input.active == member.membership.suspended_at.is_some() {
        let action = if input.active { "member.reactivate" } else { "member.suspend" };
        let details = json!({ "email": user.email, "source": "scim" });
        let audit = auth.ctx.audit(Some(&org.id), action, &user.id, details);
        meta.set_member_suspended(&org.id, &user.id, !input.active, &audit).await?;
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
    require_schema(&body, schemas::USER)?;
    let member = member(&state, &auth.org.id, &id).await?;
    apply(&state, &auth, &member, parse(&body)?).await?;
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
    let member = member(&state, &auth.org.id, &id).await?;
    let teams = memberships(&state, &auth.org.id).await?;
    let current = resource(&member, teams.get(&member.user.id).map_or(&[][..], Vec::as_slice), &auth.base);
    let mut patched = current.clone();
    patch::apply(&mut patched, &operations)?;
    if key(patched.as_object().expect("a resource is an object"), "groups").and_then(|k| patched.get(&k))
        != current.get("groups")
    {
        return Err(ScimError::mutability("groups is read-only; change a Group's members instead"));
    }
    if key(patched.as_object().expect("a resource is an object"), "userName").is_none() {
        return Err(ScimError::mutability("userName is required and cannot be removed"));
    }
    apply(&state, &auth, &member, parse(&patched)?).await?;
    respond(&state, &auth, &id, StatusCode::OK, &projection).await
}

pub(super) async fn remove(
    State(state): State<ApiState>,
    auth: ScimAuth,
    Path((_, id)): Path<(String, String)>,
) -> Result<StatusCode, ScimError> {
    let member = member(&state, &auth.org.id, &id).await?;
    let user_id = &member.user.id;
    let details = json!({ "email": member.user.email, "source": "scim" });
    let audit = auth.ctx.audit(Some(&auth.org.id), "member.remove", user_id, details);
    if !state.carrack.meta.remove_membership(&auth.org.id, user_id, &audit).await? {
        return Err(ScimError::not_found(format!("user {id} not found")));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_user_bodies() {
        let input = parse(&json!({
            "schemas": [schemas::USER],
            "userName": " Ada@Example.com ",
            "externalId": "00u1",
            "active": "False",
            "password": "ignored",
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "value": "a@home.org" }, { "value": "Ada.L@Example.com", "primary": true }],
            "title": "Engineer",
        }))
        .unwrap();
        assert_eq!((input.user_name.as_str(), input.email.as_str()), ("Ada@Example.com", "ada.l@example.com"));
        assert_eq!(
            (input.active, input.name.as_deref(), input.external_id.as_deref()),
            (false, Some("Ada Lovelace"), Some("00u1"))
        );
        assert!(input.attributes.get("password").is_none() && input.attributes.get("userName").is_none());
        assert_eq!(input.attributes["title"], "Engineer");

        let by_user_name = parse(&json!({ "userName": "Bob@example.com" })).unwrap();
        assert_eq!((by_user_name.email.as_str(), by_user_name.active), ("bob@example.com", true));
        for (body, message) in [
            (json!({}), "userName is required"),
            (json!({ "userName": "" }), "userName must be"),
            (json!({ "userName": "bob@example.com", "active": "yes" }), "active must be"),
        ] {
            let err = parse(&body).err().unwrap();
            assert_eq!(err.scim_type, Some("invalidValue"));
            assert!(err.detail.contains(message), "{} vs {message}", err.detail);
        }
    }
}
