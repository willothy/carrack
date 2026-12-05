//! SCIM PATCH (RFC 7644 section 3.5.2) applied to a resource's JSON. The
//! handlers then treat the patched JSON like a PUT body, so every write
//! validates the same way.
//!
//! Besides the RFC's forms this takes what Okta and Entra ID send: op names
//! in any case (`Replace`), `replace` without a path whose value names
//! attributes, URN-qualified, or dotted (`name.givenName`), `remove` of
//! `members` with the members to drop as the value, and `add` or `replace` of
//! `emails[type eq "work"].value` on a user who has no such email, which
//! creates it. Booleans sent as strings (`"False"`) are read by the handlers.

use serde_json::{Map, Value};

use super::{
    error::ScimError,
    filter::{AttrPath, Filter, key},
};

pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Add,
    Replace,
    Remove,
}

#[derive(Debug)]
pub struct Operation {
    kind: Kind,
    path: Option<String>,
    value: Option<Value>,
}

/// A path a PATCH targets: an attribute, or the elements of a multi-valued
/// attribute that match a filter, optionally down to their sub-attribute.
struct Target {
    attr: AttrPath,
    filter: Option<Filter>,
    sub: Option<String>,
}

impl Target {
    fn parse(text: &str) -> Result<Self, ScimError> {
        let bad = || ScimError::invalid_path(format!("cannot parse the path {text:?}"));
        let text = text.trim();
        let Some(open) = text.find('[') else {
            return Ok(Self { attr: AttrPath::parse(text).ok_or_else(bad)?, filter: None, sub: None });
        };
        let close = text.rfind(']').filter(|c| *c > open).ok_or_else(bad)?;
        let attr = AttrPath::parse(&text[..open]).filter(|a| a.sub.is_none() && !a.attr.is_empty()).ok_or_else(bad)?;
        let filter = Filter::parse(&text[open + 1..close]).map_err(|_| bad())?;
        let rest = &text[close + 1..];
        let sub = match rest.strip_prefix('.') {
            Some(sub) if !sub.is_empty() && sub.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                Some(sub.to_owned())
            }
            Some(_) => return Err(bad()),
            None if rest.is_empty() => None,
            None => return Err(bad()),
        };
        Ok(Self { attr, filter: Some(filter), sub })
    }
}

/// Reads a PatchOp request body.
pub fn operations(body: &Value) -> Result<Vec<Operation>, ScimError> {
    let schemas = body.get("schemas").and_then(Value::as_array);
    if !schemas.is_some_and(|s| s.iter().any(|s| s.as_str().is_some_and(|s| s.eq_ignore_ascii_case(PATCH_SCHEMA)))) {
        return Err(ScimError::invalid_syntax(format!("a PATCH body needs the schema {PATCH_SCHEMA}")));
    }
    let object = body.as_object().ok_or_else(|| ScimError::invalid_syntax("the body is not an object"))?;
    let operations = key(object, "Operations")
        .and_then(|k| object.get(&k))
        .and_then(Value::as_array)
        .ok_or_else(|| ScimError::invalid_syntax("a PATCH body needs Operations"))?;
    operations
        .iter()
        .map(|op| {
            let op = op.as_object().ok_or_else(|| ScimError::invalid_syntax("an operation is not an object"))?;
            let field = |name: &str| key(op, name).and_then(|k| op.get(&k)).cloned();
            let kind = match field("op").as_ref().and_then(Value::as_str).map(str::to_ascii_lowercase).as_deref() {
                Some("add") => Kind::Add,
                Some("replace") => Kind::Replace,
                Some("remove") => Kind::Remove,
                other => return Err(ScimError::invalid_syntax(format!("unknown op {other:?}"))),
            };
            let path = match field("path") {
                None | Some(Value::Null) => None,
                Some(Value::String(path)) if !path.trim().is_empty() => Some(path),
                Some(Value::String(_)) => None,
                Some(_) => return Err(ScimError::invalid_path("path must be a string")),
            };
            Ok(Operation { kind, path, value: field("value") })
        })
        .collect()
}

/// Applies the operations in order to a resource.
pub fn apply(resource: &mut Value, operations: &[Operation]) -> Result<(), ScimError> {
    for operation in operations {
        match (&operation.path, operation.kind) {
            (None, Kind::Remove) => return Err(ScimError::no_target("remove needs a path")),
            (None, kind) => {
                let Some(Value::Object(values)) = &operation.value else {
                    return Err(ScimError::invalid_syntax("an operation without a path needs an object value"));
                };
                for (name, value) in values {
                    let target = Target::parse(name)?;
                    if target.attr.attr.is_empty() {
                        merge_extension(resource, &target.attr, value)?;
                    } else {
                        set(resource, &target, kind, value)?;
                    }
                }
            }
            (Some(path), Kind::Remove) => remove(resource, &Target::parse(path)?, operation.value.as_ref())?,
            (Some(path), kind) => {
                let value =
                    operation.value.as_ref().ok_or_else(|| ScimError::invalid_syntax(format!("{path}: no value")))?;
                let target = Target::parse(path)?;
                if target.attr.attr.is_empty() {
                    merge_extension(resource, &target.attr, value)?;
                } else {
                    set(resource, &target, kind, value)?;
                }
            }
        }
    }
    Ok(())
}

fn object_mut(value: &mut Value) -> &mut Map<String, Value> {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value.as_object_mut().expect("just made an object")
}

/// The object holding a path's attribute: the resource, or its extension.
fn container<'a>(resource: &'a mut Value, path: &AttrPath) -> &'a mut Map<String, Value> {
    let root = object_mut(resource);
    match &path.urn {
        Some(urn) => {
            let name = key(root, urn).unwrap_or_else(|| urn.clone());
            object_mut(root.entry(name).or_insert(Value::Null))
        }
        None => root,
    }
}

/// The entry for `name` in `object`, keeping an existing key's case.
fn entry<'a>(object: &'a mut Map<String, Value>, name: &str) -> &'a mut Value {
    let name = key(object, name).unwrap_or_else(|| name.to_owned());
    object.entry(name).or_insert(Value::Null)
}

fn merge_extension(resource: &mut Value, path: &AttrPath, value: &Value) -> Result<(), ScimError> {
    let Value::Object(values) = value else {
        return Err(ScimError::invalid_value("an extension's value must be an object"));
    };
    let extension = container(resource, path);
    for (name, value) in values {
        extension.insert(key(extension, name).unwrap_or_else(|| name.clone()), value.clone());
    }
    Ok(())
}

/// Whether two multi-valued elements are the same value: by their `value`
/// sub-attribute when they have one.
fn same(a: &Value, b: &Value) -> bool {
    let value = |v: &Value| v.as_object().and_then(|o| key(o, "value").and_then(|k| o.get(&k).cloned()));
    match (value(a), value(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// Writes `value` at an attribute: `add` appends to multi-valued attributes,
/// and both merge into complex ones (RFC 7644 3.5.2.1 and 3.5.2.3).
fn assign(slot: &mut Value, kind: Kind, value: &Value) {
    match (slot, value) {
        (Value::Array(items), Value::Array(new)) if kind == Kind::Add => {
            for item in new {
                if !items.iter().any(|existing| same(existing, item)) {
                    items.push(item.clone());
                }
            }
        }
        (Value::Array(items), new) if kind == Kind::Add && !new.is_array() => {
            if !items.iter().any(|existing| same(existing, new)) {
                items.push(new.clone());
            }
        }
        (Value::Object(existing), Value::Object(new)) => {
            for (name, value) in new {
                existing.insert(key(existing, name).unwrap_or_else(|| name.clone()), value.clone());
            }
        }
        (slot, value) => *slot = value.clone(),
    }
}

fn set(resource: &mut Value, target: &Target, kind: Kind, value: &Value) -> Result<(), ScimError> {
    let object = container(resource, &target.attr);
    let slot = entry(object, &target.attr.attr);
    let Some(filter) = &target.filter else {
        match &target.attr.sub {
            Some(sub) => match slot {
                Value::Array(items) => {
                    for item in items {
                        *entry(object_mut(item), sub) = value.clone();
                    }
                }
                slot => assign(entry(object_mut(slot), sub), kind, value),
            },
            None => assign(slot, kind, value),
        }
        return Ok(());
    };
    if !slot.is_array() {
        *slot = Value::Array(Vec::new());
    }
    let items = slot.as_array_mut().expect("just made an array");
    let mut matched = false;
    for item in items.iter_mut().filter(|item| filter.matches(item)) {
        matched = true;
        match &target.sub {
            Some(sub) => *entry(object_mut(item), sub) = value.clone(),
            None => assign(item, Kind::Replace, value),
        }
    }
    if !matched {
        let mut created = filter.required_values();
        match (&target.sub, value) {
            (Some(sub), value) => {
                created.insert(sub.clone(), value.clone());
            }
            (None, Value::Object(values)) => created.extend(values.clone()),
            (None, _) => return Err(ScimError::no_target(format!("no element of {} matches", target.attr.attr))),
        }
        items.push(Value::Object(created));
    }
    Ok(())
}

fn remove(resource: &mut Value, target: &Target, value: Option<&Value>) -> Result<(), ScimError> {
    if target.attr.attr.is_empty() {
        if let Some(object) = resource.as_object_mut()
            && let Some(name) = target.attr.urn.as_deref().and_then(|urn| key(object, urn))
        {
            object.remove(&name);
        }
        return Ok(());
    }
    let object = container(resource, &target.attr);
    let Some(name) = key(object, &target.attr.attr) else { return Ok(()) };
    match (&target.filter, &target.attr.sub, object.get_mut(&name)) {
        (Some(filter), _, Some(Value::Array(items))) => match &target.sub {
            Some(sub) => {
                for item in items.iter_mut().filter(|item| filter.matches(item)) {
                    if let Some(object) = item.as_object_mut()
                        && let Some(sub) = key(object, sub)
                    {
                        object.remove(&sub);
                    }
                }
            }
            None => items.retain(|item| !filter.matches(item)),
        },
        (Some(_), _, _) => {}
        (None, Some(sub), Some(Value::Object(inner))) => {
            if let Some(sub) = key(inner, sub) {
                inner.remove(&sub);
            }
        }
        (None, None, Some(Value::Array(items))) if value.is_some_and(|v| !v.is_null()) => {
            let drop: Vec<Value> = match value {
                Some(Value::Array(drop)) => drop.clone(),
                Some(one) => vec![one.clone()],
                None => Vec::new(),
            };
            items.retain(|item| !drop.iter().any(|d| same(item, d)));
        }
        (None, None, _) => {
            object.remove(&name);
        }
        (None, Some(_), _) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn patch(mut resource: Value, body: Value) -> Value {
        apply(&mut resource, &operations(&body).unwrap()).unwrap();
        resource
    }

    fn ops(ops: Value) -> Value {
        json!({ "schemas": [PATCH_SCHEMA], "Operations": ops })
    }

    #[test]
    fn replaces_with_and_without_a_path() {
        let user = json!({ "userName": "a", "active": true, "name": { "givenName": "A", "familyName": "B" } });
        let okta = patch(user.clone(), ops(json!([{ "op": "replace", "value": { "active": false } }])));
        assert_eq!(okta["active"], false);
        let entra = patch(user.clone(), ops(json!([{ "op": "Replace", "path": "active", "value": "False" }])));
        assert_eq!(entra["active"], "False");
        let merged =
            patch(user.clone(), ops(json!([{ "op": "replace", "path": "name", "value": { "givenName": "C" } }])));
        assert_eq!(merged["name"], json!({ "givenName": "C", "familyName": "B" }));
        let dotted =
            patch(user, ops(json!([{ "op": "Replace", "value": { "name.familyName": "D", "displayName": "X" } }])));
        assert_eq!((dotted["name"]["familyName"].clone(), dotted["displayName"].clone()), (json!("D"), json!("X")));
    }

    #[test]
    fn filtered_paths_update_or_create_elements() {
        let user = json!({ "emails": [{ "type": "work", "value": "a@x" }, { "type": "home", "value": "a@h" }] });
        let changed = patch(
            user.clone(),
            ops(json!([{ "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "b@x" }])),
        );
        assert_eq!(changed["emails"][0]["value"], "b@x");
        assert_eq!(changed["emails"][1]["value"], "a@h");
        let created =
            patch(json!({}), ops(json!([{ "op": "Add", "path": "emails[type eq \"work\"].value", "value": "c@x" }])));
        assert_eq!(created["emails"], json!([{ "type": "work", "value": "c@x" }]));
        let removed = patch(user, ops(json!([{ "op": "remove", "path": "emails[type eq \"home\"]" }])));
        assert_eq!(removed["emails"], json!([{ "type": "work", "value": "a@x" }]));
    }

    #[test]
    fn extension_attributes() {
        let urn = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        let user = patch(
            json!({}),
            ops(json!([
                { "op": "Add", "path": format!("{urn}:department"), "value": "R&D" },
                { "op": "Replace", "path": format!("{urn}:manager"), "value": { "value": "01M" } },
                { "op": "replace", "value": { urn: { "employeeNumber": "7" } } },
            ])),
        );
        assert_eq!(user[urn], json!({ "department": "R&D", "manager": { "value": "01M" }, "employeeNumber": "7" }));
        let user = patch(user, ops(json!([{ "op": "remove", "path": format!("{urn}:manager") }])));
        assert_eq!(user[urn], json!({ "department": "R&D", "employeeNumber": "7" }));
    }

    #[test]
    fn group_members() {
        let group = json!({ "displayName": "Eng", "members": [{ "value": "u1" }] });
        let added = patch(
            group.clone(),
            ops(
                json!([{ "op": "add", "path": "members", "value": [{ "value": "u2", "display": "b" }, { "value": "u1" }] }]),
            ),
        );
        assert_eq!(added["members"], json!([{ "value": "u1" }, { "value": "u2", "display": "b" }]));
        let okta = patch(added.clone(), ops(json!([{ "op": "remove", "path": "members[value eq \"u1\"]" }])));
        assert_eq!(okta["members"], json!([{ "value": "u2", "display": "b" }]));
        let entra =
            patch(added.clone(), ops(json!([{ "op": "Remove", "path": "members", "value": [{ "value": "u2" }] }])));
        assert_eq!(entra["members"], json!([{ "value": "u1" }]));
        let all = patch(added, ops(json!([{ "op": "remove", "path": "members" }])));
        assert!(all.get("members").is_none());
        let renamed =
            patch(group, ops(json!([{ "op": "replace", "value": { "id": "x", "displayName": "Platform" } }])));
        assert_eq!(renamed["displayName"], "Platform");
    }

    #[test]
    fn refuses_bad_requests() {
        let err = operations(&json!({ "Operations": [] })).unwrap_err();
        assert_eq!(err.scim_type, Some("invalidSyntax"));
        let err = operations(&ops(json!([{ "op": "move", "path": "a" }]))).unwrap_err();
        assert_eq!(err.scim_type, Some("invalidSyntax"));
        let mut resource = json!({});
        let err = apply(&mut resource, &operations(&ops(json!([{ "op": "remove" }]))).unwrap()).unwrap_err();
        assert_eq!(err.scim_type, Some("noTarget"));
        let err = apply(
            &mut resource,
            &operations(&ops(json!([{ "op": "add", "path": "emails[type eq", "value": 1 }]))).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some("invalidPath"));
    }
}
