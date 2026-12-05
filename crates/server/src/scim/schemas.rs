//! Schema URNs and the discovery documents: `/ServiceProviderConfig`,
//! `/ResourceTypes`, and `/Schemas` (RFC 7643 sections 5 to 7, RFC 7644 section 4).

use serde_json::{Value, json};

pub const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE_USER: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SERVICE_PROVIDER_CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
const RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
const SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

/// Most results a list returns at once.
pub const MAX_RESULTS: usize = 200;

/// The extension schema a path names, when it names a whole extension.
pub fn extension(text: &str) -> Option<&'static str> {
    text.eq_ignore_ascii_case(ENTERPRISE_USER).then_some(ENTERPRISE_USER)
}

/// Whether a URN is a core schema, whose attributes paths may also name
/// without it.
pub fn is_core(urn: &str) -> bool {
    urn.eq_ignore_ascii_case(USER) || urn.eq_ignore_ascii_case(GROUP)
}

pub fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": [SERVICE_PROVIDER_CONFIG],
        "documentationUri": "https://github.com/willothy/carrack/blob/main/docs/scim.md",
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_RESULTS },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "The org's SCIM token, created by an org administrator",
            "primary": true,
        }],
        "meta": { "resourceType": "ServiceProviderConfig", "location": format!("{base}/ServiceProviderConfig") },
    })
}

pub fn resource_types(base: &str) -> Vec<Value> {
    vec![
        json!({
            "schemas": [RESOURCE_TYPE],
            "id": "User",
            "name": "User",
            "endpoint": "/Users",
            "description": "An org member",
            "schema": USER,
            "schemaExtensions": [{ "schema": ENTERPRISE_USER, "required": false }],
            "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/User") },
        }),
        json!({
            "schemas": [RESOURCE_TYPE],
            "id": "Group",
            "name": "Group",
            "endpoint": "/Groups",
            "description": "A team",
            "schema": GROUP,
            "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/Group") },
        }),
    ]
}

/// One attribute definition. `flags` lists what differs from a plain
/// optional, single-valued, case-insensitive, read-write string.
fn attribute(name: &str, kind: &str, flags: &[&str], sub: Vec<Value>) -> Value {
    let has = |flag: &str| flags.contains(&flag);
    let mutability = if has("readOnly") {
        "readOnly"
    } else if has("immutable") {
        "immutable"
    } else if has("writeOnly") {
        "writeOnly"
    } else {
        "readWrite"
    };
    let mut attribute = json!({
        "name": name,
        "type": kind,
        "multiValued": has("multi"),
        "description": name,
        "required": has("required"),
        "caseExact": has("caseExact"),
        "mutability": mutability,
        "returned": if has("never") { "never" } else if has("always") { "always" } else { "default" },
        "uniqueness": if has("server") { "server" } else { "none" },
    });
    if !sub.is_empty() {
        attribute["subAttributes"] = Value::Array(sub);
    }
    if kind == "reference" {
        attribute["referenceTypes"] = if name == "$ref" { json!(["User", "Group"]) } else { json!(["external"]) };
    }
    attribute
}

fn plain(name: &str) -> Value {
    attribute(name, "string", &[], Vec::new())
}

/// The sub-attributes of a multi-valued attribute like `emails`.
fn multi(name: &str) -> Value {
    let sub = vec![plain("value"), plain("display"), plain("type"), attribute("primary", "boolean", &[], Vec::new())];
    attribute(name, "complex", &["multi"], sub)
}

fn schema(id: &str, name: &str, description: &str, attributes: Vec<Value>, base: &str) -> Value {
    json!({
        "schemas": [SCHEMA],
        "id": id,
        "name": name,
        "description": description,
        "attributes": attributes,
        "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{id}") },
    })
}

pub fn schemas(base: &str) -> Vec<Value> {
    let name = attribute(
        "name",
        "complex",
        &[],
        ["formatted", "familyName", "givenName", "middleName", "honorificPrefix", "honorificSuffix"]
            .into_iter()
            .map(plain)
            .collect(),
    );
    let member_ref = |kind: &str| {
        vec![
            attribute("value", "string", &["immutable", "caseExact"], Vec::new()),
            attribute("$ref", "reference", &["immutable"], Vec::new()),
            attribute("display", "string", &["readOnly"], Vec::new()),
            attribute("type", "string", &[if kind == "group" { "readOnly" } else { "immutable" }], Vec::new()),
        ]
    };
    let user = schema(
        USER,
        "User",
        "An org member",
        vec![
            attribute("userName", "string", &["required", "server"], Vec::new()),
            name,
            plain("displayName"),
            plain("nickName"),
            attribute("profileUrl", "reference", &[], Vec::new()),
            plain("title"),
            plain("userType"),
            plain("preferredLanguage"),
            plain("locale"),
            plain("timezone"),
            attribute("active", "boolean", &[], Vec::new()),
            attribute("password", "string", &["writeOnly", "never"], Vec::new()),
            multi("emails"),
            multi("phoneNumbers"),
            multi("ims"),
            multi("photos"),
            attribute(
                "addresses",
                "complex",
                &["multi"],
                ["formatted", "streetAddress", "locality", "region", "postalCode", "country", "type"]
                    .into_iter()
                    .map(plain)
                    .chain([attribute("primary", "boolean", &[], Vec::new())])
                    .collect(),
            ),
            attribute("groups", "complex", &["multi", "readOnly"], member_ref("group")),
            multi("entitlements"),
            multi("roles"),
            multi("x509Certificates"),
        ],
        base,
    );
    let group = schema(
        GROUP,
        "Group",
        "A team",
        vec![
            attribute("displayName", "string", &["required"], Vec::new()),
            attribute("members", "complex", &["multi"], member_ref("member")),
        ],
        base,
    );
    let enterprise = schema(
        ENTERPRISE_USER,
        "EnterpriseUser",
        "Enterprise user",
        vec![
            plain("employeeNumber"),
            plain("costCenter"),
            plain("organization"),
            plain("division"),
            plain("department"),
            attribute(
                "manager",
                "complex",
                &[],
                vec![
                    plain("value"),
                    attribute("$ref", "reference", &[], Vec::new()),
                    attribute("displayName", "string", &["readOnly"], Vec::new()),
                ],
            ),
        ],
        base,
    );
    vec![user, group, enterprise]
}
