//! Verifying a Response posted to the Assertion Consumer Service.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Duration, Utc};
use roxmltree::{Node, NodeType};

use crate::{
    ASSERTION_NS, CLOCK_SKEW, Certificate, MAX_RESPONSE_BYTES, PROTOCOL_NS, Result, SamlError,
    dsig::{signature_of, verify},
    xml::{attribute, children, is, one, optional, parse, text},
};

const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

/// How old an assertion may be, by its `IssueInstant`.
const MAX_AGE: Duration = Duration::minutes(10);

/// The most nodes a response may have.
const MAX_NODES: u32 = 20_000;

/// What the response must match.
#[derive(Clone, Debug)]
pub struct Expected<'a> {
    /// This SP's entity id: the required `Audience`.
    pub sp_entity_id: &'a str,
    /// Where the response was posted: the required `Recipient` and
    /// `Destination`.
    pub acs_url: &'a str,
    /// The IdP's entity id: the required `Issuer`.
    pub idp_entity_id: &'a str,
    /// The only keys that may have signed it.
    pub certificates: &'a [Certificate],
    /// The `ID` of the AuthnRequest this answers. `None` accepts only an
    /// unsolicited (IdP-initiated) response, which answers no request.
    pub request_id: Option<&'a str>,
    pub now: DateTime<Utc>,
}

/// A SAML attribute and its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub friendly_name: Option<String>,
    pub values: Vec<String>,
}

/// What a verified assertion says.
#[derive(Clone, Debug)]
pub struct Assertion {
    /// The assertion's `ID`; record it until `replay_until` and refuse it
    /// if seen again.
    pub id: String,
    pub issuer: String,
    /// The subject's `NameID`: who the user is at this IdP.
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub attributes: Vec<Attribute>,
    /// When this assertion stops being accepted.
    pub replay_until: DateTime<Utc>,
}

/// Attribute names IdPs commonly use for the email, tried in order when no
/// attribute is configured, before the NameID.
const EMAIL_ATTRIBUTES: [&str; 5] = [
    "email",
    "mail",
    "emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

/// Likewise for the display name.
const NAME_ATTRIBUTES: [&str; 4] = [
    "name",
    "displayName",
    "urn:oid:2.16.840.1.113730.3.1.241",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
];

impl Assertion {
    /// The first non-empty value of the first of `names` present.
    fn first(&self, names: &[&str]) -> Option<String> {
        names
            .iter()
            .filter_map(|name| self.attribute(name))
            .flat_map(|values| values.first())
            .map(|value| value.trim().to_owned())
            .find(|value| !value.is_empty())
    }

    /// The user's email, lowercased: the `attribute` given, else a common
    /// email attribute, else the NameID. `None` when that is not an email
    /// address.
    pub fn email(&self, attribute: Option<&str>) -> Option<String> {
        let email = match attribute {
            Some(attribute) => self.first(&[attribute]),
            None => self.first(&EMAIL_ATTRIBUTES).or_else(|| Some(self.name_id.clone())),
        }?;
        let valid = email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.contains('@')
                && !email.contains(|c: char| c.is_whitespace() || c.is_control())
        });
        valid.then(|| email.to_ascii_lowercase())
    }

    /// The display name: the `attribute` given, else a common name attribute.
    pub fn display_name(&self, attribute: Option<&str>) -> Option<String> {
        match attribute {
            Some(attribute) => self.first(&[attribute]),
            None => self.first(&NAME_ATTRIBUTES),
        }
    }

    /// The values of the attribute whose `Name` or `FriendlyName` is `name`.
    pub fn attribute(&self, name: &str) -> Option<&[String]> {
        self.attributes
            .iter()
            .find(|a| a.name == name)
            .or_else(|| self.attributes.iter().find(|a| a.friendly_name.as_deref() == Some(name)))
            .map(|a| a.values.as_slice())
    }
}

/// Decodes the `SAMLResponse` form value of the HTTP-POST binding.
pub fn decode_response(value: &str) -> Result<String> {
    if value.len() > MAX_RESPONSE_BYTES {
        return Err(SamlError::malformed(format!("the response is larger than {MAX_RESPONSE_BYTES} bytes")));
    }
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = B64.decode(compact).map_err(|_| SamlError::malformed("SAMLResponse is not base64"))?;
    String::from_utf8(bytes).map_err(|_| SamlError::malformed("the response is not UTF-8"))
}

fn instant(node: Node, name: &str) -> Result<Option<DateTime<Utc>>> {
    node.attribute(name)
        .map(|value| {
            DateTime::parse_from_rfc3339(value.trim())
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| SamlError::malformed(format!("{name} is not a dateTime")))
        })
        .transpose()
}

/// Verifies a decoded Response and returns its assertion. See the crate
/// documentation for the rules.
pub fn verify_response(xml: &str, expected: &Expected) -> Result<Assertion> {
    let doc = parse(xml, MAX_NODES)?;
    let response = doc.root_element();
    if !is(response, PROTOCOL_NS, "Response") {
        return Err(SamlError::malformed("the document is not a SAML Response"));
    }
    let mut ids = std::collections::HashSet::new();
    for node in response.descendants() {
        match node.node_type() {
            NodeType::Comment | NodeType::PI => {
                return Err(SamlError::malformed("comments and processing instructions are not accepted"));
            }
            NodeType::Element => {
                if let Some(id) = node.attribute("ID")
                    && !ids.insert(id)
                {
                    return Err(SamlError::malformed("two elements share an ID"));
                }
                if node != response && is(node, PROTOCOL_NS, "Response") {
                    return Err(SamlError::malformed("a Response may not contain another"));
                }
                if is(node, ASSERTION_NS, "EncryptedAssertion") {
                    return Err(SamlError::malformed("encrypted assertions are not supported"));
                }
            }
            _ => {}
        }
    }
    let assertions = response.descendants().filter(|n| is(*n, ASSERTION_NS, "Assertion")).count();
    if assertions != 1 {
        return Err(SamlError::malformed(format!("expected exactly one Assertion, found {assertions}")));
    }
    // The single assertion must sit directly in the response.
    let assertion = one(response, ASSERTION_NS, "Assertion")?;

    let response_signature = signature_of(response)?;
    let assertion_signature = signature_of(assertion)?;
    if response_signature.is_none() && assertion_signature.is_none() {
        return Err(SamlError::signature("neither the response nor the assertion is signed"));
    }
    if let Some(signature) = response_signature {
        verify(response, signature, expected.certificates)?;
    }
    // Every value below is read from `assertion`, the node whose signature
    // (or whose enclosing response's signature) was just verified.
    if let Some(signature) = assertion_signature {
        verify(assertion, signature, expected.certificates)?;
    }

    check_response(response, response_signature.is_some(), expected)?;
    check_assertion(assertion, expected)
}

fn check_response(response: Node, signed: bool, expected: &Expected) -> Result<()> {
    if response.attribute("Version") != Some("2.0") {
        return Err(SamlError::malformed("the response is not SAML 2.0"));
    }
    match response.attribute("Destination") {
        Some(destination) if destination != expected.acs_url => {
            return Err(SamlError::refused("the response is addressed to another Destination"));
        }
        None if signed => return Err(SamlError::refused("the signed response has no Destination")),
        _ => {}
    }
    if let Some(issuer) = optional(response, ASSERTION_NS, "Issuer")?
        && text(issuer)? != expected.idp_entity_id
    {
        return Err(SamlError::refused("the response comes from another issuer"));
    }
    match (response.attribute("InResponseTo"), expected.request_id) {
        (Some(got), Some(want)) if got != want => {
            return Err(SamlError::refused("the response answers a different request"));
        }
        (Some(_), None) => return Err(SamlError::refused("the response answers a request this sign-in did not send")),
        _ => {}
    }
    let status = one(response, PROTOCOL_NS, "Status")?;
    let code = one(status, PROTOCOL_NS, "StatusCode")?;
    let value = attribute(code, "Value")?;
    if value != SUCCESS {
        let detail =
            optional(code, PROTOCOL_NS, "StatusCode")?.and_then(|inner| inner.attribute("Value")).unwrap_or(value);
        let detail = detail.rsplit(':').next().unwrap_or(detail);
        let detail: String = detail.chars().filter(|c| c.is_ascii_alphanumeric()).take(64).collect();
        return Err(SamlError::Status(detail));
    }
    Ok(())
}

fn check_assertion(assertion: Node, expected: &Expected) -> Result<Assertion> {
    let now = expected.now;
    if assertion.attribute("Version") != Some("2.0") {
        return Err(SamlError::malformed("the assertion is not SAML 2.0"));
    }
    let id = attribute(assertion, "ID")?.to_owned();
    let issuer_node = one(assertion, ASSERTION_NS, "Issuer")?;
    if issuer_node.attribute("Format").is_some_and(|format| format != ENTITY) {
        return Err(SamlError::refused("the assertion's issuer is not an entity"));
    }
    let issuer = text(issuer_node)?;
    if issuer != expected.idp_entity_id {
        return Err(SamlError::refused("the assertion comes from another issuer"));
    }
    let issued =
        instant(assertion, "IssueInstant")?.ok_or_else(|| SamlError::malformed("the assertion has no IssueInstant"))?;
    if issued > now + CLOCK_SKEW {
        return Err(SamlError::refused("the assertion was issued in the future"));
    }
    if issued + MAX_AGE + CLOCK_SKEW <= now {
        return Err(SamlError::refused("the assertion is too old"));
    }
    let mut replay_until = issued + MAX_AGE + CLOCK_SKEW;

    let subject = one(assertion, ASSERTION_NS, "Subject")?;
    if optional(subject, ASSERTION_NS, "EncryptedID")?.is_some() {
        return Err(SamlError::malformed("encrypted subjects are not supported"));
    }
    let name_id_node = one(subject, ASSERTION_NS, "NameID")?;
    let name_id = text(name_id_node)?;
    if name_id.is_empty() {
        return Err(SamlError::malformed("the NameID is empty"));
    }
    let name_id_format = name_id_node.attribute("Format").map(str::to_owned);
    if name_id_format.as_deref() == Some(TRANSIENT) {
        return Err(SamlError::refused(
            "the NameID is transient, so it names nobody across sign-ins; use a persistent, email, or username NameID",
        ));
    }

    let mut confirmed = None;
    let mut reasons = Vec::new();
    for confirmation in children(subject, ASSERTION_NS, "SubjectConfirmation") {
        match confirm(confirmation, expected) {
            Ok(until) => {
                confirmed = Some(until);
                break;
            }
            Err(reason) => reasons.push(reason),
        }
    }
    let until = confirmed.ok_or_else(|| match reasons.into_iter().next() {
        Some(reason) => SamlError::refused(reason),
        None => SamlError::refused("the subject has no bearer confirmation"),
    })?;
    replay_until = replay_until.min(until + CLOCK_SKEW);

    let conditions = one(assertion, ASSERTION_NS, "Conditions")?;
    if let Some(not_before) = instant(conditions, "NotBefore")?
        && now + CLOCK_SKEW < not_before
    {
        return Err(SamlError::refused("the assertion is not valid yet"));
    }
    if let Some(not_on_or_after) = instant(conditions, "NotOnOrAfter")? {
        if now >= not_on_or_after + CLOCK_SKEW {
            return Err(SamlError::refused("the assertion has expired"));
        }
        replay_until = replay_until.min(not_on_or_after + CLOCK_SKEW);
    }
    let restrictions: Vec<Node> = children(conditions, ASSERTION_NS, "AudienceRestriction").collect();
    if restrictions.is_empty() {
        return Err(SamlError::refused("the assertion has no audience restriction"));
    }
    for restriction in restrictions {
        let mut audiences = children(restriction, ASSERTION_NS, "Audience");
        if !audiences.try_fold(false, |found, a| Ok::<_, SamlError>(found || text(a)? == expected.sp_entity_id))? {
            return Err(SamlError::refused("the assertion is for another audience"));
        }
    }

    let mut statements = children(assertion, ASSERTION_NS, "AuthnStatement").peekable();
    if statements.peek().is_none() {
        return Err(SamlError::refused("the assertion has no authentication statement"));
    }
    for statement in statements {
        if let Some(session_end) = instant(statement, "SessionNotOnOrAfter")?
            && now >= session_end + CLOCK_SKEW
        {
            return Err(SamlError::refused("the IdP session has ended"));
        }
    }

    let mut attributes = Vec::new();
    for statement in children(assertion, ASSERTION_NS, "AttributeStatement") {
        for node in children(statement, ASSERTION_NS, "Attribute") {
            let mut values = Vec::new();
            for value in children(node, ASSERTION_NS, "AttributeValue") {
                if value.has_children() {
                    values.push(text(value)?);
                }
            }
            attributes.push(Attribute {
                name: attribute(node, "Name")?.to_owned(),
                friendly_name: node.attribute("FriendlyName").map(str::to_owned),
                values,
            });
        }
    }

    Ok(Assertion { id, issuer, name_id, name_id_format, attributes, replay_until })
}

/// Checks one SubjectConfirmation; returns its `NotOnOrAfter`, or why it
/// does not confirm the subject.
fn confirm(confirmation: Node, expected: &Expected) -> std::result::Result<DateTime<Utc>, String> {
    if confirmation.attribute("Method") != Some(BEARER) {
        return Err("the subject has no bearer confirmation".into());
    }
    let data = optional(confirmation, ASSERTION_NS, "SubjectConfirmationData")
        .map_err(|e| e.to_string())?
        .ok_or("the bearer confirmation has no SubjectConfirmationData")?;
    if data.attribute("Recipient") != Some(expected.acs_url) {
        return Err("the assertion is for another Recipient".into());
    }
    match (data.attribute("InResponseTo"), expected.request_id) {
        (Some(got), Some(want)) if got == want => {}
        (None, None) => {}
        (None, Some(_)) => return Err("the assertion does not say which request it answers".into()),
        (Some(_), None) => return Err("the assertion answers a request this sign-in did not send".into()),
        (Some(_), Some(_)) => return Err("the assertion answers a different request".into()),
    }
    let now = expected.now;
    if let Some(not_before) = instant(data, "NotBefore").map_err(|e| e.to_string())?
        && now + CLOCK_SKEW < not_before
    {
        return Err("the assertion is not valid yet".into());
    }
    let until = instant(data, "NotOnOrAfter")
        .map_err(|e| e.to_string())?
        .ok_or("the bearer confirmation has no NotOnOrAfter")?;
    if now >= until + CLOCK_SKEW {
        return Err("the assertion has expired".into());
    }
    Ok(until)
}
