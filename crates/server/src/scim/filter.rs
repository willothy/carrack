//! SCIM filters (RFC 7644 section 3.4.2.2): parsing, and evaluation against a
//! resource's JSON. Attribute names compare ignoring case; string values
//! compare ignoring case except `id`, `externalId`, and member ids,
//! which are case-exact.

use std::cmp::Ordering;

use serde_json::{Map, Value};

use super::error::ScimError;

/// An attribute path: an optional schema URN, an attribute, and an optional
/// sub-attribute.
#[derive(Clone, Debug, PartialEq)]
pub struct AttrPath {
    pub urn: Option<String>,
    pub attr: String,
    pub sub: Option<String>,
}

impl AttrPath {
    /// Parses `attr`, `attr.sub`, or either behind a schema URN
    /// (`urn:...:User:department`). A bare URN names the whole extension: its
    /// `attr` is empty.
    pub fn parse(text: &str) -> Option<Self> {
        let valid =
            |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '$');
        let (urn, rest) = if text.len() > 4 && text[..4].eq_ignore_ascii_case("urn:") {
            if let Some(urn) = super::schemas::extension(text) {
                return Some(Self { urn: Some(urn.to_owned()), attr: String::new(), sub: None });
            }
            let (urn, rest) = text.rsplit_once(':')?;
            (Some(urn.to_owned()).filter(|urn| !super::schemas::is_core(urn)), rest)
        } else {
            (None, text)
        };
        let (attr, sub) = match rest.split_once('.') {
            Some((attr, sub)) => (attr, Some(sub)),
            None => (rest, None),
        };
        if !valid(attr) || sub.is_some_and(|s| !valid(s)) {
            return None;
        }
        Some(Self { urn, attr: attr.to_owned(), sub: sub.map(str::to_owned) })
    }

    fn case_exact(&self) -> bool {
        matches!(self.attr.to_ascii_lowercase().as_str(), "id" | "externalid")
            || (self.attr.eq_ignore_ascii_case("members")
                && self.sub.as_deref().is_none_or(|s| s.eq_ignore_ascii_case("value")))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
    Present(AttrPath),
    Compare(AttrPath, Op, Value),
    /// `emails[type eq "work"]`: some element of a multi-valued attribute matches.
    Elements(AttrPath, Box<Filter>),
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Open,
    Close,
    OpenBracket,
    CloseBracket,
    Word(String),
    Literal(Value),
}

fn tokenize(text: &str) -> Result<Vec<Token>, ScimError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\n' | '\r' => i += 1,
            '(' => (tokens.push(Token::Open), i += 1).1,
            ')' => (tokens.push(Token::Close), i += 1).1,
            '[' => (tokens.push(Token::OpenBracket), i += 1).1,
            ']' => (tokens.push(Token::CloseBracket), i += 1).1,
            '"' => {
                let start = i;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                if i >= chars.len() {
                    return Err(ScimError::invalid_filter("an unterminated string"));
                }
                let literal: String = chars[start..=i].iter().collect();
                let value: String = serde_json::from_str(&literal)
                    .map_err(|_| ScimError::invalid_filter(format!("a malformed string {literal}")))?;
                tokens.push(Token::Literal(Value::String(value)));
                i += 1;
            }
            _ => {
                let start = i;
                while i < chars.len() && !matches!(chars[i], ' ' | '\t' | '\n' | '\r' | '(' | ')' | '[' | ']' | '"') {
                    i += 1;
                }
                tokens.push(Token::Word(chars[start..i].iter().collect()));
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    fn keyword(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
    }

    fn or(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.and()?;
        while self.keyword("or") {
            self.at += 1;
            left = Filter::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.unary()?;
        while self.keyword("and") {
            self.at += 1;
            left = Filter::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Filter, ScimError> {
        if self.keyword("not") {
            self.at += 1;
            return Ok(Filter::Not(Box::new(self.group()?)));
        }
        if self.peek() == Some(&Token::Open) {
            return self.group();
        }
        self.comparison()
    }

    fn group(&mut self) -> Result<Filter, ScimError> {
        if self.next() != Some(Token::Open) {
            return Err(ScimError::invalid_filter("expected ("));
        }
        let inner = self.or()?;
        if self.next() != Some(Token::Close) {
            return Err(ScimError::invalid_filter("expected )"));
        }
        Ok(inner)
    }

    fn comparison(&mut self) -> Result<Filter, ScimError> {
        let Some(Token::Word(path)) = self.next() else {
            return Err(ScimError::invalid_filter("expected an attribute"));
        };
        let path =
            AttrPath::parse(&path).ok_or_else(|| ScimError::invalid_filter(format!("bad attribute {path:?}")))?;
        if self.peek() == Some(&Token::OpenBracket) {
            self.at += 1;
            let inner = self.or()?;
            if self.next() != Some(Token::CloseBracket) {
                return Err(ScimError::invalid_filter("expected ]"));
            }
            return Ok(Filter::Elements(path, Box::new(inner)));
        }
        let Some(Token::Word(op)) = self.next() else {
            return Err(ScimError::invalid_filter("expected an operator"));
        };
        let op = match op.to_ascii_lowercase().as_str() {
            "pr" => return Ok(Filter::Present(path)),
            "eq" => Op::Eq,
            "ne" => Op::Ne,
            "co" => Op::Co,
            "sw" => Op::Sw,
            "ew" => Op::Ew,
            "gt" => Op::Gt,
            "ge" => Op::Ge,
            "lt" => Op::Lt,
            "le" => Op::Le,
            other => return Err(ScimError::invalid_filter(format!("unknown operator {other:?}"))),
        };
        let value = match self.next() {
            Some(Token::Literal(value)) => value,
            Some(Token::Word(word)) => match word.to_ascii_lowercase().as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                _ => serde_json::from_str::<serde_json::Number>(&word)
                    .map(Value::Number)
                    .map_err(|_| ScimError::invalid_filter(format!("bad value {word:?}; quote strings")))?,
            },
            _ => return Err(ScimError::invalid_filter("expected a value")),
        };
        Ok(Filter::Compare(path, op, value))
    }
}

impl Filter {
    pub fn parse(text: &str) -> Result<Self, ScimError> {
        let mut parser = Parser { tokens: tokenize(text)?, at: 0 };
        let filter = parser.or()?;
        if parser.at != parser.tokens.len() {
            return Err(ScimError::invalid_filter("unexpected text after the filter"));
        }
        Ok(filter)
    }

    /// The value of a top-level `<attr> eq "<value>"` filter, for a store lookup.
    pub fn equality(&self, attr: &str) -> Option<&str> {
        match self {
            Self::Compare(path, Op::Eq, Value::String(value))
                if path.urn.is_none() && path.sub.is_none() && path.attr.eq_ignore_ascii_case(attr) =>
            {
                Some(value)
            }
            _ => None,
        }
    }

    pub fn matches(&self, resource: &Value) -> bool {
        match self {
            Self::And(a, b) => a.matches(resource) && b.matches(resource),
            Self::Or(a, b) => a.matches(resource) || b.matches(resource),
            Self::Not(inner) => !inner.matches(resource),
            Self::Present(path) => values(resource, path)
                .iter()
                .any(|v| !v.is_null() && v.as_str() != Some("") && v.as_array().is_none_or(|a| !a.is_empty())),
            Self::Compare(path, Op::Ne, expected) => {
                !values(resource, path).iter().any(|v| compare(v, Op::Eq, expected, path.case_exact()))
            }
            Self::Compare(path, op, expected) => {
                values(resource, path).iter().any(|v| compare(v, *op, expected, path.case_exact()))
            }
            Self::Elements(path, inner) => attribute(resource, path)
                .and_then(Value::as_array)
                .is_some_and(|items| items.iter().any(|item| inner.matches(item))),
        }
    }

    /// The `name eq value` pairs that every match must have, to fill in an
    /// element a PATCH creates (`emails[type eq "work"].value` on a user with none).
    pub fn required_values(&self) -> Map<String, Value> {
        let mut out = Map::new();
        match self {
            Self::Compare(path, Op::Eq, value) if path.urn.is_none() && path.sub.is_none() => {
                out.insert(path.attr.clone(), value.clone());
            }
            Self::And(a, b) => {
                out.extend(a.required_values());
                out.extend(b.required_values());
            }
            _ => {}
        }
        out
    }
}

/// The key in `object` that names `name`, ignoring case.
pub fn key(object: &Map<String, Value>, name: &str) -> Option<String> {
    object.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()
}

fn get<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    key(object, name).and_then(|k| object.get(&k))
}

/// The attribute a path names, before its sub-attribute.
fn attribute<'a>(resource: &'a Value, path: &AttrPath) -> Option<&'a Value> {
    let object = resource.as_object()?;
    let object = match &path.urn {
        Some(urn) => get(object, urn)?.as_object()?,
        None => object,
    };
    if path.attr.is_empty() {
        return None;
    }
    get(object, &path.attr)
}

/// Every value a path reaches: one per element of a multi-valued attribute
/// (their `value` without a sub-attribute).
fn values<'a>(resource: &'a Value, path: &AttrPath) -> Vec<&'a Value> {
    let Some(found) = attribute(resource, path) else { return Vec::new() };
    let pick = |item: &'a Value| -> Option<&'a Value> {
        match (&path.sub, item) {
            (Some(sub), Value::Object(object)) => get(object, sub),
            (Some(_), _) => None,
            (None, Value::Object(object)) => get(object, "value"),
            (None, other) => Some(other),
        }
    };
    match found {
        Value::Array(items) => items.iter().filter_map(pick).collect(),
        Value::Object(object) => match &path.sub {
            Some(sub) => get(object, sub).into_iter().collect(),
            None => vec![found],
        },
        other => vec![other],
    }
}

fn compare(actual: &Value, op: Op, expected: &Value, case_exact: bool) -> bool {
    match (actual, expected) {
        (Value::String(a), Value::String(e)) => {
            let (a, e) = if case_exact { (a.clone(), e.clone()) } else { (a.to_lowercase(), e.to_lowercase()) };
            match op {
                Op::Eq => a == e,
                Op::Ne => a != e,
                Op::Co => a.contains(&e),
                Op::Sw => a.starts_with(&e),
                Op::Ew => a.ends_with(&e),
                Op::Gt => a > e,
                Op::Ge => a >= e,
                Op::Lt => a < e,
                Op::Le => a <= e,
            }
        }
        (Value::Number(a), Value::Number(e)) => {
            let ordering = a.as_f64().zip(e.as_f64()).and_then(|(a, e)| a.partial_cmp(&e));
            match (op, ordering) {
                (Op::Eq, Some(o)) => o == Ordering::Equal,
                (Op::Ne, Some(o)) => o != Ordering::Equal,
                (Op::Gt, Some(o)) => o == Ordering::Greater,
                (Op::Ge, Some(o)) => o != Ordering::Less,
                (Op::Lt, Some(o)) => o == Ordering::Less,
                (Op::Le, Some(o)) => o != Ordering::Greater,
                _ => false,
            }
        }
        (Value::Bool(a), Value::Bool(e)) => match op {
            Op::Eq => a == e,
            Op::Ne => a != e,
            _ => false,
        },
        (Value::Bool(a), Value::String(e)) if matches!(op, Op::Eq | Op::Ne) => {
            let equal = e.eq_ignore_ascii_case(if *a { "true" } else { "false" });
            equal == (op == Op::Eq)
        }
        (actual, Value::Null) => match op {
            Op::Eq => actual.is_null(),
            Op::Ne => !actual.is_null(),
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn user() -> Value {
        json!({
            "id": "01ABC",
            "userName": "Ada@Example.com",
            "externalId": "Ext-1",
            "active": true,
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "type": "work", "value": "ada@example.com", "primary": true }, { "type": "home", "value": "ada@home.org" }],
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { "department": "R&D", "manager": { "value": "01M" } }
        })
    }

    fn check(filter: &str) -> bool {
        Filter::parse(filter).unwrap().matches(&user())
    }

    #[test]
    fn evaluates_the_operators() {
        for (filter, expected) in [
            (r#"userName eq "ada@example.com""#, true),
            (r#"USERNAME Eq "ADA@EXAMPLE.COM""#, true),
            (r#"externalId eq "ext-1""#, false),
            (r#"externalId eq "Ext-1""#, true),
            (r#"id eq "01abc""#, false),
            (r#"name.givenName sw "ad""#, true),
            (r#"name.familyName co "love""#, true),
            (r#"userName ew ".com""#, true),
            (r#"userName ne "x""#, true),
            ("active eq true", true),
            ("active eq false", false),
            ("title pr", false),
            ("name pr", true),
            (r#"emails co "home.org""#, true),
            (r#"emails.value eq "ada@home.org""#, true),
            (r#"emails[type eq "work" and value co "example"]"#, true),
            (r#"emails[type eq "work" and value co "home"]"#, false),
            (r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "r&d""#, true),
            (r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value eq "01M""#, true),
            (r#"userName eq "x" or (active eq true and not (title pr))"#, true),
            (r#"not (userName eq "ada@example.com")"#, false),
        ] {
            assert_eq!(check(filter), expected, "{filter}");
        }
    }

    #[test]
    fn finds_store_lookups() {
        let filter = Filter::parse(r#"userName eq "ada\"@x""#).unwrap();
        assert_eq!(filter.equality("username"), Some("ada\"@x"));
        assert_eq!(Filter::parse(r#"userName sw "a""#).unwrap().equality("userName"), None);
        let required = Filter::parse(r#"type eq "work" and primary eq true"#).unwrap().required_values();
        assert_eq!(Value::Object(required), json!({ "type": "work", "primary": true }));
    }

    #[test]
    fn refuses_malformed_filters() {
        for filter in [
            "",
            "userName",
            r#"userName eq"#,
            r#"userName xx "a""#,
            r#"userName eq "a"#,
            r#"(userName eq "a""#,
            "userName eq a",
            r#"a eq "b" c"#,
        ] {
            let err = Filter::parse(filter).unwrap_err();
            assert_eq!(err.scim_type, Some("invalidFilter"), "{filter}");
        }
    }
}
