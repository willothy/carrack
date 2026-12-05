//! Parsing hostile XML and reading it strictly.

use roxmltree::{Document, Node, NodeType, ParsingOptions};

use crate::{Result, SamlError};

/// Elements nested deeper than this are refused; SAML needs about ten.
pub(crate) const MAX_DEPTH: usize = 64;

/// The most namespace declarations a document may hold. roxmltree 0.21
/// resolves each declaring element's namespaces in time quadratic in those in
/// scope, so a few thousand declarations cost minutes of CPU. IdPs write a
/// few dozen, or two per AttributeValue (Okta).
const MAX_NAMESPACE_DECLARATIONS: usize = 1024;

/// The most attributes a document may hold, namespace declarations included;
/// roxmltree checks each element's attributes for duplicates pairwise.
const MAX_ATTRIBUTES: usize = 8192;

/// The most attributes one element may carry.
const MAX_ELEMENT_ATTRIBUTES: usize = 256;

/// Parses with DTDs refused (roxmltree's default, stated here so it stays
/// so): no entity declarations, so neither external entities nor expansion
/// bombs. `nodes` bounds the document's size in nodes. A linear scan first
/// bounds what the parser's cost grows with ([`prescan`]).
pub(crate) fn parse(text: &str, nodes: u32) -> Result<Document<'_>> {
    prescan(text)?;
    let options = ParsingOptions { allow_dtd: false, nodes_limit: nodes, ..ParsingOptions::default() };
    let doc = Document::parse_with_options(text, options).map_err(|e| SamlError::malformed(e.to_string()))?;
    if doc.root_element().descendants().any(|n| depth(n) > MAX_DEPTH) {
        return Err(SamlError::malformed(format!("elements are nested more than {MAX_DEPTH} deep")));
    }
    Ok(doc)
}

fn depth(node: Node) -> usize {
    node.ancestors().count()
}

/// One pass over the markup, before any parser sees it, refusing what would
/// make parsing expensive or ambiguous: nesting deeper than [`MAX_DEPTH`],
/// more than [`MAX_NAMESPACE_DECLARATIONS`] namespace declarations or
/// [`MAX_ATTRIBUTES`] attributes, and a start tag naming an attribute twice.
/// roxmltree refuses repeated attributes itself but accepts a repeated
/// namespace declaration (`<X xmlns="a" xmlns="b">`), which is not
/// well-formed and leaves canonicalization and the parser disagreeing on the
/// element's namespace. Anything the scan cannot follow is left to the
/// parser, which refuses it.
fn prescan(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let (mut depth, mut declarations, mut attributes) = (0usize, 0usize, 0usize);
    let mut i = 0;
    while let Some(offset) = memchr(b'<', &bytes[i..]) {
        i += offset + 1;
        match bytes.get(i) {
            Some(b'/') => {
                depth = depth.saturating_sub(1);
                continue;
            }
            Some(b'?') => {
                i = skip_past(bytes, i, b"?>");
                continue;
            }
            Some(b'!') => {
                let end: &[u8] = if bytes[i..].starts_with(b"!--") {
                    b"-->"
                } else if bytes[i..].starts_with(b"![CDATA[") {
                    b"]]>"
                } else {
                    b">"
                };
                i = skip_past(bytes, i, end);
                continue;
            }
            _ => {}
        }
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(SamlError::malformed(format!("elements are nested more than {MAX_DEPTH} deep")));
        }
        let mut names: Vec<&[u8]> = Vec::new();
        i += name_len(&bytes[i..]);
        loop {
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            match bytes.get(i) {
                None => return Ok(()),
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(b'/') => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let len = name_len(&bytes[i..]);
            if len == 0 {
                return Ok(());
            }
            let name = &bytes[i..i + len];
            if names.contains(&name) {
                return Err(SamlError::malformed(format!(
                    "an element names the attribute {} twice",
                    String::from_utf8_lossy(name)
                )));
            }
            names.push(name);
            attributes += 1;
            if name == b"xmlns" || name.starts_with(b"xmlns:") {
                declarations += 1;
            }
            if names.len() > MAX_ELEMENT_ATTRIBUTES || attributes > MAX_ATTRIBUTES {
                return Err(SamlError::malformed("the document has too many attributes"));
            }
            if declarations > MAX_NAMESPACE_DECLARATIONS {
                return Err(SamlError::malformed("the document declares too many namespaces"));
            }
            i += len;
            while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace() || *b == b'=') {
                i += 1;
            }
            match bytes.get(i) {
                Some(&quote @ (b'"' | b'\'')) => match memchr(quote, &bytes[i + 1..]) {
                    Some(close) => i += close + 2,
                    None => return Ok(()),
                },
                _ => return Ok(()),
            }
        }
    }
    Ok(())
}

/// The length of the XML name at the start of `bytes` (ASCII name
/// characters, plus any non-ASCII byte).
fn name_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.') || **b >= 0x80)
        .count()
}

/// The index just past the first `end` at or after `from`, or the end.
fn skip_past(bytes: &[u8], from: usize, end: &[u8]) -> usize {
    bytes[from..].windows(end.len()).position(|w| w == end).map_or(bytes.len(), |at| from + at + end.len())
}

fn memchr(needle: u8, haystack: &[u8]) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

pub(crate) fn is(node: Node, ns: &str, name: &str) -> bool {
    node.is_element() && node.tag_name().namespace() == Some(ns) && node.tag_name().name() == name
}

/// The element children named `{ns}name`.
pub(crate) fn children<'a, 'i>(node: Node<'a, 'i>, ns: &'a str, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |child| is(*child, ns, name))
}

/// The only element child named `{ns}name`; none or several are refused.
pub(crate) fn one<'a, 'i>(node: Node<'a, 'i>, ns: &'a str, name: &'a str) -> Result<Node<'a, 'i>> {
    optional(node, ns, name)?
        .ok_or_else(|| SamlError::malformed(format!("<{}> has no <{name}>", node.tag_name().name())))
}

/// The element child named `{ns}name`, if any; several are refused.
pub(crate) fn optional<'a, 'i>(node: Node<'a, 'i>, ns: &'a str, name: &'a str) -> Result<Option<Node<'a, 'i>>> {
    let mut found = children(node, ns, name);
    let first = found.next();
    if found.next().is_some() {
        return Err(SamlError::malformed(format!("<{}> has more than one <{name}>", node.tag_name().name())));
    }
    Ok(first)
}

/// An element's text, trimmed. Anything but text inside (an element, a
/// comment, a processing instruction) is refused, so the value is never
/// one fragment of text split by unsigned content.
pub(crate) fn text(node: Node) -> Result<String> {
    let mut value = String::new();
    for child in node.children() {
        match child.node_type() {
            NodeType::Text => value.push_str(child.text().unwrap_or_default()),
            _ => return Err(SamlError::malformed(format!("<{}> must hold only text", node.tag_name().name()))),
        }
    }
    Ok(value.trim().to_owned())
}

/// An attribute that must be present.
pub(crate) fn attribute<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .ok_or_else(|| SamlError::malformed(format!("<{}> has no {name} attribute", node.tag_name().name())))
}

/// Escapes text for an attribute value or element content we write.
pub(crate) fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}
