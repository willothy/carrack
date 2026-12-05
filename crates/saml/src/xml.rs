//! Parsing hostile XML and reading it strictly.

use roxmltree::{Document, Node, NodeType, ParsingOptions};

use crate::{Result, SamlError};

/// Elements nested deeper than this are refused; SAML needs about ten.
pub(crate) const MAX_DEPTH: usize = 64;

/// Parses with DTDs refused (roxmltree's default, stated here so it stays
/// so): no entity declarations, so neither external entities nor expansion
/// bombs. `nodes` bounds the document's size in nodes.
pub(crate) fn parse(text: &str, nodes: u32) -> Result<Document<'_>> {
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
