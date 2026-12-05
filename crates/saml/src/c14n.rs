//! Exclusive XML Canonicalization 1.0, without comments
//! (<https://www.w3.org/TR/xml-exc-c14n/>), of one element's subtree: the
//! octets a reference digest and `SignedInfo` signature are computed over.
//!
//! Qualified names are read from the source text, since the parsed tree
//! keeps namespaces but not the prefixes written.

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Node, NodeType};

use crate::{Result, SamlError, xml::MAX_DEPTH};

/// Canonicalizes `apex` and its descendants, leaving out `exclude` and its
/// subtree (the enveloped signature). `inclusive` is the InclusiveNamespaces
/// PrefixList, whose prefixes are rendered as in inclusive canonicalization
/// (`#default` for the default namespace).
pub(crate) fn canonicalize(apex: Node, exclude: Option<Node>, inclusive: &[String]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    element(apex, exclude, inclusive, &BTreeMap::new(), &mut out, 0)?;
    Ok(out)
}

/// The qualified name written at `range`: the start tag's name.
fn written_name(input: &str, start: usize) -> &str {
    let tag = &input[start..];
    let tag = tag.strip_prefix('<').unwrap_or(tag);
    let end = tag.find(|c: char| c.is_whitespace() || c == '/' || c == '>').unwrap_or(tag.len());
    &tag[..end]
}

fn prefix(qname: &str) -> &str {
    qname.split_once(':').map_or("", |(prefix, _)| prefix)
}

fn element(
    node: Node,
    exclude: Option<Node>,
    inclusive: &[String],
    rendered: &BTreeMap<String, String>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(SamlError::malformed("elements are nested too deep"));
    }
    let input = node.document().input_text();
    let name = written_name(input, node.range().start);
    let in_scope: BTreeMap<&str, &str> = node.namespaces().map(|ns| (ns.name().unwrap_or(""), ns.uri())).collect();

    let mut utilized = BTreeSet::from([prefix(name)]);
    let mut attributes = Vec::new();
    for attribute in node.attributes() {
        let qname = &input[attribute.range_qname()];
        let attribute_prefix = prefix(qname);
        if !attribute_prefix.is_empty() && attribute_prefix != "xml" {
            utilized.insert(attribute_prefix);
        }
        attributes.push((attribute.namespace().unwrap_or(""), attribute.name(), qname, attribute.value()));
    }
    for listed in inclusive {
        let listed = if listed == "#default" { "" } else { listed.as_str() };
        if listed.is_empty() || in_scope.contains_key(listed) {
            utilized.insert(listed);
        }
    }

    let mut scope = rendered.clone();
    out.push(b'<');
    out.extend_from_slice(name.as_bytes());
    for prefix in utilized {
        if prefix == "xml" {
            continue;
        }
        let uri = in_scope.get(prefix).copied().unwrap_or("");
        if rendered.get(prefix).map_or("", String::as_str) == uri {
            continue;
        }
        if prefix.is_empty() {
            out.extend_from_slice(b" xmlns=\"");
        } else {
            out.extend_from_slice(b" xmlns:");
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(b"=\"");
        }
        escape_attribute(uri, out);
        out.push(b'"');
        scope.insert(prefix.to_owned(), uri.to_owned());
    }
    attributes.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    for (_, _, qname, value) in attributes {
        out.push(b' ');
        out.extend_from_slice(qname.as_bytes());
        out.extend_from_slice(b"=\"");
        escape_attribute(value, out);
        out.push(b'"');
    }
    out.push(b'>');

    for child in node.children() {
        match child.node_type() {
            NodeType::Element if Some(child) != exclude => {
                element(child, exclude, inclusive, &scope, out, depth + 1)?;
            }
            NodeType::Text => escape_text(child.text().unwrap_or_default(), out),
            NodeType::PI => {
                let pi = child.pi().expect("a PI node holds a PI");
                out.extend_from_slice(b"<?");
                out.extend_from_slice(pi.target.as_bytes());
                if let Some(value) = pi.value.filter(|v| !v.is_empty()) {
                    out.push(b' ');
                    out.extend_from_slice(value.as_bytes());
                }
                out.extend_from_slice(b"?>");
            }
            _ => {}
        }
    }

    out.extend_from_slice(b"</");
    out.extend_from_slice(name.as_bytes());
    out.push(b'>');
    Ok(())
}

fn escape_attribute(value: &str, out: &mut Vec<u8>) {
    for c in value.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
}

fn escape_text(value: &str, out: &mut Vec<u8>) {
    for c in value.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    fn c14n(xml: &str, inclusive: &[&str]) -> String {
        let doc = parse(xml, 10_000).unwrap();
        let apex = doc.root_element().first_element_child().unwrap();
        let inclusive: Vec<String> = inclusive.iter().map(|s| s.to_string()).collect();
        String::from_utf8(canonicalize(apex, None, &inclusive).unwrap()).unwrap()
    }

    #[test]
    fn renders_only_visibly_utilized_namespaces() {
        let xml = r#"<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:unused="urn:u"><b:child b:z="2" a="1"   c="3"><x/></b:child></a:root>"#;
        assert_eq!(c14n(xml, &[]), r#"<b:child xmlns:b="urn:b" a="1" c="3" b:z="2"><x></x></b:child>"#);
    }

    #[test]
    fn inclusive_prefixes_are_rendered_when_in_scope() {
        let xml = r#"<root xmlns:xs="urn:xs" xmlns:b="urn:b"><b:child/></root>"#;
        assert_eq!(c14n(xml, &["xs", "missing"]), r#"<b:child xmlns:b="urn:b" xmlns:xs="urn:xs"></b:child>"#);
    }

    #[test]
    fn default_namespaces_are_undeclared_only_after_one_was_rendered() {
        let xml = r#"<root xmlns="urn:d"><child><inner xmlns=""><leaf/></inner></child></root>"#;
        assert_eq!(c14n(xml, &[]), r#"<child xmlns="urn:d"><inner xmlns=""><leaf></leaf></inner></child>"#);
        let xml = r#"<root><child><inner xmlns=""/></child></root>"#;
        assert_eq!(c14n(xml, &[]), r#"<child><inner></inner></child>"#);
    }

    #[test]
    fn escapes_text_and_attributes() {
        let xml =
            "<root><c a=\"&quot;&lt;&#xD;&#x9;&#xA;&gt;\">a&amp;b&lt;c&gt;&#xD;<![CDATA[<d>]]><!--gone--></c></root>";
        assert_eq!(c14n(xml, &[]), "<c a=\"&quot;&lt;&#xD;&#x9;&#xA;>\">a&amp;b&lt;c&gt;&#xD;&lt;d&gt;</c>");
    }
}
