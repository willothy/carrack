//! What Carrack reads from a go.mod file: the module path and its
//! deprecation notice, the go version, and retractions. Everything else is
//! the go command's business, and the file is served as it was published.

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GoMod {
    pub module: Option<String>,
    /// The `// Deprecated:` comment on the module directive.
    pub deprecated: Option<String>,
    pub go: Option<String>,
    pub retract: Vec<Retraction>,
}

/// A `retract` directive: one version (`low == high`) or an interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retraction {
    pub low: String,
    pub high: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

/// Splits a line into tokens and its `//` comment.
fn tokenize(line: &str) -> (Vec<String>, Option<String>) {
    let mut tokens = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '/' if line[at..].starts_with("//") => return (tokens, Some(line[at + 2..].trim().to_owned())),
            '(' | ')' | '[' | ']' | ',' => tokens.push(c.to_string()),
            '"' => {
                let mut token = String::new();
                while let Some((_, c)) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => token.extend(chars.next().map(|(_, c)| c)),
                        c => token.push(c),
                    }
                }
                tokens.push(token);
            }
            '`' => tokens.push(chars.by_ref().map(|(_, c)| c).take_while(|c| *c != '`').collect()),
            _ => {
                let mut token = c.to_string();
                while let Some(&(at, c)) = chars.peek() {
                    if c.is_whitespace() || "()[],\"`".contains(c) || line[at..].starts_with("//") {
                        break;
                    }
                    token.push(c);
                    chars.next();
                }
                tokens.push(token);
            }
        }
    }
    (tokens, None)
}

pub fn parse(text: &str) -> GoMod {
    let mut gomod = GoMod::default();
    let mut block: Option<String> = None;
    let mut pending: Vec<String> = Vec::new();
    for line in text.lines() {
        let (tokens, comment) = tokenize(line);
        if tokens.is_empty() {
            match comment {
                Some(comment) => pending.push(comment),
                None => pending.clear(),
            }
            continue;
        }
        let mut comments = std::mem::take(&mut pending);
        comments.extend(comment);
        if tokens == [")"] {
            block = None;
            continue;
        }
        let (verb, args) = match &block {
            Some(verb) => (verb.clone(), &tokens[..]),
            None if tokens.len() == 2 && tokens[1] == "(" => {
                block = Some(tokens[0].clone());
                continue;
            }
            None => (tokens[0].clone(), &tokens[1..]),
        };
        let rationale = comments.join("\n");
        match (verb.as_str(), args) {
            ("module", [path]) => {
                gomod.module = Some(path.clone());
                gomod.deprecated =
                    comments.iter().find_map(|c| c.strip_prefix("Deprecated:")).map(|notice| notice.trim().to_owned());
            }
            ("go", [version]) => gomod.go = Some(version.clone()),
            ("retract", [version]) => {
                gomod.retract.push(Retraction { low: version.clone(), high: version.clone(), rationale })
            }
            ("retract", [open, low, comma, high, close]) if open == "[" && comma == "," && close == "]" => {
                gomod.retract.push(Retraction { low: low.clone(), high: high.clone(), rationale })
            }
            _ => {}
        }
    }
    gomod
}

impl GoMod {
    /// Whether the go directive is `go1.24` or later, which changes what a
    /// module zip leaves out of vendor directories.
    pub fn go_at_least(&self, major: u64, minor: u64) -> bool {
        let Some(go) = &self.go else { return false };
        let mut parts = go.split(|c: char| !c.is_ascii_digit());
        let version = (parts.next().and_then(|p| p.parse().ok()), parts.next().and_then(|p| p.parse().ok()));
        matches!(version, (Some(a), Some(b)) if (a, b) >= (major, minor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_module_go_and_retractions() {
        let gomod = parse(
            r#"// Deprecated: use example.com/new instead.
module "example.com/m"

go 1.24.0

require (
	rsc.io/quote v1.5.2 // indirect
)

retract v1.0.1 // Published by mistake.

// Both leak credentials.
retract [v0.9.0, v0.9.5]

retract (
	// Broken build.
	v1.1.0
	[v1.2.0, v1.2.3] // Data race.
)
"#,
        );
        assert_eq!(gomod.module.as_deref(), Some("example.com/m"));
        assert_eq!(gomod.deprecated.as_deref(), Some("use example.com/new instead."));
        assert_eq!(gomod.go.as_deref(), Some("1.24.0"));
        assert!(gomod.go_at_least(1, 24));
        assert!(!gomod.go_at_least(1, 25));
        let r = |low: &str, high: &str, rationale: &str| Retraction {
            low: low.into(),
            high: high.into(),
            rationale: rationale.into(),
        };
        assert_eq!(
            gomod.retract,
            [
                r("v1.0.1", "v1.0.1", "Published by mistake."),
                r("v0.9.0", "v0.9.5", "Both leak credentials."),
                r("v1.1.0", "v1.1.0", "Broken build."),
                r("v1.2.0", "v1.2.3", "Data race."),
            ]
        );
    }

    #[test]
    fn tolerates_odd_files() {
        assert_eq!(parse(""), GoMod::default());
        let gomod = parse("module `example.com/raw` // a comment\ngo 1.21rc1\n");
        assert_eq!(gomod.module.as_deref(), Some("example.com/raw"));
        assert_eq!(gomod.deprecated, None);
        assert!(gomod.go_at_least(1, 21));
        assert_eq!(parse("module\n").module, None);
    }
}
