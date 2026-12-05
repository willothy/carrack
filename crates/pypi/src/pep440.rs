//! PEP 440 versions: parsing, normalizing, and ordering, as `packaging` does.

use std::{cmp::Ordering, fmt, sync::LazyLock};

use regex::Regex;

static PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)^\s*v?
        (?:(?P<epoch>[0-9]+)!)?
        (?P<release>[0-9]+(?:\.[0-9]+)*)
        (?P<pre>[-_.]?(?P<pre_l>alpha|beta|preview|pre|a|b|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
        (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
        (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
        (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
        \s*$",
    )
    .expect("valid PEP 440 pattern")
});

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pre {
    Alpha,
    Beta,
    Rc,
}

/// A segment of a local version label. Numbers sort after text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Local {
    Text(String),
    Number(u64),
}

/// A parsed version. Equality and ordering follow PEP 440, so `1.0` equals
/// `1.0.0`; [`Version::to_string`] gives the normalized form.
#[derive(Clone, Debug)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(Pre, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Vec<Local>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let caps = PATTERN.captures(text)?;
        let number = |name: &str| caps.name(name).map(|m| m.as_str().parse::<u64>());
        let epoch = number("epoch").transpose().ok()?.unwrap_or(0);
        let release = caps["release"].split('.').map(str::parse).collect::<Result<Vec<u64>, _>>().ok()?;
        let pre = match caps.name("pre_l") {
            Some(label) => {
                let kind = match label.as_str().to_ascii_lowercase().as_str() {
                    "a" | "alpha" => Pre::Alpha,
                    "b" | "beta" => Pre::Beta,
                    _ => Pre::Rc,
                };
                Some((kind, number("pre_n").transpose().ok()?.unwrap_or(0)))
            }
            None => None,
        };
        let post = match (caps.name("post"), number("post_n1").or_else(|| number("post_n2"))) {
            (Some(_), Some(n)) => Some(n.ok()?),
            (Some(_), None) => Some(0),
            (None, _) => None,
        };
        let dev = match caps.name("dev") {
            Some(_) => Some(number("dev_n").transpose().ok()?.unwrap_or(0)),
            None => None,
        };
        let local = caps.name("local").map_or_else(Vec::new, |local| {
            local
                .as_str()
                .split(['-', '_', '.'])
                .map(|part| match part.parse() {
                    Ok(n) if part.bytes().all(|b| b.is_ascii_digit()) => Local::Number(n),
                    _ => Local::Text(part.to_ascii_lowercase()),
                })
                .collect()
        });
        Some(Self { epoch, release, pre, post, dev, local })
    }

    /// The release numbers without trailing zeros, which do not change a
    /// version's identity.
    fn trimmed(&self) -> &[u64] {
        let end = self.release.iter().rposition(|n| *n != 0).map_or(1, |i| i + 1);
        &self.release[..end]
    }

    /// Pre-releases sort before their release; a dev release with no
    /// pre-release or post-release sorts before every pre-release of it.
    fn pre_key(&self) -> (u8, u64) {
        match (self.pre, self.post, self.dev) {
            (None, None, Some(_)) => (0, 0),
            (Some((kind, n)), _, _) => (1 + kind as u8, n),
            (None, _, _) => (9, 0),
        }
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| self.trimmed().cmp(other.trimmed()))
            .then_with(|| self.pre_key().cmp(&other.pre_key()))
            .then_with(|| self.post.cmp(&other.post))
            .then_with(|| match (self.dev, other.dev) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(&b),
            })
            .then_with(|| self.local.cmp(&other.local))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 {
            write!(f, "{}!", self.epoch)?;
        }
        let release: Vec<String> = self.release.iter().map(u64::to_string).collect();
        f.write_str(&release.join("."))?;
        if let Some((kind, n)) = self.pre {
            let label = match kind {
                Pre::Alpha => "a",
                Pre::Beta => "b",
                Pre::Rc => "rc",
            };
            write!(f, "{label}{n}")?;
        }
        if let Some(n) = self.post {
            write!(f, ".post{n}")?;
        }
        if let Some(n) = self.dev {
            write!(f, ".dev{n}")?;
        }
        if !self.local.is_empty() {
            let local: Vec<String> = self
                .local
                .iter()
                .map(|part| match part {
                    Local::Text(text) => text.clone(),
                    Local::Number(n) => n.to_string(),
                })
                .collect();
            write!(f, "+{}", local.join("."))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} should parse"))
    }

    #[test]
    fn normalizes() {
        for (raw, normal) in [
            ("1.0", "1.0"),
            ("v1.0", "1.0"),
            ("01.02.003", "1.2.3"),
            ("1.0-alpha1", "1.0a1"),
            ("1.0.beta", "1.0b0"),
            ("1.0C3", "1.0rc3"),
            ("1.0preview2", "1.0rc2"),
            ("1.0-1", "1.0.post1"),
            ("1.0.rev", "1.0.post0"),
            ("1.0-r4", "1.0.post4"),
            ("1.0.dev", "1.0.dev0"),
            ("1!2.0rc1.post2.dev3", "1!2.0rc1.post2.dev3"),
            ("1.0+Ubuntu-1_A", "1.0+ubuntu.1.a"),
            (" 2.0 ", "2.0"),
        ] {
            assert_eq!(v(raw).to_string(), normal, "{raw}");
        }
        for bad in ["", "1.0.", "a1", "1.0+", "1.0 beta", "1..0", "1.0-foo", "1.0+a..b"] {
            assert!(Version::parse(bad).is_none(), "{bad:?} should not parse");
        }
    }

    #[test]
    fn trailing_zeros_do_not_matter() {
        assert_eq!(v("1.0.0"), v("1"));
        assert_eq!(v("1.2.0rc1"), v("1.2rc1"));
        assert_ne!(v("1.0.1"), v("1.1"));
    }

    #[test]
    fn orders_like_packaging() {
        let sorted = [
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0rc1.dev456",
            "1.0rc1",
            "1.0",
            "1.0+abc.5",
            "1.0+abc.7",
            "1.0+5",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.1.dev1",
            "1!0.1",
        ];
        for pair in sorted.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }
}
