//! Maven's version order (`ComparableVersion` in Maven 3): numbers compare
//! as numbers, `alpha < beta < milestone < rc < snapshot < "" < sp` (with
//! `a`, `b`, `m` before a digit, and `ga`, `final`, `release`, `cr` as
//! aliases), unknown qualifiers after those and by name, and trailing zeros
//! and release qualifiers do not count: `1 = 1.0 = 1-ga`.

use std::cmp::Ordering;

#[derive(Clone, Debug)]
enum Item {
    /// Digits without leading zeros (`"0"` for zero), compared as numbers.
    Int(String),
    Str(String),
    List(Vec<Item>),
}

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];

/// A qualifier's rank as Maven compares it: as a string, so unknown
/// qualifiers (`7-<name>`) come after every known one and order by name.
fn rank(qualifier: &str) -> String {
    match QUALIFIERS.iter().position(|q| *q == qualifier) {
        Some(i) => i.to_string(),
        None => format!("{}-{qualifier}", QUALIFIERS.len()),
    }
}

/// The rank of the release qualifier, `""`.
const RELEASE: &str = "5";

fn qualifier(value: &str, followed_by_digit: bool) -> Item {
    let value = match value {
        "a" if followed_by_digit => "alpha",
        "b" if followed_by_digit => "beta",
        "m" if followed_by_digit => "milestone",
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        other => other,
    };
    Item::Str(value.to_owned())
}

fn item(digits: bool, value: &str) -> Item {
    if digits {
        let trimmed = value.trim_start_matches('0');
        Item::Int(if trimmed.is_empty() { "0" } else { trimmed }.to_owned())
    } else {
        qualifier(value, false)
    }
}

impl Item {
    fn is_null(&self) -> bool {
        match self {
            Self::Int(value) => value == "0",
            Self::Str(value) => rank(value) == RELEASE,
            Self::List(items) => items.is_empty(),
        }
    }

    fn compare(&self, other: Option<&Item>) -> Ordering {
        match (self, other) {
            (Self::Int(value), None) => {
                if value == "0" {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            (Self::Int(a), Some(Self::Int(b))) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (Self::Int(_), Some(_)) => Ordering::Greater,
            (Self::Str(value), None) => rank(value).as_str().cmp(RELEASE),
            (Self::Str(a), Some(Self::Str(b))) => rank(a).cmp(&rank(b)),
            (Self::Str(_), Some(_)) => Ordering::Less,
            (Self::List(items), None) => items.first().map_or(Ordering::Equal, |first| first.compare(None)),
            (Self::List(_), Some(Self::Int(_))) => Ordering::Less,
            (Self::List(_), Some(Self::Str(_))) => Ordering::Greater,
            (Self::List(a), Some(Self::List(b))) => {
                for i in 0..a.len().max(b.len()) {
                    let order = match (a.get(i), b.get(i)) {
                        (None, None) => Ordering::Equal,
                        (None, Some(right)) => right.compare(None).reverse(),
                        (Some(left), right) => left.compare(right),
                    };
                    if order != Ordering::Equal {
                        return order;
                    }
                }
                Ordering::Equal
            }
        }
    }
}

/// Drops trailing null items (`0`, release qualifiers, empty lists), and null
/// items before a trailing sublist, as Maven does.
fn normalize(items: &mut Vec<Item>) {
    let mut i = items.len();
    while i > 0 {
        i -= 1;
        if items[i].is_null() {
            items.remove(i);
        } else if !matches!(items[i], Item::List(_)) {
            break;
        }
    }
}

/// A Maven version, ordered as Maven orders versions.
#[derive(Clone, Debug)]
pub struct MavenVersion(Item);

impl MavenVersion {
    pub fn parse(version: &str) -> Self {
        let version = version.to_ascii_lowercase();
        let mut stack: Vec<Vec<Item>> = vec![Vec::new()];
        let (mut digits, mut start) = (false, 0);
        for (i, c) in version.char_indices() {
            let list = stack.last_mut().expect("the root list stays");
            match c {
                '.' | '-' => {
                    list.push(if i == start { Item::Int("0".into()) } else { item(digits, &version[start..i]) });
                    start = i + 1;
                    if c == '-' {
                        stack.push(Vec::new());
                    }
                }
                c if c.is_ascii_digit() => {
                    if !digits && i > start {
                        list.push(qualifier(&version[start..i], true));
                        start = i;
                        stack.push(Vec::new());
                    }
                    digits = true;
                }
                _ => {
                    if digits && i > start {
                        list.push(item(true, &version[start..i]));
                        start = i;
                        stack.push(Vec::new());
                    }
                    digits = false;
                }
            }
        }
        if version.len() > start {
            stack.last_mut().expect("the root list stays").push(item(digits, &version[start..]));
        }
        while stack.len() > 1 {
            let mut child = stack.pop().expect("more than one list");
            normalize(&mut child);
            stack.last_mut().expect("a parent list").push(Item::List(child));
        }
        let mut root = stack.pop().expect("the root list");
        normalize(&mut root);
        Self(Item::List(root))
    }
}

impl PartialEq for MavenVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for MavenVersion {}

impl PartialOrd for MavenVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MavenVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.compare(Some(&other.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> MavenVersion {
        MavenVersion::parse(s)
    }

    #[test]
    fn maven_order() {
        // From Maven's ComparableVersionTest.
        let ordered = [
            "1-alpha2snapshot",
            "1-alpha2",
            "1-alpha-123",
            "1-beta-2",
            "1-beta123",
            "1-m2",
            "1-m11",
            "1-rc",
            "1-cr2",
            "1-rc123",
            "1-SNAPSHOT",
            "1",
            "1-sp",
            "1-sp2",
            "1-sp123",
            "1-abc",
            "1-def",
            "1-pom-1",
            "1-1-snapshot",
            "1-1",
            "1-2",
            "1-123",
            "2",
            "2.0.1",
            "2.1",
            "2.1.1",
            "10",
            "10.1",
            "11.0.0-rc-1",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        for (a, b) in [
            ("1", "1.0"),
            ("1", "1.0.0"),
            ("1", "1-ga"),
            ("1", "1-final"),
            ("1.0-rc1", "1.0-cr1"),
            ("1a1", "1-alpha-1"),
            ("1.0.0", "1.0.0-release"),
        ] {
            assert_eq!(v(a), v(b), "{a} = {b}");
        }
        assert!(v("1.0-SNAPSHOT") < v("1.0"));
        assert!(v("1.0-20261205.123456-1") > v("1.0"), "a timestamped build is not a release of 1.0");
        assert!(v("1.10") > v("1.9"));
        assert!(v("2.0.0-M1") < v("2.0.0"));
    }
}
