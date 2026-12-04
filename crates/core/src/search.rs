//! Package name search: how names are folded and indexed.
//!
//! Search matches substrings of the *folded* name: ASCII lowercase with `-`
//! and `_` treated alike (as `_`), the way crates.io matches crate names.
//! Each package stores its folded name and the *grams* of it: the three
//! characters starting at every position, padded with `$` (which no package
//! name contains). A query of three or more characters is answered from the
//! packages holding one of its trigrams, a shorter one from the grams it
//! prefixes; either way the folded name is then checked for the query.

/// Pads grams that start near the end of a name.
const PAD: char = '$';

/// How names compare in lookups and search.
pub fn fold_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('-', "_")
}

/// The distinct grams of a folded name, one per position.
pub fn name_grams(folded: &str) -> Vec<String> {
    let chars: Vec<char> = folded.chars().chain([PAD, PAD]).collect();
    let mut grams: Vec<String> = chars.windows(3).map(|w| w.iter().collect()).collect();
    grams.sort();
    grams.dedup();
    grams
}

/// Which grams can find the packages whose folded name contains `query`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GramLookup {
    /// Every match holds each of these trigrams; backends drive the lookup
    /// from the one with the fewest packages.
    Trigrams(Vec<String>),
    /// Every match holds a gram in `[start, end)`, a short query's prefix
    /// range. `end` is `None` when nothing sorts after the prefix.
    Prefix(String, Option<String>),
}

impl GramLookup {
    /// The lookup for a folded, non-empty query.
    pub fn new(folded_query: &str) -> Self {
        let chars: Vec<char> = folded_query.chars().collect();
        if chars.len() < 3 {
            return Self::Prefix(folded_query.to_owned(), prefix_end(folded_query));
        }
        let mut grams: Vec<String> = chars.windows(3).map(|w| w.iter().collect()).collect();
        grams.sort();
        grams.dedup();
        Self::Trigrams(grams)
    }
}

/// The least string greater than every string that starts with `prefix`, in
/// byte order (which for UTF-8 is code point order), so `[prefix, end)` is an
/// indexable prefix range. `None` when no such string exists.
pub fn prefix_end(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let next = (last as u32 + 1..=char::MAX as u32).find_map(char::from_u32);
        if let Some(next) = next {
            chars.push(next);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

/// Where a page of search results continues: after the package with this
/// name and id (results are ordered by name, then id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageCursor {
    pub name: String,
    pub id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_and_grams() {
        assert_eq!(fold_name("Serde-JSON_x"), "serde_json_x");
        assert_eq!(name_grams("ab"), ["ab$", "b$$"]);
        assert_eq!(name_grams("aaaa"), ["a$$", "aa$", "aaa"]);
        assert!(name_grams("").is_empty());
    }

    #[test]
    fn lookups() {
        assert_eq!(GramLookup::new("a"), GramLookup::Prefix("a".into(), Some("b".into())));
        assert_eq!(GramLookup::new("o_"), GramLookup::Prefix("o_".into(), Some("o`".into())));
        assert_eq!(GramLookup::new("abab"), GramLookup::Trigrams(vec!["aba".into(), "bab".into()]));
        assert_eq!(prefix_end("token."), Some("token/".into()));
        assert_eq!(prefix_end(""), None);
        assert_eq!(prefix_end("a\u{10FFFF}"), Some("b".into()));
        assert_eq!(prefix_end("\u{D7FF}"), Some("\u{E000}".into()));
    }

    /// Every substring of a name is found by its lookup.
    #[test]
    fn every_substring_is_reachable() {
        let name = fold_name("my-Crate.rs");
        let grams = name_grams(&name);
        for start in 0..name.len() {
            for end in start + 1..=name.len() {
                let found = match GramLookup::new(&name[start..end]) {
                    GramLookup::Trigrams(t) => t.iter().all(|t| grams.contains(t)),
                    GramLookup::Prefix(lo, hi) => grams.iter().any(|g| *g >= lo && hi.as_ref().is_none_or(|hi| g < hi)),
                };
                assert!(found, "{}", &name[start..end]);
            }
        }
    }
}
