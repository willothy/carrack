use crate::CargoError;

/// Checks a crate name against crates.io's rules: up to 64 ASCII letters,
/// digits, `-`, or `_`, starting with a letter.
pub fn validate(name: &str) -> Result<(), CargoError> {
    let valid = (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(CargoError::invalid(format!(
            "invalid crate name {name:?}: use up to 64 ASCII letters, digits, `-`, or `_`, starting with a letter"
        )))
    }
}

/// The sparse index path of a valid crate name: `1/a`, `2/ab`, `3/a/abc`,
/// or `ab/cd/abcd…`, all lowercase.
pub fn index_path(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for name in ["a", "serde_json", "Foo-Bar", &"x".repeat(64)] {
            assert!(validate(name).is_ok(), "{name}");
        }
        for name in ["", "1abc", "-a", "a.b", "caf\u{e9}", &"x".repeat(65)] {
            assert!(validate(name).is_err(), "{name}");
        }
    }

    #[test]
    fn paths() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("Ab"), "2/ab");
        assert_eq!(index_path("abc"), "3/a/abc");
        assert_eq!(index_path("Serde_Json"), "se/rd/serde_json");
    }
}
