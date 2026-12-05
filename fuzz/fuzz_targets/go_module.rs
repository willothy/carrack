//! What a Go registry parses from untrusted bytes: module zips (checked by the module zip rules and hashed),
//! go.mod files, case-encoded module paths and versions, and checksum database records and signed notes.
//!
//! Input: the first line is `<escaped module>@<escaped version>`; the rest is the zip, also read as a go.mod and as
//! a checksum database answer.

#![no_main]

use carrack_go::{gomod, modzip, path, sumdb, version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (first, rest) = match data.iter().position(|b| *b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    let first = String::from_utf8_lossy(first);
    let (module, number) = first.split_once('@').unwrap_or((&first, "v1.0.0"));
    let module = path::unescape_module(module).unwrap_or_else(|_| "example.com/m".to_owned());
    if let Ok(number) = path::unescape_version(number) {
        let _ = version::check(&module, &number);
        let _ = version::pseudo_time(&number);
        if let Ok(checked) = modzip::check(&module, &number, rest) {
            assert!(checked.hash.starts_with("h1:"));
        }
    }
    let text = String::from_utf8_lossy(rest);
    let parsed = gomod::parse(&text);
    let _ = parsed.go_at_least(1, 24);
    let _ = modzip::hash_go_mod(rest);
    if let Ok((_, record, note)) = sumdb::parse_lookup(rest) {
        let _ = sumdb::sums(record, &module, "v1.0.0");
        let verifier = sumdb::Verifier::parse(sumdb::SUM_GOLANG_ORG).unwrap();
        if let Ok(tree) = verifier.open(note) {
            let _ = sumdb::Tree::parse(tree);
        }
    }
    let _ = sumdb::Tree::parse(rest);
});
