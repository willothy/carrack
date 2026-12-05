//! `Carrack-Signature` headers as a receiver checks them (`webhook::verify_signature`): any header, secret, body,
//! clock, and tolerance. A header Carrack produced must verify, and one for another body must not.
//!
//! Input: eight bytes of clock, eight of tolerance, then the header, a newline, the secret, a newline, and the body.

#![no_main]

use carrack_core::webhook::{signature, verify_signature};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let now = i64::from_le_bytes(data[..8].try_into().unwrap());
    let tolerance = i64::from_le_bytes(data[8..16].try_into().unwrap());
    let mut parts = data[16..].splitn(3, |b| *b == b'\n');
    let (header, secret, body) =
        (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    let (Ok(header), Ok(secret)) = (std::str::from_utf8(header), std::str::from_utf8(secret)) else { return };
    verify_signature(header, secret, body, now, tolerance);

    let signed = signature(&[secret, "ckw_previous"], now, body);
    assert!(verify_signature(&signed, secret, body, now, 0));
    let mut other = body.to_vec();
    other.push(b'!');
    assert!(!verify_signature(&signed, secret, &other, now, i64::MAX));
});
