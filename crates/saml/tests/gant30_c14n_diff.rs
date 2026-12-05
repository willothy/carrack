//! GANT-30: differential exclusive c14n against xmlsec1. With GANT30_DIR
//! set, verifies every `signed/*.xml` (signed by xmlsec1) with `cert.pem`
//! and writes this crate's canonical forms to `ours/`.

use carrack_saml::{
    Certificate,
    testing::{canonical_forms, verify_enveloped},
};

#[test]
fn differential_c14n() {
    let Ok(dir) = std::env::var("GANT30_DIR") else { return };
    let dir = std::path::Path::new(&dir);
    let cert = Certificate::from_base64(&std::fs::read_to_string(dir.join("cert.pem")).unwrap()).unwrap();
    std::fs::create_dir_all(dir.join("ours")).unwrap();
    let mut verdicts = String::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir.join("signed")).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let Ok(xml) = std::fs::read_to_string(&path) else {
            verdicts.push_str(&format!("{name}\tnot-utf8\n"));
            continue;
        };
        let verdict = match std::panic::catch_unwind(|| {
            let forms = canonical_forms(&xml, "target");
            (forms, verify_enveloped(&xml, "target", std::slice::from_ref(&cert)))
        }) {
            Ok(((reference, info), result)) => {
                std::fs::write(dir.join("ours").join(format!("{name}.ref")), reference).unwrap();
                std::fs::write(dir.join("ours").join(format!("{name}.si")), info).unwrap();
                match result {
                    Ok(()) => "ok".to_owned(),
                    Err(e) => format!("err: {e}"),
                }
            }
            Err(_) => "panic".to_owned(),
        };
        verdicts.push_str(&format!("{name}\t{verdict}\n"));
    }
    std::fs::write(dir.join("verdicts.tsv"), verdicts).unwrap();
}
