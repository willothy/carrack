//! The `carrack` config file: TOML parsed into the real settings (the server's clap definitions, included from
//! `crates/server/src/cli.rs`), with sections, unknown-key checks, lists, durations, sizes, URLs, CIDRs, and secret
//! references, then rendered back the way `carrack config check` prints it.

#![no_main]

#[allow(dead_code)]
#[path = "../../crates/server/src/cli.rs"]
mod cli;

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tempfile::TempDir;

fuzz_target!(|data: &[u8]| {
    static DIR: OnceLock<TempDir> = OnceLock::new();
    let path = DIR.get_or_init(|| tempfile::tempdir().unwrap()).path().join("carrack.toml");
    std::fs::write(&path, data).unwrap();
    let args = ["carrack".as_ref(), "--config".as_ref(), path.as_os_str(), "config".as_ref(), "check".as_ref()];
    let Ok((_, loaded)) = cli::LAYOUT.try_parse::<cli::Cli>(args) else { return };
    let check = loaded.command.find_subcommand("config").and_then(|c| c.find_subcommand("check"));
    let matches = loaded.matches.subcommand_matches("config").and_then(|m| m.subcommand_matches("check"));
    if let (Some(command), Some(matches)) = (check, matches) {
        cli::LAYOUT.describe(command, matches, &loaded.origins);
    }
});
