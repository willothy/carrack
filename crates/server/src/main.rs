mod cli;
mod go_publish;
mod meta;
mod serve;
mod settings;
mod shutdown;
mod storage;
mod telemetry;

use clap::CommandFactory;

use carrack_core::audit::Actor;

use carrack_server::cloud::{Credentials, stored_credentials};

use crate::cli::{
    AuditCommand, Cli, CloudCommand, Command, ConfigCommand, GoCommand, KeysCommand, LAYOUT, TokenCommand,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (cli, loaded) = LAYOUT.parse::<Cli>();
    match cli.command {
        Some(Command::Token(TokenCommand::Generate)) => {
            println!("{}", carrack_core::auth::generate_token().2);
            Ok(())
        }
        Some(Command::Config(ConfigCommand::Check(args))) => {
            settings::check(&args)?;
            let (command, matches) =
                ["config", "check"].iter().fold((&loaded.command, &loaded.matches), |(c, m), name| {
                    (c.find_subcommand(name).expect("the subcommand"), m.subcommand_matches(name).expect("its matches"))
                });
            match &loaded.file {
                Some(file) => println!("# {} is valid. Effective settings:\n", file.display()),
                None => println!("# No config file. Effective settings:\n"),
            }
            print!("{}", LAYOUT.describe(command, matches, &loaded.origins));
            Ok(())
        }
        Some(Command::Config(ConfigCommand::Reference)) => {
            print!("{}", LAYOUT.reference(&Cli::command()));
            Ok(())
        }
        Some(Command::Keys(KeysCommand::Rotate(args))) => {
            telemetry::init_logs(args.log_json, true);
            let opened = serve::open(&args).await?;
            let key = opened.encryption_key.ok_or_else(|| anyhow::anyhow!("no encryption keyring is configured"))?;
            let rotation = carrack_server::keys::rotate(opened.metadata.store.as_ref(), &key, &Actor::system()).await?;
            println!("{}", serde_json::to_string_pretty(&rotation)?);
            Ok(())
        }
        Some(Command::Cloud(CloudCommand::ClientAssertion(args))) => {
            telemetry::init_logs(args.log_json, true);
            let opened = serve::open(&args).await?;
            let key = opened.encryption_key.ok_or_else(|| anyhow::anyhow!("no encryption keyring is configured"))?;
            let link = opened
                .metadata
                .store
                .cloud_link()
                .await?
                .ok_or_else(|| anyhow::anyhow!("not registered with Carrack Cloud"))?;
            let Credentials::Key(client_key) = stored_credentials(&link, &key)? else {
                anyhow::bail!("this server still authenticates with a client secret; start it once to roll to a key");
            };
            println!("{}", client_key.assertion(&link.client_id, &format!("{}/oauth/token", link.issuer))?);
            Ok(())
        }
        Some(Command::Audit(AuditCommand::VerifyExport { path, json })) => {
            let reports = carrack_server::audit_export::verify_export(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            }
            for report in &reports {
                let range = match (report.first_seq, report.last_seq) {
                    (Some(first), Some(last)) => format!("events {first} to {last}"),
                    _ => "no events".to_owned(),
                };
                let line = format!(
                    "{}: {} events in {} objects ({range}), head {}",
                    report.chain, report.events, report.files, report.head
                );
                match (&report.error, json) {
                    (Some(error), _) => eprintln!("{line}\n  FAILED: {error}"),
                    (None, false) => println!("{line}: verified"),
                    (None, true) => {}
                }
            }
            if reports.iter().any(|r| r.error.is_some()) {
                anyhow::bail!("the export does not verify");
            }
            Ok(())
        }
        Some(Command::Go(GoCommand::Publish(args))) => go_publish::run(args).await,
        Some(Command::Serve(args)) => serve::run(*args).await,
        None => serve::run(cli.serve).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// docs/configuration.md holds the generated reference between markers;
    /// `CARRACK_UPDATE_DOCS=1 cargo test` rewrites it.
    #[test]
    fn the_configuration_reference_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
        carrack_config::file::check_reference(path, "carrack", &LAYOUT.reference(&Cli::command()));
    }
}
