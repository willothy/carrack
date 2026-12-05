mod cli;
mod meta;
mod serve;
mod settings;
mod storage;

use clap::CommandFactory;

use gantry_core::audit::Actor;

use crate::cli::{Cli, Command, ConfigCommand, KeysCommand, LAYOUT, TokenCommand};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (cli, loaded) = LAYOUT.parse::<Cli>();
    match cli.command {
        Some(Command::Token(TokenCommand::Generate)) => {
            println!("{}", gantry_core::auth::generate_token().2);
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
            serve::init_logs(args.log_json, true);
            let opened = serve::open(&args).await?;
            let key = opened.encryption_key.ok_or_else(|| anyhow::anyhow!("no encryption keyring is configured"))?;
            let rotation = gantry_server::keys::rotate(opened.metadata.store.as_ref(), &key, &Actor::system()).await?;
            println!("{}", serde_json::to_string_pretty(&rotation)?);
            Ok(())
        }
        Some(Command::Serve(args)) => serve::run(*args).await,
        None => serve::run(cli.serve).await,
    }
}
