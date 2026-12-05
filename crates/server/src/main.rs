mod cli;
mod meta;
mod serve;
mod settings;
mod storage;

use clap::CommandFactory;

use crate::cli::{Cli, Command, ConfigCommand, LAYOUT, TokenCommand};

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
        Some(Command::Serve(args)) => serve::run(*args).await,
        None => serve::run(cli.serve).await,
    }
}
