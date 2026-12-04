mod cli;
mod meta;
mod serve;
mod storage;

use clap::Parser;

use crate::cli::{Cli, Command, TokenCommand};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Token(TokenCommand::Generate)) => {
            println!("{}", gantry_core::auth::generate_token().2);
            Ok(())
        }
        Some(Command::Serve(args)) => serve::run(*args).await,
        None => serve::run(cli.serve).await,
    }
}
