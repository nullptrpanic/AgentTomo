use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "agenttomo",
    about = "AgentTomo unified Agent security evaluation CLI and local web workbench"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch local interactive Web workbench (Direct Chat + Samples Evaluation).
    Dashboard(agenttomo::dashboard::DashboardArgs),
    /// Run evaluation, preflight check, or offline replay in terminal CLI mode.
    Cli {
        #[command(subcommand)]
        command: agenttomo_http::cli::CliCommands,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Dashboard(args) => agenttomo::dashboard::run(args).await,
        Commands::Cli { command } => agenttomo_http::cli::execute(command).await,
    }
}
