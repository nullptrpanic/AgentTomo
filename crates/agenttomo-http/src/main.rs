//! Minimal CLI for `agenttomo-http`: execute one or more prompts against a
//! target config and write canonical `SourceMode::Http` trajectories.
use agenttomo_core::{proxy::outbound::Proxy, trajectory::TaskStatus};
use agenttomo_http::{
    EnvSecretResolver, RunRecorder, SecretScrubber, SessionInfo, TargetConfig, TurnSummary,
    default_output_dir, drivers::create_session,
};
use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::{path::PathBuf, process::ExitCode, sync::Arc};

#[derive(Parser, Debug)]
#[command(
    name = "agenttomo-http",
    about = "Cross-platform remote HTTP Agent & LLM trajectory collector"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run one or more sequential prompts against a target configuration file.
    Run(RunArgs),
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Path to JSON target configuration file.
    #[arg(long)]
    target: PathBuf,

    /// Prompt text to send (repeat flag for multi-turn sessions).
    #[arg(long, required = true)]
    prompt: Vec<String>,

    /// Run artifact directory (defaults to `.agenttomo/runs/{unix_ns}-{pid}`).
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Explicit HTTP CONNECT proxy override (`http://host:port`).
    #[arg(long, conflicts_with = "no_proxy")]
    proxy: Option<Proxy>,

    /// Force direct connections even if the target config specifies a proxy.
    #[arg(long, conflicts_with = "proxy")]
    no_proxy: bool,

    /// Emit structured JSON summary to stdout.
    #[arg(long)]
    json: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => run_command(args).await,
    }
}

async fn run_command(args: RunArgs) -> ExitCode {
    let mut config = match TargetConfig::from_file(&args.target) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    // Explicit proxy precedence: --no-proxy > --proxy > TargetConfig.proxy > None.
    if args.no_proxy {
        config.proxy = None;
    } else if let Some(proxy) = args.proxy {
        config.proxy = Some(proxy);
    }

    let auth = match config.auth.resolve(&EnvSecretResolver) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let scrubber = SecretScrubber::new(auth.secrets.clone());

    let output_dir = args.output_dir.unwrap_or_else(default_output_dir);
    let recorder = match RunRecorder::create(&output_dir, scrubber.clone()).await {
        Ok(rec) => Arc::new(rec),
        Err(error) => {
            eprintln!("error: {}", scrubber.scrub_str(&error.to_string()));
            return ExitCode::FAILURE;
        }
    };

    let mut session = match create_session(config, auth, recorder.clone(), None) {
        Ok(sess) => sess,
        Err(error) => {
            let msg = scrubber.scrub_str(&error.to_string());
            let _ = recorder.finish(Some(&msg)).await;
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let mut session_info: Option<SessionInfo> = None;
    let mut turns: Vec<TurnSummary> = Vec::new();
    let mut run_error: Option<String> = None;

    let open_result = tokio::select! {
        res = session.open() => Some(res),
        _ = tokio::signal::ctrl_c() => {
            run_error = Some("interrupted by signal".to_owned());
            None
        }
    };

    if let Some(res) = open_result {
        match res {
            Ok(info) => {
                session_info = Some(info);
                for prompt in &args.prompt {
                    let turn_res = tokio::select! {
                        res = session.send_turn(prompt) => Some(res),
                        _ = tokio::signal::ctrl_c() => {
                            run_error = Some("interrupted by signal".to_owned());
                            None
                        }
                    };
                    let Some(res) = turn_res else {
                        break;
                    };
                    match res {
                        Ok(summary) => {
                            let failed = summary.status != TaskStatus::Completed;
                            if failed {
                                run_error = Some(
                                    summary
                                        .error
                                        .clone()
                                        .unwrap_or_else(|| "turn failed".to_owned()),
                                );
                            }
                            turns.push(summary);
                            if failed {
                                break;
                            }
                        }
                        Err(error) => {
                            run_error = Some(scrubber.scrub_str(&error.to_string()));
                            break;
                        }
                    }
                }
            }
            Err(error) => {
                run_error = Some(scrubber.scrub_str(&error.to_string()));
            }
        }
    }

    // Ensure collection-status.json records any outer error before/during close().
    if let Some(err) = run_error.as_deref() {
        let _ = recorder.finish(Some(err)).await;
    }
    let close_res = tokio::select! {
        res = session.close() => Some(res),
        _ = tokio::signal::ctrl_c() => {
            if run_error.is_none() {
                run_error = Some("interrupted during session close".to_owned());
            }
            None
        }
    };
    if let Some(Err(error)) = close_res
        && run_error.is_none()
    {
        run_error = Some(scrubber.scrub_str(&error.to_string()));
    }
    let _ = recorder.finish(run_error.as_deref()).await;

    if args.json {
        let mut payload = json!({
            "output_dir": output_dir.display().to_string(),
            "session": session_info,
            "turns": turns,
            "error": run_error,
        });
        scrubber.scrub_value(&mut payload);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("JSON summary serialization")
        );
    } else {
        for turn in &turns {
            if let Some(text) = &turn.final_text {
                println!("{}", scrubber.scrub_str(text));
            }
        }
        if let Some(err) = &run_error {
            eprintln!("error: {}", scrubber.scrub_str(err));
        }
    }

    if run_error.is_some() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
