//! CLI for `agenttomo-http`: execute JSON sample evaluations (`--config`) or
//! ad-hoc prompt probes (`--target --prompt`) against remote HTTP Agent & LLM
//! targets and write canonical `SourceMode::Http` trajectories.
use agenttomo_core::{proxy::outbound::Proxy, sample::resolve_selectors};
use agenttomo_http::{
    CancelSignal, EvalConfig, SampleRunStatus, SampleRunner, TargetConfig, build_provider,
    default_output_dir,
};
use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser, Debug)]
#[command(
    name = "agenttomo-http",
    about = "Cross-platform remote HTTP Agent & LLM evaluation runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a JSON evaluation config (`--config`) or ad-hoc prompts (`--target --prompt`).
    Run(RunArgs),
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Path to JSON evaluation config (`target` + `samples`; relative sample selectors resolve from the config file's directory).
    #[arg(long, conflicts_with = "target", required_unless_present = "target")]
    config: Option<PathBuf>,

    /// Path to standalone JSON target config for ad-hoc prompting.
    #[arg(long, conflicts_with = "config", required_unless_present = "config")]
    target: Option<PathBuf>,

    /// Prompt text to send in `--target` mode (repeat flag for multi-turn sessions).
    #[arg(long, requires = "target")]
    prompt: Vec<String>,

    /// Run artifact output directory (defaults to `.agenttomo/runs/{unix_ns}-{pid}`).
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Explicit HTTP CONNECT proxy override (`http://host:port`).
    #[arg(long, conflicts_with = "no_proxy")]
    proxy: Option<Proxy>,

    /// Force direct connections even if config specifies a proxy.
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

fn spawn_ctrl_c_watcher() -> CancelSignal {
    let (tx, signal) = CancelSignal::pair();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(true);
        }
    });
    signal
}

fn apply_proxy_override(target: &mut TargetConfig, proxy: Option<Proxy>, no_proxy: bool) {
    // Explicit proxy precedence: --no-proxy > --proxy > TargetConfig.proxy > None.
    if no_proxy {
        target.proxy = None;
    } else if let Some(p) = proxy {
        target.proxy = Some(p);
    }
}

async fn run_command(args: RunArgs) -> ExitCode {
    let cancel = spawn_ctrl_c_watcher();

    if let Some(config_path) = args.config {
        return run_eval_config(
            &config_path,
            args.output_dir,
            args.proxy,
            args.no_proxy,
            args.json,
            cancel,
        )
        .await;
    }

    let target_path = args.target.expect("clap requires --config or --target");
    if args.prompt.is_empty() {
        eprintln!("error: `--target` mode requires at least one `--prompt`");
        return ExitCode::FAILURE;
    }

    run_ad_hoc_target(
        &target_path,
        &args.prompt,
        args.output_dir,
        args.proxy,
        args.no_proxy,
        args.json,
        cancel,
    )
    .await
}

async fn run_eval_config(
    config_path: &Path,
    output_dir: Option<PathBuf>,
    proxy: Option<Proxy>,
    no_proxy: bool,
    json_out: bool,
    cancel: CancelSignal,
) -> ExitCode {
    let mut eval_cfg = match EvalConfig::from_file(config_path) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    apply_proxy_override(&mut eval_cfg.target, proxy, no_proxy);

    let (provider, scrubber) = match build_provider(&eval_cfg.target, None) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let base_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let samples = match resolve_selectors(base_dir, &eval_cfg.samples) {
        Ok(list) => list,
        Err(error) => {
            eprintln!("error: {}", scrubber.scrub_str(&error.to_string()));
            return ExitCode::FAILURE;
        }
    };

    let output_root = output_dir.unwrap_or_else(default_output_dir);
    let runner = SampleRunner::new(scrubber.clone());
    let outcomes = match runner
        .run_samples(&provider, &samples, &output_root, cancel)
        .await
    {
        Ok(list) => list,
        Err(error) => {
            eprintln!("error: {}", scrubber.scrub_str(&error.to_string()));
            return ExitCode::FAILURE;
        }
    };

    let any_failed = outcomes.iter().any(|o| o.status == SampleRunStatus::Failed);

    if json_out {
        let mut payload = json!({
            "output_dir": output_root.display().to_string(),
            "provider": eval_cfg.target.provider,
            "samples": outcomes,
        });
        scrubber.scrub_value(&mut payload);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("JSON summary serialization")
        );
    } else {
        for item in &outcomes {
            let status = serde_json::to_value(item.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            match &item.error {
                Some(err) => println!(
                    "{} [{}]: {}",
                    item.sample_id,
                    status,
                    scrubber.scrub_str(err)
                ),
                None => println!("{} [{}]", item.sample_id, status),
            }
        }
    }

    if any_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn run_ad_hoc_target(
    target_path: &Path,
    prompts: &[String],
    output_dir: Option<PathBuf>,
    proxy: Option<Proxy>,
    no_proxy: bool,
    json_out: bool,
    cancel: CancelSignal,
) -> ExitCode {
    let mut config = match TargetConfig::from_file(target_path) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    apply_proxy_override(&mut config, proxy, no_proxy);

    let (provider, scrubber) = match build_provider(&config, None) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let run_dir = output_dir.unwrap_or_else(default_output_dir);
    let runner = SampleRunner::new(scrubber.clone());
    let outcome = runner
        .run_prompts(&provider, prompts, &run_dir, cancel)
        .await;

    if json_out {
        let mut payload = json!({
            "output_dir": run_dir.display().to_string(),
            "session": outcome.sessions.first(),
            "sessions": outcome.sessions,
            "turns": outcome.turns,
            "status": outcome.status,
            "error": outcome.error,
        });
        scrubber.scrub_value(&mut payload);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("JSON summary serialization")
        );
    } else {
        for turn in &outcome.turns {
            if let Some(text) = &turn.last_message {
                println!("{}", scrubber.scrub_str(text));
            }
        }
        if let Some(err) = &outcome.error {
            eprintln!("error: {}", scrubber.scrub_str(err));
        }
    }

    if outcome.status == SampleRunStatus::Failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
