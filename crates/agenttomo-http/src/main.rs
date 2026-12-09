//! CLI for `agenttomo-http`: execute JSON sample evaluations (`--config`) or
//! ad-hoc prompt probes (`--target --prompt`) against remote HTTP Agent & LLM
//! targets. Defaults to in-memory event storage (`MemoryEventStore`); pass
//! `--output-dir <dir>` to opt into local directory persistence (`FsEventStore`).
use agenttomo_core::{proxy::outbound::Proxy, sample::resolve_selectors};
use agenttomo_http::{
    CancelSignal, EvalConfig, FsEventStore, MemoryEventStore, SampleRunStatus, SampleRunner,
    StorageConfig, TargetConfig, build_provider,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};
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

    /// Optional directory to persist run artifacts on disk via `FsEventStore` (overrides config `storage`; omit to use config `storage` or in-memory default).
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

fn resolve_storage_dir(base_dir: &Path, raw: &str) -> PathBuf {
    let dir = Path::new(raw.trim());
    if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        base_dir.join(dir)
    }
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

    let runner = SampleRunner::new(scrubber);
    // Precedence: CLI `--output-dir` > `eval.json` `storage` > default in-memory store.
    let (storage_kind, effective_output_dir, outcomes) = if let Some(root) = output_dir {
        let store = FsEventStore::batch(&root);
        let list = runner
            .run_samples(&provider, &store, &samples, Some(base_dir), cancel)
            .await;
        ("fs", Some(root), list)
    } else {
        match &eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => {
                let store = max_run_bytes
                    .map_or_else(MemoryEventStore::new, MemoryEventStore::with_max_run_bytes);
                let list = runner
                    .run_samples(&provider, &store, &samples, Some(base_dir), cancel)
                    .await;
                ("memory", None, list)
            }
            StorageConfig::File { dir } => {
                let root = resolve_storage_dir(base_dir, dir);
                let store = FsEventStore::batch(&root);
                let list = runner
                    .run_samples(&provider, &store, &samples, Some(base_dir), cancel)
                    .await;
                ("fs", Some(root), list)
            }
        }
    };

    let any_failed = outcomes.iter().any(|o| o.status == SampleRunStatus::Failed);

    if json_out {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(root) = &effective_output_dir {
            payload.insert("output_dir".into(), json!(root.display().to_string()));
        }
        payload.insert("provider".into(), json!(eval_cfg.target.provider));
        payload.insert("samples".into(), json!(outcomes));
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(payload))
                .expect("JSON summary serialization")
        );
    } else {
        for item in &outcomes {
            let status = serde_json::to_value(item.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            match &item.error {
                Some(err) => println!("{} [{}]: {}", item.sample_id, status, err),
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

    let runner = SampleRunner::new(scrubber);
    let (storage_kind, outcome) = match &output_dir {
        Some(dir) => {
            let store = FsEventStore::single(dir);
            let out = runner.run_prompts(&provider, &store, prompts, cancel).await;
            ("fs", out)
        }
        None => {
            let store = MemoryEventStore::new();
            let out = runner.run_prompts(&provider, &store, prompts, cancel).await;
            ("memory", out)
        }
    };

    if json_out {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(dir) = &output_dir {
            payload.insert("output_dir".into(), json!(dir.display().to_string()));
        }
        payload.insert("location".into(), json!(outcome.location));
        payload.insert("session".into(), json!(outcome.sessions.first()));
        payload.insert("sessions".into(), json!(outcome.sessions));
        payload.insert("turns".into(), json!(outcome.turns));
        payload.insert("status".into(), json!(outcome.status));
        payload.insert("error".into(), json!(outcome.error));
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(payload))
                .expect("JSON summary serialization")
        );
    } else {
        for turn in &outcome.turns {
            if let Some(text) = &turn.last_message {
                println!("{text}");
            }
        }
        if let Some(err) = &outcome.error {
            eprintln!("error: {err}");
        }
    }

    if outcome.status == SampleRunStatus::Failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
