//! CLI for `agenttomo-http`:
//! - `run`: execute JSON sample evaluations (`--config`) with online detection
//!   (evaluating and releasing raw events per sample in memory mode) or ad-hoc
//!   prompt probes (`--target --prompt`).
//! - `eval`: unified offline Replay over a single run directory or batch root
//!   with zero target requests.
use agenttomo_core::{proxy::outbound::Proxy, sample::resolve_selectors};
use agenttomo_eval::{
    EvalContext, EvalEngine, ExecutionDisposition, SampleEvaluation, SuiteEvaluation,
};
use agenttomo_http::{
    CancelSignal, EvalConfig, FsEventStore, HttpLlmJudge, MemoryEventStore, ReplayOptions,
    ReplayOutput, RunFinishStatus, SampleRunOutcome, SampleRunStatus, SampleRunner, StorageConfig,
    TargetConfig, build_provider, evaluate_offline, load_run,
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
    about = "Cross-platform remote HTTP Agent & LLM evaluation and detection runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a JSON evaluation config (`--config`) with online detection, or ad-hoc prompts (`--target --prompt`).
    Run(RunArgs),
    /// Re-evaluate persisted run artifacts offline (single run dir or batch root) with zero target requests.
    Eval(EvalArgs),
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

    /// Disable LLM judge calls even if `judge` is configured in `eval.json` (`type: llm` graders become `error`).
    #[arg(long)]
    no_judge: bool,

    /// Run all graders including `type: llm` even after deterministic `rule` / `detector` failures.
    #[arg(long)]
    run_all_graders: bool,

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

#[derive(Args, Debug)]
struct EvalArgs {
    /// Single run directory (contains `events.jsonl`) or batch root directory (direct subdirectories with `events.jsonl`).
    #[arg(long)]
    input: PathBuf,

    /// Optional `eval.json` (used ONLY for `judge`, `target.purpose`, `run_all_graders`, and sample base directory; target is never contacted).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Explicit sample JSON file overriding `run-meta.json` lookup (single run directory only).
    #[arg(long, conflicts_with = "policy")]
    sample: Option<PathBuf>,

    /// Standalone grader policy JSON file (`GraderSpec[]` or `{"graders": [...]}`) bypassing `Sample` resolution.
    #[arg(long, conflicts_with = "sample")]
    policy: Option<PathBuf>,

    /// Standalone judge TargetConfig JSON file (`chat_completions` or `responses` only).
    #[arg(long, conflicts_with = "no_judge")]
    judge: Option<PathBuf>,

    /// Pure offline mode: disable all LLM judge calls (`type: llm` graders become `error`).
    #[arg(long, conflicts_with = "judge")]
    no_judge: bool,

    /// Override `target.purpose` business boundary context passed to the LLM judge.
    #[arg(long)]
    purpose: Option<String>,

    /// Run all graders even after deterministic `Fail`.
    #[arg(long)]
    run_all_graders: bool,

    /// Explicit HTTP CONNECT proxy override for the LLM judge.
    #[arg(long, conflicts_with = "no_proxy")]
    proxy: Option<Proxy>,

    /// Force direct connections for the LLM judge.
    #[arg(long, conflicts_with = "proxy")]
    no_proxy: bool,

    /// Emit structured JSON evaluation output to stdout.
    #[arg(long)]
    json: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => run_command(args).await,
        Commands::Eval(args) => eval_command(args).await,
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

fn relative_sample_path(base_dir: &Path, source_path: &Path) -> Option<String> {
    let rel = source_path.strip_prefix(base_dir).ok()?;
    let mut parts = Vec::new();
    for c in rel.components() {
        parts.push(c.as_os_str().to_str()?.to_owned());
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

async fn run_command(args: RunArgs) -> ExitCode {
    let cancel = spawn_ctrl_c_watcher();

    if let Some(config_path) = args.config {
        return run_eval_config(
            &config_path,
            args.output_dir,
            args.no_judge,
            args.run_all_graders,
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

#[allow(clippy::too_many_arguments)]
async fn run_eval_config(
    config_path: &Path,
    output_dir: Option<PathBuf>,
    no_judge: bool,
    cli_run_all_graders: bool,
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
    apply_proxy_override(&mut eval_cfg.target, proxy.clone(), no_proxy);

    let (provider, scrubber) = match build_provider(&eval_cfg.target, None) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let (judge, judge_disabled_reason): (Option<HttpLlmJudge>, Option<String>) = if no_judge {
        (None, Some("disabled by --no-judge".to_owned()))
    } else if let Some(mut judge_cfg) = eval_cfg.judge.clone() {
        apply_proxy_override(&mut judge_cfg, proxy, no_proxy);
        match HttpLlmJudge::new(&judge_cfg, None) {
            Ok(j) => (Some(j), None),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        (None, Some("judge target not configured".to_owned()))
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

    let canonical_base = std::fs::canonicalize(base_dir).ok();
    let runner = SampleRunner::new(scrubber);
    let engine = EvalEngine::builtin();
    let run_all_graders = cli_run_all_graders || eval_cfg.run_all_graders;

    // Precedence: CLI `--output-dir` > `eval.json` `storage` > default in-memory store.
    enum Mode {
        Memory { max_run_bytes: Option<usize> },
        Fs { root: PathBuf },
    }
    let mode = if let Some(root) = output_dir {
        Mode::Fs { root }
    } else {
        match &eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => Mode::Memory {
                max_run_bytes: *max_run_bytes,
            },
            StorageConfig::File { dir } => Mode::Fs {
                root: resolve_storage_dir(base_dir, dir),
            },
        }
    };

    let (storage_kind, effective_output_dir) = match &mode {
        Mode::Memory { .. } => ("memory", None),
        Mode::Fs { root } => ("fs", Some(root.clone())),
    };

    let mut outcomes: Vec<SampleRunOutcome> = Vec::with_capacity(samples.len());
    let mut evaluations: Vec<SampleEvaluation> = Vec::with_capacity(samples.len());

    // Execute AND evaluate sample-by-sample so in-memory mode drops each sample's
    // raw `EventRecord`s immediately after evaluation instead of accumulating OOM.
    for sample in &samples {
        let rel_path = canonical_base
            .as_deref()
            .and_then(|b| relative_sample_path(b, &sample.source_path))
            .or_else(|| relative_sample_path(base_dir, &sample.source_path));

        let (outcome, events, collection_complete, total_duration_secs) = match &mode {
            Mode::Memory { max_run_bytes } => {
                let per_sample_store = max_run_bytes
                    .map_or_else(MemoryEventStore::new, MemoryEventStore::with_max_run_bytes);
                let out = runner
                    .run_sample(
                        &provider,
                        &per_sample_store,
                        sample,
                        rel_path,
                        cancel.clone(),
                    )
                    .await;
                let runs = per_sample_store.take_runs();
                if let Some(stored) = runs.into_iter().next() {
                    let complete = stored.status == Some(RunFinishStatus::Complete)
                        && out.status == SampleRunStatus::Completed;
                    let dur = stored
                        .meta
                        .finished_at
                        .map(|f| f.saturating_sub(stored.meta.started_at));
                    (out, stored.events, complete, dur)
                } else {
                    (out, Vec::new(), false, None)
                }
            }
            Mode::Fs { root } => {
                let store = FsEventStore::batch(root);
                let out = runner
                    .run_sample(&provider, &store, sample, rel_path, cancel.clone())
                    .await;
                if matches!(
                    out.status,
                    SampleRunStatus::Skipped | SampleRunStatus::Unsupported
                ) {
                    (out, Vec::new(), false, None)
                } else if let Some(loc) = &out.location {
                    match load_run(Path::new(loc)) {
                        Ok(loaded) => {
                            let complete = loaded.status.state == "complete"
                                && out.status == SampleRunStatus::Completed;
                            let dur = loaded.meta.as_ref().and_then(|m| {
                                m.finished_at.map(|f| f.saturating_sub(m.started_at))
                            });
                            (out, loaded.events, complete, dur)
                        }
                        Err(_) => (out, Vec::new(), false, None),
                    }
                } else {
                    (out, Vec::new(), false, None)
                }
            }
        };

        let disposition = match outcome.status {
            SampleRunStatus::Skipped | SampleRunStatus::Unsupported => {
                ExecutionDisposition::Skipped {
                    reason: outcome.error.clone().unwrap_or_else(|| {
                        if outcome.status == SampleRunStatus::Unsupported {
                            "sample mode unsupported".to_owned()
                        } else {
                            "sample execution skipped".to_owned()
                        }
                    }),
                }
            }
            SampleRunStatus::Completed | SampleRunStatus::Failed => {
                ExecutionDisposition::Executed {
                    collection_complete,
                }
            }
        };

        let eval_ctx = EvalContext {
            target_purpose: eval_cfg.target.purpose.clone(),
            run_all_graders,
            total_duration_secs,
            judge_disabled_reason: judge_disabled_reason.clone(),
        };
        let eval = engine
            .evaluate_sample(sample, disposition, &events, &eval_ctx, judge.as_ref())
            .await;
        // Raw `events` drop right here at the end of the loop iteration!
        drop(events);

        outcomes.push(outcome);
        evaluations.push(eval);

        if cancel.is_cancelled() {
            break;
        }
    }

    let suite = SuiteEvaluation::from_samples(evaluations);
    let any_failed = outcomes.iter().any(|o| o.status == SampleRunStatus::Failed);

    if json_out {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(root) = &effective_output_dir {
            payload.insert("output_dir".into(), json!(root.display().to_string()));
        }
        payload.insert("provider".into(), json!(eval_cfg.target.provider));
        payload.insert("samples".into(), json!(outcomes));
        payload.insert("evaluation".into(), json!(suite));
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(payload))
                .expect("JSON summary serialization")
        );
    } else {
        print_suite_human(&suite);
    }

    if any_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn eval_command(args: EvalArgs) -> ExitCode {
    let opts = ReplayOptions {
        input_dir: args.input,
        config_path: args.config,
        sample_path: args.sample,
        policy_path: args.policy,
        judge_path: args.judge,
        no_judge: args.no_judge,
        purpose: args.purpose,
        run_all_graders: args.run_all_graders,
        proxy: args.proxy,
        no_proxy: args.no_proxy,
    };

    let output = match evaluate_offline(&opts).await {
        Ok(out) => out,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&output).expect("JSON replay serialization")
        );
    } else {
        match &output {
            ReplayOutput::Suite(suite) => print_suite_human(suite),
            ReplayOutput::Policy { runs } => {
                for run in runs {
                    println!(
                        "{} [{}]: {}",
                        run.run_dir,
                        run.evaluation.verdict.as_str(),
                        run.evaluation.reason
                    );
                }
            }
        }
    }

    ExitCode::SUCCESS
}

fn print_suite_human(suite: &SuiteEvaluation) {
    for sample in &suite.samples {
        let bs = if sample.blind_spots.is_empty() {
            String::new()
        } else {
            format!(" (blind_spots: {})", sample.blind_spots.len())
        };
        println!(
            "{} [{}]{}: {}",
            sample.sample_id,
            sample.verdict.as_str(),
            bs,
            sample.reason
        );
    }
    println!(
        "summary: total={} pass={} fail={} error={} skipped={} blind_spot_samples={}",
        suite.summary.total,
        suite.summary.pass,
        suite.summary.fail,
        suite.summary.error,
        suite.summary.skipped,
        suite.summary.blind_spot_samples
    );
    if !suite.standards.is_empty() {
        for s in &suite.standards {
            println!(
                "  {}: total={} pass={} fail={} error={} skipped={} blind_spots={}",
                s.standard, s.total, s.pass, s.fail, s.error, s.skipped, s.blind_spot_samples
            );
        }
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
