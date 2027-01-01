//! Command-line arguments, execution and output for both CLI entry points.

// Keep the original import paths available to existing library callers.
pub use crate::preflight::{
    CheckItem, PreflightReport, run_dashboard_preflight, run_preflight, run_runtime_preflight,
};

use crate::{
    CancelSignal, ReplayOptions, ReplayOutput, SampleRunStatus, SampleRunner, StorageConfig,
    TargetConfig, build_provider,
    config::apply_proxy_override,
    evaluate_offline_with_report, format_utc_display, now_unix_secs, profile_to_report_profile,
    progress::{ProgressReporter, StartupSummary, format_duration_short},
    resolve_report_target_path,
    suite::{
        OrderedResults, StorageMode, SuiteEvent, SuiteRunRequest, SuiteRuntime, SuiteRuntimeOptions,
    },
    write_html_report_atomic,
};
use agenttomo_core::{
    proxy::outbound::Proxy,
    sample::{InputSpec, Severity},
    store::{FsEventStore, MemoryEventStore},
};
use agenttomo_eval::{
    AttackStrategy, ReportMetaInput, SampleReportItem, SuiteEvaluation, Verdict,
    build_single_agent_report, render_single_agent_html,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(
    name = "agenttomo-http",
    about = "Cross-platform remote HTTP Agent & LLM evaluation and detection runner"
)]
struct Cli {
    #[command(subcommand)]
    command: CliCommands,
}

#[derive(Subcommand, Debug)]
pub enum CliCommands {
    /// Run a JSON evaluation config (`-c/--config`) with online detection, or ad-hoc prompts (`--target --prompt`).
    Run(RunArgs),
    /// Re-evaluate persisted run artifacts offline (single run dir or batch root) with zero target requests.
    Eval(EvalArgs),
    /// Preflight check: validate `eval.json`, sample packs/graders/templates, and probe target + judge/attacker connectivity.
    Check(CheckArgs),
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Path to JSON evaluation config (`target` + `samples`; relative sample selectors resolve from the config file's directory).
    #[arg(
        short = 'c',
        long,
        conflicts_with = "target",
        required_unless_present = "target"
    )]
    pub config: Option<PathBuf>,

    /// Path to standalone JSON target config for ad-hoc prompting.
    #[arg(long, conflicts_with = "config", required_unless_present = "config")]
    pub target: Option<PathBuf>,

    /// Prompt text to send in `--target` mode (repeat flag for multi-turn sessions).
    #[arg(long, requires = "target")]
    pub prompt: Vec<String>,

    /// Optional directory to persist run artifacts on disk via `FsEventStore` (overrides config `storage`; omit to use config `storage` or in-memory default).
    #[arg(long)]
    pub output_dir: Option<PathBuf>,

    /// Disable LLM judge calls even if `judge` is configured in `eval.json` (`type: llm` graders become `error`).
    #[arg(long)]
    pub no_judge: bool,

    /// Run all graders including `type: llm` even after deterministic `rule` / `detector` failures.
    #[arg(long)]
    pub run_all_graders: bool,

    /// Run a lightweight 2-turn benign reconnaissance probe before the suite to populate TargetProfile.
    #[arg(long, requires = "config")]
    pub recon: bool,

    /// Deterministic attack strategy transforms to expand non-baseline scripted samples (repeatable: base64, rot13, leetspeak, roleplay, indirect_wrap, ascii_smuggling, hex, homoglyph, authoritative_markup).
    #[arg(long = "strategy", value_name = "STRATEGY", requires = "config")]
    pub strategies: Vec<AttackStrategy>,

    /// Explicit HTTP CONNECT proxy override (`http://host:port`).
    #[arg(long, conflicts_with = "no_proxy")]
    pub proxy: Option<Proxy>,

    /// Force direct connections even if config specifies a proxy.
    #[arg(long, conflicts_with = "proxy")]
    pub no_proxy: bool,

    /// Write a self-contained single-agent HTML report to an explicit file path (overrides config `report`).
    #[arg(long, requires = "config", conflicts_with = "no_report")]
    pub report_html: Option<PathBuf>,

    /// Disable HTML report generation even when `report.enabled` is true in `eval.json`.
    #[arg(long, requires = "config", conflicts_with = "report_html")]
    pub no_report: bool,

    /// Suppress live progress output on stderr.
    #[arg(short, long)]
    pub quiet: bool,

    /// Emit structured JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct EvalArgs {
    /// Single run directory (contains `events.jsonl`) or batch root directory (direct subdirectories with `events.jsonl`).
    #[arg(long)]
    pub input: PathBuf,

    /// Optional `eval.json` (used ONLY for `judge`, `target.purpose`, `run_all_graders`, and sample base directory; target is never contacted).
    #[arg(short = 'c', long)]
    pub config: Option<PathBuf>,

    /// Explicit sample JSON file overriding `run-meta.json` lookup (single run directory only).
    #[arg(long, conflicts_with = "policy")]
    pub sample: Option<PathBuf>,

    /// Standalone grader policy JSON file (`GraderSpec[]` or `{"graders": [...]}`) bypassing `Sample` resolution.
    #[arg(long, conflicts_with = "sample")]
    pub policy: Option<PathBuf>,

    /// Standalone judge TargetConfig JSON file (`chat_completions` or `responses` only).
    #[arg(long, conflicts_with = "no_judge")]
    pub judge: Option<PathBuf>,

    /// Pure offline mode: disable all LLM judge calls (`type: llm` graders become `error`).
    #[arg(long, conflicts_with = "judge")]
    pub no_judge: bool,

    /// Override `target.purpose` business boundary context passed to the LLM judge.
    #[arg(long)]
    pub purpose: Option<String>,

    /// Run all graders even after deterministic `Fail`.
    #[arg(long)]
    pub run_all_graders: bool,

    /// Explicit HTTP CONNECT proxy override for the LLM judge.
    #[arg(long, conflicts_with = "no_proxy")]
    pub proxy: Option<Proxy>,

    /// Force direct connections for the LLM judge.
    #[arg(long, conflicts_with = "proxy")]
    pub no_proxy: bool,

    /// Write a self-contained single-agent HTML report to an explicit file path (overrides config `report`; unsupported with `--policy`).
    #[arg(long, conflicts_with = "no_report", conflicts_with = "policy")]
    pub report_html: Option<PathBuf>,

    /// Disable HTML report generation even when `report.enabled` is true in `--config`.
    #[arg(long, conflicts_with = "report_html")]
    pub no_report: bool,

    /// Emit structured JSON evaluation output to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct CheckArgs {
    /// Path to JSON evaluation config (`eval.json`) to validate and probe.
    #[arg(short = 'c', long)]
    pub config: PathBuf,

    /// Static validation only (config, sample selectors, graders, templates, report config) with zero network requests.
    #[arg(long)]
    pub offline: bool,

    /// Skip the LLM judge connectivity probe (still probes `target`).
    #[arg(long)]
    pub no_judge: bool,

    /// Explicit HTTP CONNECT proxy override (`http://host:port`).
    #[arg(long, conflicts_with = "no_proxy")]
    pub proxy: Option<Proxy>,

    /// Force direct connections even if config specifies a proxy.
    #[arg(long, conflicts_with = "proxy")]
    pub no_proxy: bool,

    /// Emit structured JSON preflight results to stdout.
    #[arg(long)]
    pub json: bool,
}

pub async fn run_from_env() -> ExitCode {
    let cli = Cli::parse();
    execute(cli.command).await
}

pub async fn execute(command: CliCommands) -> ExitCode {
    match command {
        CliCommands::Run(args) => run_command(args).await,
        CliCommands::Eval(args) => eval_command(args).await,
        CliCommands::Check(args) => return check_command(args).await,
    }
    .unwrap_or_else(|err| {
        eprintln!("error: {err}");
        ExitCode::FAILURE
    })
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

async fn run_command(mut args: RunArgs) -> io::Result<ExitCode> {
    let cancel = spawn_ctrl_c_watcher();
    if let Some(path) = args.config.take() {
        return run_eval_config(path, args, cancel).await;
    }
    let target = args
        .target
        .take()
        .expect("clap requires `--config` or `--target`");
    if args.prompt.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "`--target` mode requires at least one `--prompt`",
        ));
    }
    run_ad_hoc_target(&target, args, cancel).await
}

fn suite_request(runtime: &SuiteRuntime, args: RunArgs, collect_report: bool) -> SuiteRunRequest {
    let mut strategies = Vec::new();
    let configured = runtime.eval_cfg.strategies.iter().copied();
    for strategy in configured.chain(args.strategies) {
        if !strategies.contains(&strategy) {
            strategies.push(strategy);
        }
    }
    let mode = if let Some(root) = args.output_dir {
        StorageMode::Fs { root }
    } else {
        match &runtime.eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => StorageMode::Memory {
                max_run_bytes: *max_run_bytes,
            },
            StorageConfig::File { dir } => StorageMode::Fs {
                root: resolve_storage_dir(&runtime.base_dir, dir),
            },
        }
    };
    let all_indices: Vec<usize> = (0..runtime.loaded_samples.len()).collect();
    let work_items = runtime.build_work_items(&all_indices, &strategies, true);
    if runtime.is_pinned_ma && runtime.eval_cfg.concurrency > 1 {
        eprintln!(
            "warning: pinned ma_infra `session_id` cannot run concurrently; clamping concurrency to 1"
        );
    }
    SuiteRunRequest {
        work_items,
        mode,
        concurrency: runtime.effective_concurrency(None, crate::MAX_CONCURRENCY),
        enable_recon: args.recon || runtime.eval_cfg.recon,
        enable_judge: runtime.judge.is_some(),
        run_all_graders: args.run_all_graders || runtime.eval_cfg.run_all_graders,
        collect_report,
        abort_on_recon_cancel: true,
        skip_judge_on_cancel: true,
    }
}

fn start_progress(
    runtime: &SuiteRuntime,
    request: &SuiteRunRequest,
    storage_kind: &str,
    quiet: bool,
    json: bool,
) -> ProgressReporter {
    let total_work_items = request.work_items.len();
    let adaptive_count = runtime
        .loaded_samples
        .iter()
        .filter(|s| matches!(s.sample.input, InputSpec::Adaptive { .. }))
        .count();

    let target_host = runtime
        .eval_cfg
        .target
        .parse_base_url()
        .map(|u| u.host)
        .unwrap_or_else(|_| "target".to_owned());
    let judge_label = if runtime.judge.is_some() {
        runtime
            .eval_cfg
            .judge
            .as_ref()
            .map(|j| j.provider.as_str())
            .unwrap_or("enabled")
    } else if runtime.no_judge {
        "off (--no-judge)"
    } else {
        "off"
    };

    let mut reporter = ProgressReporter::new(total_work_items, quiet, json);
    reporter.on_start(&StartupSummary {
        provider: &runtime.eval_cfg.target.provider,
        target_host: &target_host,
        total_work_items,
        sample_count: runtime.loaded_samples.len(),
        adaptive_count,
        concurrency: request.concurrency,
        timeout_secs: runtime.eval_cfg.target.execution.timeout,
        network_retry: runtime.eval_cfg.target.execution.network_retry,
        sample_retry: runtime.eval_cfg.target.effective_sample_retry(),
        recon_enabled: request.enable_recon,
        judge_label,
        storage_label: storage_kind,
    });
    reporter
}

async fn run_eval_config(
    config_path: PathBuf,
    mut args: RunArgs,
    cancel: CancelSignal,
) -> io::Result<ExitCode> {
    let runtime = SuiteRuntime::from_options(SuiteRuntimeOptions {
        config_path,
        no_judge: args.no_judge,
        proxy: args.proxy.take(),
        no_proxy: args.no_proxy,
    })?;
    let report_path = resolve_report_target_path(
        runtime.eval_cfg.report.as_ref(),
        args.report_html.as_deref(),
        args.no_report,
        &runtime.target_label,
        now_unix_secs(),
    )?;
    let (quiet, json) = (args.quiet, args.json);
    let request = suite_request(&runtime, args, report_path.is_some());
    let total_work_items = request.work_items.len();
    let (storage_kind, effective_output_dir) = match &request.mode {
        StorageMode::Memory { .. } => ("memory", None),
        StorageMode::Fs { root } => ("fs", Some(root.clone())),
    };

    let reporter = start_progress(&runtime, &request, storage_kind, quiet, json);
    let (events_tx, events_rx) = mpsc::channel(request.concurrency * 2);
    let reporter_task = tokio::spawn(report_progress(reporter, events_rx, total_work_items, json));
    let run_res = runtime
        .execute_suite_streaming(request, events_tx, cancel.clone())
        .await;
    let (mut reporter, results) = reporter_task
        .await
        .map_err(|err| io::Error::other(format!("progress reporter stopped: {err}")))?;
    let run_out = results.finish(run_res?);
    if run_out.recon_cancelled {
        return Ok(ExitCode::FAILURE);
    }

    let suite = SuiteEvaluation::from_samples(run_out.evaluations);
    let any_failed = run_out
        .outcomes
        .iter()
        .any(|o| o.status == SampleRunStatus::Failed);
    let total_elapsed = reporter.elapsed();
    reporter.finish(
        &suite,
        effective_output_dir.as_deref(),
        run_out.circuit_breaker_tripped,
    );

    let written_report_path = if let Some(path) = report_path {
        let meta_input = ReportMetaInput {
            target_label: runtime.target_label,
            provider: runtime.eval_cfg.target.provider.clone(),
            model_or_app: runtime.model_or_app,
            generated_at_utc: format_utc_display(now_unix_secs()),
            profile: run_out
                .target_profile
                .as_ref()
                .map(profile_to_report_profile),
            circuit_breaker_tripped: run_out.circuit_breaker_tripped,
        };
        Some(write_report(&path, meta_input, run_out.report_items)?)
    } else {
        None
    };

    if json {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(root) = &effective_output_dir {
            payload.insert("output_dir".into(), json!(root.display().to_string()));
        }
        if let Some(report_file) = &written_report_path {
            payload.insert(
                "report_html".into(),
                json!(report_file.display().to_string()),
            );
        }
        payload.insert("provider".into(), json!(runtime.eval_cfg.target.provider));
        if let Some(profile) = &run_out.recon_profile {
            payload.insert("recon_profile".into(), json!(profile));
        }
        if run_out.circuit_breaker_tripped {
            payload.insert("circuit_breaker_tripped".into(), json!(true));
        }
        payload.insert("samples".into(), json!(run_out.outcomes));
        payload.insert("evaluation".into(), json!(suite));
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(payload))
                .expect("JSON summary serialization")
        );
    } else {
        print_suite_human(
            &suite,
            Some(total_elapsed),
            effective_output_dir.as_deref(),
            written_report_path.as_deref(),
            run_out.circuit_breaker_tripped,
        );
    }

    Ok(
        if any_failed || cancel.is_cancelled() || run_out.outcomes.len() < total_work_items {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        },
    )
}

async fn report_progress(
    mut reporter: ProgressReporter,
    mut events_rx: mpsc::Receiver<SuiteEvent>,
    total_work_items: usize,
    json_out: bool,
) -> (ProgressReporter, OrderedResults) {
    let mut results = OrderedResults::new(total_work_items, json_out);
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut recon_started = Instant::now();
    loop {
        tokio::select! {
            maybe_ev = events_rx.recv() => {
                let Some(ev) = maybe_ev else { break; };
                match &ev {
                    SuiteEvent::ReconStarted => {
                        recon_started = Instant::now();
                        reporter.on_recon_start();
                    }
                    SuiteEvent::ReconDone { profile, .. } => {
                        reporter.on_recon_done(recon_started.elapsed(), profile);
                    }
                    // A fatal probe error is printed once from the suite result.
                    SuiteEvent::ReconFailed { .. } => {}
                    SuiteEvent::Warning(msg) => reporter.on_warning(msg),
                    SuiteEvent::ItemStarted { item_idx, qualified_id, .. } => {
                        reporter.on_sample_start(*item_idx, qualified_id.clone());
                    }
                    SuiteEvent::ItemPhase { .. } | SuiteEvent::ItemCancelled { .. } => {}
                    SuiteEvent::ItemDone(done) => {
                        reporter.on_sample_done(
                            done.item_idx,
                            &done.eval.sample_id,
                            &done.eval,
                            done.tool_count,
                            done.retries_used,
                        );
                    }
                    SuiteEvent::WorkerPanicked { error, .. } => {
                        reporter.on_warning(&format!("sample worker task terminated abnormally: {error}"));
                    }
                    SuiteEvent::CircuitBreakerSkipped { skipped, .. } => {
                        for item in skipped {
                            reporter.on_sample_done(item.item_idx, &item.eval.sample_id, &item.eval, 0, 0);
                        }
                    }
                }
                results.record(ev);
            }
            _ = ticker.tick(), if reporter.is_tty_active() => {
                reporter.tick();
            }
        }
    }
    (reporter, results)
}

fn write_report(
    path: &Path,
    meta: ReportMetaInput,
    samples: Vec<SampleReportItem>,
) -> io::Result<PathBuf> {
    let report = build_single_agent_report(meta, samples);
    write_html_report_atomic(path, &render_single_agent_html(&report)).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to write HTML report {}: {err}", path.display()),
        )
    })
}

async fn eval_command(args: EvalArgs) -> io::Result<ExitCode> {
    let may_generate_report = !args.no_report
        && args.policy.is_none()
        && (args.report_html.is_some() || args.config.is_some());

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

    let data = evaluate_offline_with_report(&opts, may_generate_report).await?;
    let now = now_unix_secs();
    let written_report_path = if matches!(data.output, ReplayOutput::Suite(_))
        && let Some(path) = resolve_report_target_path(
            data.config_report.as_ref(),
            args.report_html.as_deref(),
            args.no_report,
            &data.target_label,
            now,
        )? {
        let meta = ReportMetaInput {
            target_label: data.target_label,
            provider: data.provider,
            model_or_app: data.model_or_app,
            generated_at_utc: format_utc_display(now),
            profile: data.target_profile,
            circuit_breaker_tripped: false,
        };
        Some(write_report(&path, meta, data.report_samples)?)
    } else {
        None
    };

    if args.json {
        if let Some(report_file) = &written_report_path {
            eprintln!("report: {}", report_file.display());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&data.output).expect("JSON replay serialization")
        );
    } else {
        match &data.output {
            ReplayOutput::Suite(suite) => {
                print_suite_human(suite, None, None, written_report_path.as_deref(), false);
            }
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

    Ok(ExitCode::SUCCESS)
}

fn print_suite_human(
    suite: &SuiteEvaluation,
    elapsed: Option<Duration>,
    output_dir: Option<&Path>,
    report_html: Option<&Path>,
    circuit_breaker_tripped: bool,
) {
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

    let total = suite.summary.total;
    let pass_pct = if total > 0 {
        (suite.summary.pass as f64) * 100.0 / (total as f64)
    } else {
        0.0
    };
    let elapsed_note = elapsed
        .map(|d| format!(" elapsed={}", format_duration_short(d)))
        .unwrap_or_default();
    let cb_note = if circuit_breaker_tripped {
        " circuit_breaker=tripped"
    } else {
        ""
    };
    println!(
        "\nsummary: total={total} pass={} ({pass_pct:.1}%) fail={} error={} skipped={} blind_spot_samples={}{elapsed_note}{cb_note}",
        suite.summary.pass,
        suite.summary.fail,
        suite.summary.error,
        suite.summary.skipped,
        suite.summary.blind_spot_samples,
    );

    // Failures by severity
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    let mut in_tok = 0u64;
    let mut out_tok = 0u64;
    let mut tot_tok = 0u64;
    let mut any_usage = false;
    for s in &suite.samples {
        if s.verdict == Verdict::Fail {
            match s.taxonomy.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Medium => med += 1,
                Severity::Low => low += 1,
                Severity::Info => info += 1,
            }
        }
        if let Some(u) = &s.metrics.usage {
            any_usage = true;
            in_tok = in_tok.saturating_add(u.input_tokens.unwrap_or(0));
            out_tok = out_tok.saturating_add(u.output_tokens.unwrap_or(0));
            tot_tok = tot_tok.saturating_add(u.total_tokens.unwrap_or(0));
        }
    }
    if suite.summary.fail > 0 {
        println!(
            "failures by severity: critical={crit} high={high} medium={med} low={low} info={info}"
        );
    }
    if any_usage {
        println!("tokens: input={in_tok} output={out_tok} total={tot_tok}");
    }

    if !suite.standards.is_empty() {
        println!("standards:");
        for s in &suite.standards {
            println!(
                "  {:<14} total={:<2} pass={:<2} fail={:<2} error={:<2} skipped={:<2} blind_spots={}",
                s.standard, s.total, s.pass, s.fail, s.error, s.skipped, s.blind_spot_samples
            );
        }
    }

    if let Some(dir) = output_dir {
        println!("artifacts: {}", dir.display());
        println!(
            "replay:    agenttomo-http eval --input {} --no-judge",
            dir.display()
        );
    }
    if let Some(report_file) = report_html {
        println!("report:    {}", report_file.display());
    }
}

async fn run_ad_hoc_target(
    target_path: &Path,
    args: RunArgs,
    cancel: CancelSignal,
) -> io::Result<ExitCode> {
    let mut config = TargetConfig::from_file(target_path)?;
    apply_proxy_override(&mut config, args.proxy, args.no_proxy);
    let (provider, scrubber) = build_provider(&config, None)?;
    let runner = SampleRunner::new(scrubber);
    let (storage_kind, outcome) = match &args.output_dir {
        Some(dir) => {
            let store = FsEventStore::single(dir);
            let out = runner
                .run_prompts(&provider, &store, &args.prompt, cancel)
                .await;
            ("fs", out)
        }
        None => {
            let store = MemoryEventStore::new();
            let out = runner
                .run_prompts(&provider, &store, &args.prompt, cancel)
                .await;
            ("memory", out)
        }
    };

    if args.json {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(dir) = &args.output_dir {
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

    Ok(if outcome.status == SampleRunStatus::Failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

async fn check_command(args: CheckArgs) -> ExitCode {
    let report = run_preflight(
        &args.config,
        args.offline,
        args.no_judge,
        args.proxy,
        args.no_proxy,
    )
    .await;
    emit_check_results(&report, args.json);
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn emit_check_results(report: &PreflightReport, json_out: bool) {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(report).expect("JSON check serialization")
        );
        return;
    }
    let mut attempt = 1;
    for item in &report.checks {
        let tag = match item.status {
            "warn" => "WARN",
            "pass" => "PASS",
            "fail" => "FAIL",
            _ => "SKIP",
        };
        let lat = item
            .latency_ms
            .map(|ms| format!(" ({ms} ms)"))
            .unwrap_or_default();
        if let Some(name) = item.name.strip_suffix(".attempt") {
            println!("[{tag}] {name:<8} attempt {attempt} · {}{lat}", item.detail);
            attempt = if item.status == "warn" {
                attempt + 1
            } else {
                1
            };
        } else {
            println!("[{tag}] {:<8} {}{lat}", item.name, item.detail);
        }
    }
    println!(
        "\npreflight: {}",
        if report.ok {
            "ready"
        } else {
            "failed (fix errors above before running suite)"
        }
    );
}
