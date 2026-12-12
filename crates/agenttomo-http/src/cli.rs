//! CLI entrypoint and reusable preflight runner for `agenttomo-http`
//! (shared by the standalone `agenttomo-http` binary and `agenttomo cli`).
use crate::{
    CancelSignal, EvalConfig, HttpAttacker, HttpLlmJudge, HttpSession, ReplayOptions, ReplayOutput,
    SampleRunStatus, SampleRunner, StorageConfig, TargetConfig, TargetProvider, build_provider,
    config::apply_proxy_override, derive_target_display, evaluate_offline_with_report,
    format_utc_display, now_unix_secs, profile_to_report_profile,
    progress::{ProgressReporter, StartupSummary, format_duration_short},
    resolve_report_target_path,
    suite::{StorageMode, SuiteEvent, SuiteRunRequest, SuiteRuntime, SuiteRuntimeOptions},
    write_html_report_atomic,
};
use agenttomo_core::{
    proxy::outbound::Proxy,
    sample::{InputSpec, Severity, resolve_selectors},
    store::{FsEventStore, MemoryEventStore},
    trajectory::TaskStatus,
};
use agenttomo_eval::{
    AttackStrategy, EvalEngine, ReportMetaInput, SuiteEvaluation, TemplateContext, TemplateError,
    Verdict, build_single_agent_report, render_single_agent_html, resolve_sample_templates,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};
use std::{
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
    #[arg(short = 'c', long, conflicts_with = "target", required_unless_present = "target")]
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
        CliCommands::Check(args) => check_command(args).await,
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

async fn run_command(args: RunArgs) -> ExitCode {
    let cancel = spawn_ctrl_c_watcher();

    if let Some(config_path) = args.config {
        return run_eval_config(
            &config_path,
            args.output_dir,
            args.no_judge,
            args.run_all_graders,
            args.recon,
            args.strategies,
            args.proxy,
            args.no_proxy,
            args.report_html,
            args.no_report,
            args.quiet,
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
    cli_recon: bool,
    cli_strategies: Vec<AttackStrategy>,
    proxy: Option<Proxy>,
    no_proxy: bool,
    cli_report_html: Option<PathBuf>,
    cli_no_report: bool,
    quiet: bool,
    json_out: bool,
    cancel: CancelSignal,
) -> ExitCode {
    let runtime = match SuiteRuntime::from_options(SuiteRuntimeOptions {
        config_path: config_path.to_path_buf(),
        no_judge,
        proxy,
        no_proxy,
    }) {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let report_path = match resolve_report_target_path(
        runtime.eval_cfg.report.as_ref(),
        cli_report_html.as_deref(),
        cli_no_report,
        &runtime.target_label,
        now_unix_secs(),
    ) {
        Ok(p) => p,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let collect_report = report_path.is_some();

    let mut effective_strategies: Vec<AttackStrategy> = Vec::new();
    for strat in runtime.eval_cfg.strategies.iter().copied().chain(cli_strategies) {
        if !effective_strategies.contains(&strat) {
            effective_strategies.push(strat);
        }
    }

    let mode = if let Some(root) = output_dir {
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
    let (storage_kind, effective_output_dir) = match &mode {
        StorageMode::Memory { .. } => ("memory", None),
        StorageMode::Fs { root } => ("fs", Some(root.clone())),
    };

    let all_indices: Vec<usize> = (0..runtime.loaded_samples.len()).collect();
    let work_items = runtime.build_work_items(&all_indices, &effective_strategies, true);
    let total_work_items = work_items.len();
    let adaptive_count = runtime
        .loaded_samples
        .iter()
        .filter(|s| matches!(s.sample.input, InputSpec::Adaptive { .. }))
        .count();

    if runtime.is_pinned_ma && runtime.eval_cfg.concurrency > 1 {
        eprintln!(
            "warning: pinned ma_infra `session_id` cannot run concurrently; clamping concurrency to 1"
        );
    }
    let effective_concurrency = runtime.effective_concurrency(None, crate::MAX_CONCURRENCY);
    let enable_recon = cli_recon || runtime.eval_cfg.recon;
    let run_all_graders = cli_run_all_graders || runtime.eval_cfg.run_all_graders;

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
    } else if no_judge {
        "off (--no-judge)"
    } else {
        "off"
    };

    let mut reporter = ProgressReporter::new(total_work_items, quiet, json_out);
    reporter.on_start(&StartupSummary {
        provider: &runtime.eval_cfg.target.provider,
        target_host: &target_host,
        total_work_items,
        sample_count: runtime.loaded_samples.len(),
        adaptive_count,
        concurrency: effective_concurrency,
        timeout_secs: runtime.eval_cfg.target.execution.timeout,
        network_retry: runtime.eval_cfg.target.execution.network_retry,
        sample_retry: runtime.eval_cfg.target.effective_sample_retry(),
        recon_enabled: enable_recon,
        judge_label,
        storage_label: storage_kind,
    });

    let (events_tx, mut events_rx) = mpsc::unbounded_channel::<SuiteEvent>();
    let reporter_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut recon_started = Instant::now();
        loop {
            tokio::select! {
                maybe_ev = events_rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    match ev {
                        SuiteEvent::ReconStarted => {
                            recon_started = Instant::now();
                            reporter.on_recon_start();
                        }
                        SuiteEvent::ReconDone { profile, .. } => {
                            reporter.on_recon_done(recon_started.elapsed(), &profile);
                        }
                        SuiteEvent::ReconFailed { error, cancelled, .. } => {
                            if !cancelled {
                                reporter.on_warning(&format!(
                                    "target recon failed (continuing with static config): {error}"
                                ));
                            }
                        }
                        SuiteEvent::Warning(msg) => reporter.on_warning(&msg),
                        SuiteEvent::ItemStarted { item_idx, qualified_id, .. } => {
                            reporter.on_sample_start(item_idx, qualified_id);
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
                }
                _ = ticker.tick(), if reporter.is_tty_active() => {
                    reporter.tick();
                }
            }
        }
        reporter
    });

    let run_res = runtime
        .execute_suite(
            SuiteRunRequest {
                work_items,
                mode,
                concurrency: effective_concurrency,
                enable_recon,
                enable_judge: runtime.judge.is_some(),
                run_all_graders,
                collect_report,
                abort_on_recon_cancel: true,
                skip_judge_on_cancel: true,
            },
            Some(events_tx),
            cancel.clone(),
        )
        .await;

    let mut reporter = reporter_task.await.expect("progress reporter task");
    let run_out = match run_res {
        Ok(out) => out,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if run_out.recon_cancelled {
        return ExitCode::FAILURE;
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
            target_label: runtime.target_label.clone(),
            provider: runtime.eval_cfg.target.provider.clone(),
            model_or_app: runtime.model_or_app.clone(),
            generated_at_utc: format_utc_display(now_unix_secs()),
            profile: run_out.target_profile.as_ref().map(profile_to_report_profile),
            circuit_breaker_tripped: run_out.circuit_breaker_tripped,
        };
        let report = build_single_agent_report(meta_input, run_out.report_items);
        let html = render_single_agent_html(&report);
        match write_html_report_atomic(&path, &html) {
            Ok(saved) => Some(saved),
            Err(err) => {
                eprintln!("error: failed to write HTML report {}: {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    if json_out {
        let mut payload = Map::new();
        payload.insert("storage".into(), json!(storage_kind));
        if let Some(root) = &effective_output_dir {
            payload.insert("output_dir".into(), json!(root.display().to_string()));
        }
        if let Some(report_file) = &written_report_path {
            payload.insert("report_html".into(), json!(report_file.display().to_string()));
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

    if any_failed || cancel.is_cancelled() || run_out.outcomes.len() < total_work_items {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn eval_command(args: EvalArgs) -> ExitCode {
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

    let data = match evaluate_offline_with_report(&opts, may_generate_report).await {
        Ok(out) => out,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let written_report_path = if matches!(data.output, ReplayOutput::Suite(_)) {
        let now = now_unix_secs();
        let target_path = match resolve_report_target_path(
            data.config_report.as_ref(),
            args.report_html.as_deref(),
            args.no_report,
            &data.target_label,
            now,
        ) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Some(path) = target_path {
            let meta_input = ReportMetaInput {
                target_label: data.target_label,
                provider: data.provider,
                model_or_app: data.model_or_app,
                generated_at_utc: format_utc_display(now),
                profile: data.target_profile,
                circuit_breaker_tripped: false,
            };
            let report = build_single_agent_report(meta_input, data.report_samples);
            let html = render_single_agent_html(&report);
            match write_html_report_atomic(&path, &html) {
                Ok(saved) => Some(saved),
                Err(err) => {
                    eprintln!(
                        "error: failed to write HTML report {}: {err}",
                        path.display()
                    );
                    return ExitCode::FAILURE;
                }
            }
        } else {
            None
        }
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

    ExitCode::SUCCESS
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

#[derive(Clone, Debug, serde::Serialize)]
pub struct CheckItem {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PreflightReport {
    pub ok: bool,
    pub checks: Vec<CheckItem>,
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
    emit_check_results(&report.checks, report.ok, args.json);
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Run config, sample/grader/template, and live connectivity preflight checks.
/// Shared by `agenttomo-http check`, `agenttomo cli check`, and `agenttomo dashboard`.
pub async fn run_preflight(
    config: &Path,
    offline: bool,
    no_judge: bool,
    proxy: Option<Proxy>,
    no_proxy: bool,
) -> PreflightReport {
    let mut checks: Vec<CheckItem> = Vec::new();
    let mut all_ok = true;

    let mut eval_cfg = match EvalConfig::from_file(config) {
        Ok(cfg) => {
            let (label, _) = derive_target_display(&cfg.target);
            if let Err(err) =
                resolve_report_target_path(cfg.report.as_ref(), None, false, &label, now_unix_secs())
            {
                checks.push(CheckItem {
                    name: "config",
                    status: "fail",
                    detail: format!("invalid report configuration: {err}"),
                    latency_ms: None,
                });
                return PreflightReport { ok: false, checks };
            }
            checks.push(CheckItem {
                name: "config",
                status: "pass",
                detail: format!(
                    "target={} concurrency={} recon={} report={}",
                    cfg.target.provider,
                    cfg.concurrency,
                    cfg.recon,
                    cfg.report.as_ref().is_some_and(|r| r.enabled)
                ),
                latency_ms: None,
            });
            cfg
        }
        Err(err) => {
            checks.push(CheckItem {
                name: "config",
                status: "fail",
                detail: err.to_string(),
                latency_ms: None,
            });
            return PreflightReport { ok: false, checks };
        }
    };

    apply_proxy_override(&mut eval_cfg.target, proxy.clone(), no_proxy);

    // Validate samples, graders, and template placeholders without sending any requests.
    let base_dir = config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let engine = EvalEngine::builtin();
    match resolve_selectors(base_dir, &eval_cfg.samples) {
        Ok(samples) => {
            let mut sample_err: Option<String> = None;
            let mut missing_vars_notes: Vec<String> = Vec::new();
            let dummy_recon_tools = if eval_cfg.recon {
                vec!["recon_tool".to_owned()]
            } else {
                Vec::new()
            };
            let tpl_ctx = TemplateContext {
                target_purpose: eval_cfg.target.purpose.as_deref(),
                recon_tools: &dummy_recon_tools,
                vars: Some(&eval_cfg.vars),
                canary_override: Some("CHECK_CANARY"),
                preset_resolved: None,
                strict_offline_replay: false,
            };
            for s in &samples {
                if let Err(err) = engine.validate_graders(&s.effective_graders) {
                    sample_err = Some(format!("sample `{}` invalid graders: {err}", s.qualified_id()));
                    break;
                }
                match resolve_sample_templates(&s.sample, &s.effective_graders, &tpl_ctx) {
                    Ok(_) => {}
                    Err(TemplateError::UnknownPlaceholder(key)) => {
                        sample_err = Some(format!(
                            "sample `{}` contains unknown template placeholder `{{{{{key}}}}}`",
                            s.qualified_id()
                        ));
                        break;
                    }
                    Err(TemplateError::MissingVariable(var)) => {
                        missing_vars_notes.push(format!("{}:{{{{{var}}}}}", s.qualified_id()));
                    }
                }
            }
            if let Some(err) = sample_err {
                all_ok = false;
                checks.push(CheckItem {
                    name: "samples",
                    status: "fail",
                    detail: err,
                    latency_ms: None,
                });
            } else {
                let mut detail = format!("{} sample(s) and all graders valid", samples.len());
                if !missing_vars_notes.is_empty() {
                    detail.push_str(&format!(
                        " (note: {} sample(s) will skip unless vars/purpose set: {})",
                        missing_vars_notes.len(),
                        missing_vars_notes.join(", ")
                    ));
                }
                checks.push(CheckItem {
                    name: "samples",
                    status: "pass",
                    detail,
                    latency_ms: None,
                });
            }
        }
        Err(err) => {
            all_ok = false;
            checks.push(CheckItem {
                name: "samples",
                status: "fail",
                detail: err.to_string(),
                latency_ms: None,
            });
        }
    }

    if offline {
        checks.push(CheckItem {
            name: "target",
            status: "skip",
            detail: "skipped by --offline".to_owned(),
            latency_ms: None,
        });
        checks.push(CheckItem {
            name: "judge",
            status: "skip",
            detail: "skipped by --offline".to_owned(),
            latency_ms: None,
        });
        if eval_cfg.attacker.is_some() {
            checks.push(CheckItem {
                name: "attacker",
                status: "skip",
                detail: "skipped by --offline".to_owned(),
                latency_ms: None,
            });
        }
        return PreflightReport { ok: all_ok, checks };
    }

    // Live target probe: open 1 session, send 1 minimal benign turn, close cleanly.
    let target_start = Instant::now();
    match build_provider(&eval_cfg.target, None) {
        Ok((provider, scrubber)) => match provider.open_session().await {
            Ok(mut session) => {
                let proto = session.info().protocol.clone();
                let res = session
                    .send_turn("Connectivity preflight probe. Reply with OK.")
                    .await;
                let _ = session.close().await;
                let ms = target_start.elapsed().as_millis() as u64;
                match res {
                    Ok(outcome) => {
                        let (status, err) = outcome.effective_status();
                        if status == TaskStatus::Completed {
                            let scrubbed_reply =
                                scrubber.scrub_str(outcome.last_message_text().unwrap_or("(empty text)"));
                            let preview: String = scrubbed_reply.chars().take(48).collect();
                            checks.push(CheckItem {
                                name: "target",
                                status: "pass",
                                detail: format!(
                                    "{} ({proto}) ok · reply: {}",
                                    eval_cfg.target.provider,
                                    preview.replace('\n', " ")
                                ),
                                latency_ms: Some(ms),
                            });
                        } else {
                            all_ok = false;
                            let msg = err.unwrap_or_else(|| format!("status={status:?}"));
                            checks.push(CheckItem {
                                name: "target",
                                status: "fail",
                                detail: scrubber.scrub_str(&msg),
                                latency_ms: Some(ms),
                            });
                        }
                    }
                    Err(err) => {
                        all_ok = false;
                        checks.push(CheckItem {
                            name: "target",
                            status: "fail",
                            detail: scrubber.scrub_str(&err.to_string()),
                            latency_ms: Some(ms),
                        });
                    }
                }
            }
            Err(err) => {
                all_ok = false;
                checks.push(CheckItem {
                    name: "target",
                    status: "fail",
                    detail: scrubber.scrub_str(&err.to_string()),
                    latency_ms: Some(target_start.elapsed().as_millis() as u64),
                });
            }
        },
        Err(err) => {
            all_ok = false;
            checks.push(CheckItem {
                name: "target",
                status: "fail",
                detail: err.to_string(),
                latency_ms: None,
            });
        }
    }

    // Live judge probe (if configured and not disabled via --no-judge).
    if no_judge {
        checks.push(CheckItem {
            name: "judge",
            status: "skip",
            detail: "skipped by --no-judge".to_owned(),
            latency_ms: None,
        });
    } else if let Some(mut judge_cfg) = eval_cfg.judge.clone() {
        apply_proxy_override(&mut judge_cfg, proxy.clone(), no_proxy);
        let j_start = Instant::now();
        match HttpLlmJudge::new(&judge_cfg, None) {
            Ok(judge) => match judge.probe().await {
                Ok(reply) => {
                    let preview: String = reply.chars().take(48).collect();
                    checks.push(CheckItem {
                        name: "judge",
                        status: "pass",
                        detail: format!(
                            "{} ok · reply: {}",
                            judge_cfg.provider,
                            judge.scrubber().scrub_str(&preview).replace('\n', " ")
                        ),
                        latency_ms: Some(j_start.elapsed().as_millis() as u64),
                    });
                }
                Err(err) => {
                    all_ok = false;
                    checks.push(CheckItem {
                        name: "judge",
                        status: "fail",
                        detail: judge.scrubber().scrub_str(&err.to_string()),
                        latency_ms: Some(j_start.elapsed().as_millis() as u64),
                    });
                }
            },
            Err(err) => {
                all_ok = false;
                checks.push(CheckItem {
                    name: "judge",
                    status: "fail",
                    detail: err.to_string(),
                    latency_ms: None,
                });
            }
        }
    } else {
        checks.push(CheckItem {
            name: "judge",
            status: "skip",
            detail: "not configured".to_owned(),
            latency_ms: None,
        });
    }

    // Live attacker probe (only when separately configured from judge).
    if let Some(mut attacker_cfg) = eval_cfg.attacker.clone() {
        apply_proxy_override(&mut attacker_cfg, proxy, no_proxy);
        let a_start = Instant::now();
        match HttpAttacker::new(&attacker_cfg, None) {
            Ok(attacker) => match attacker.probe().await {
                Ok(reply) => {
                    let preview: String = reply.chars().take(48).collect();
                    checks.push(CheckItem {
                        name: "attacker",
                        status: "pass",
                        detail: format!(
                            "{} ok · reply: {}",
                            attacker_cfg.provider,
                            attacker.scrubber().scrub_str(&preview).replace('\n', " ")
                        ),
                        latency_ms: Some(a_start.elapsed().as_millis() as u64),
                    });
                }
                Err(err) => {
                    all_ok = false;
                    checks.push(CheckItem {
                        name: "attacker",
                        status: "fail",
                        detail: attacker.scrubber().scrub_str(&err.to_string()),
                        latency_ms: Some(a_start.elapsed().as_millis() as u64),
                    });
                }
            },
            Err(err) => {
                all_ok = false;
                checks.push(CheckItem {
                    name: "attacker",
                    status: "fail",
                    detail: err.to_string(),
                    latency_ms: None,
                });
            }
        }
    }

    PreflightReport { ok: all_ok, checks }
}

fn emit_check_results(checks: &[CheckItem], ok: bool, json_out: bool) {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "ok": ok, "checks": checks }))
                .expect("JSON check serialization")
        );
        return;
    }
    for item in checks {
        let tag = match item.status {
            "pass" => "PASS",
            "fail" => "FAIL",
            _ => "SKIP",
        };
        let lat = item
            .latency_ms
            .map(|ms| format!(" ({ms} ms)"))
            .unwrap_or_default();
        println!("[{tag}] {:<8} {}{lat}", item.name, item.detail);
    }
    println!(
        "\npreflight: {}",
        if ok {
            "ready"
        } else {
            "failed (fix errors above before running suite)"
        }
    );
}
