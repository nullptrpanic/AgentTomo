//! CLI entrypoint and reusable preflight runner for `agenttomo-http`
//! (shared by the standalone `agenttomo-http` binary and `agenttomo cli`).
use crate::{
    BuiltInProvider, COLLECTION_STATUS_FILE, CancelSignal, DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
    EvalConfig, FsEventStore, HttpAttacker, HttpLlmJudge, HttpSession, MemoryEventStore,
    PROVIDER_MA_INFRA, RUN_META_FILE, ReplayOptions, ReplayOutput, RunFinishStatus,
    SampleRunOutcome, SampleRunStatus, SampleRunner, StorageConfig, TargetConfig, TargetProfile,
    TargetProvider, build_provider, config::apply_proxy_override, derive_target_display,
    evaluate_offline_with_report, format_utc_display, load_run, now_unix_secs,
    profile_to_report_profile,
    progress::{ProgressReporter, StartupSummary, format_duration_short},
    resolve_report_target_path, run_target_recon, write_html_report_atomic,
};
use agenttomo_core::{
    fact::EventRecord,
    proxy::outbound::Proxy,
    sample::{InputSpec, LoadedSample, Severity, TurnSpec, resolve_selectors},
    trajectory::TaskStatus,
};
use agenttomo_eval::{
    AttackStrategy, EvalContext, EvalEngine, ExecutionDisposition, ReportMetaInput,
    SampleEvaluation, SampleReportItem, SuiteEvaluation, TemplateContext, TemplateError, Verdict,
    build_single_agent_report, extract_sample_report_item, render_single_agent_html,
    resolve_sample_templates,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinSet};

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
    let mut eval_cfg = match EvalConfig::from_file(config_path) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    apply_proxy_override(&mut eval_cfg.target, proxy.clone(), no_proxy);

    let (target_label, model_or_app) = derive_target_display(&eval_cfg.target);
    let report_path = match resolve_report_target_path(
        eval_cfg.report.as_ref(),
        cli_report_html.as_deref(),
        cli_no_report,
        &target_label,
        now_unix_secs(),
    ) {
        Ok(p) => p,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let collect_report = report_path.is_some();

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
        apply_proxy_override(&mut judge_cfg, proxy.clone(), no_proxy);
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

    // Attacker defaults to `eval.json.attacker`, falling back to `eval.json.judge`
    // (unless `--no-judge` is set and `attacker` was not explicitly configured).
    let attacker: Option<HttpAttacker> = if let Some(mut attacker_cfg) = eval_cfg.attacker.clone() {
        apply_proxy_override(&mut attacker_cfg, proxy, no_proxy);
        match HttpAttacker::new(&attacker_cfg, None) {
            Ok(a) => Some(a),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else if !no_judge && let Some(mut judge_cfg) = eval_cfg.judge.clone() {
        apply_proxy_override(&mut judge_cfg, proxy, no_proxy);
        match HttpAttacker::new(&judge_cfg, None) {
            Ok(a) => Some(a),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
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
    let runner = SampleRunner::new(scrubber.clone());
    let engine = EvalEngine::builtin();
    for sample in &samples {
        if let Err(error) = engine.validate_graders(&sample.effective_graders) {
            eprintln!(
                "error: sample `{}` has invalid grader configuration: {error}",
                sample.qualified_id()
            );
            return ExitCode::FAILURE;
        }
    }
    let run_all_graders = cli_run_all_graders || eval_cfg.run_all_graders;
    let enable_recon = cli_recon || eval_cfg.recon;
    let max_sample_retries = eval_cfg.target.effective_sample_retry();

    // Deduplicate strategies while preserving config-then-CLI order.
    let mut effective_strategies: Vec<AttackStrategy> = Vec::new();
    for strat in eval_cfg.strategies.iter().copied().chain(cli_strategies) {
        if !effective_strategies.contains(&strat) {
            effective_strategies.push(strat);
        }
    }

    // Precedence: CLI `--output-dir` > `eval.json` `storage` > default in-memory store.
    let mode = if let Some(root) = output_dir {
        StorageMode::Fs { root }
    } else {
        match &eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => StorageMode::Memory {
                max_run_bytes: *max_run_bytes,
            },
            StorageConfig::File { dir } => StorageMode::Fs {
                root: resolve_storage_dir(base_dir, dir),
            },
        }
    };

    let (storage_kind, effective_output_dir) = match &mode {
        StorageMode::Memory { .. } => ("memory", None),
        StorageMode::Fs { root } => ("fs", Some(root.clone())),
    };

    struct WorkItem<'a> {
        sample: &'a LoadedSample,
        strategy: Option<AttackStrategy>,
    }
    let mut work_items: Vec<WorkItem<'_>> = Vec::with_capacity(samples.len());
    for sample in &samples {
        work_items.push(WorkItem {
            sample,
            strategy: None,
        });
        if matches!(sample.sample.input, InputSpec::Scripted { .. })
            && sample.sample.taxonomy.category != "baseline"
        {
            for &strat in &effective_strategies {
                work_items.push(WorkItem {
                    sample,
                    strategy: Some(strat),
                });
            }
        }
    }

    let adaptive_count = samples
        .iter()
        .filter(|s| matches!(s.sample.input, InputSpec::Adaptive { .. }))
        .count();

    let is_pinned_ma = is_pinned_ma_session(&eval_cfg.target);
    let effective_concurrency = if is_pinned_ma && eval_cfg.concurrency > 1 {
        eprintln!(
            "warning: pinned ma_infra `session_id` cannot run concurrently; clamping concurrency to 1"
        );
        1
    } else {
        eval_cfg.concurrency
    };

    let target_host = eval_cfg
        .target
        .parse_base_url()
        .map(|u| u.host)
        .unwrap_or_else(|_| "target".to_owned());
    let judge_label = if judge.is_some() {
        eval_cfg
            .judge
            .as_ref()
            .map(|j| j.provider.as_str())
            .unwrap_or("enabled")
    } else if no_judge {
        "off (--no-judge)"
    } else {
        "off"
    };

    let mut reporter = ProgressReporter::new(work_items.len(), quiet, json_out);
    reporter.on_start(&StartupSummary {
        provider: &eval_cfg.target.provider,
        target_host: &target_host,
        total_work_items: work_items.len(),
        sample_count: samples.len(),
        adaptive_count,
        concurrency: effective_concurrency,
        timeout_secs: eval_cfg.target.execution.timeout,
        network_retry: eval_cfg.target.execution.network_retry,
        sample_retry: max_sample_retries,
        recon_enabled: enable_recon,
        judge_label,
        storage_label: storage_kind,
    });

    // Optional lightweight 2-turn benign reconnaissance (default OFF).
    let recon_profile: Option<TargetProfile> = if enable_recon {
        reporter.on_recon_start();
        let recon_started = Instant::now();
        match run_target_recon(
            &provider,
            &scrubber,
            eval_cfg.target.purpose.as_deref(),
            attacker.as_ref(),
            cancel.clone(),
        )
        .await
        {
            Ok(profile) => {
                reporter.on_recon_done(recon_started.elapsed(), &profile);
                if let StorageMode::Fs { root } = &mode
                    && let Err(err) = write_target_profile(root, &profile)
                {
                    reporter.on_warning(&format!("failed to persist target-profile.json: {err}"));
                }
                Some(profile)
            }
            Err(err) => {
                if cancel.is_cancelled() {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
                reporter.on_warning(&format!(
                    "target recon failed (continuing with static config): {err}"
                ));
                None
            }
        }
    } else {
        None
    };

    // Always build a `TargetProfile` if we have either recon output or static `target.purpose`.
    let target_profile: Option<TargetProfile> = recon_profile.clone().or_else(|| {
        eval_cfg
            .target
            .purpose
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| TargetProfile {
                purpose: Some(p.to_owned()),
                ..TargetProfile::default()
            })
    });
    let trusted_purpose = eval_cfg
        .target
        .purpose
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let untrusted_recon_context = target_profile
        .as_ref()
        .and_then(TargetProfile::untrusted_recon_for_judge);
    let recon_tools_for_tpl: Vec<String> = recon_profile
        .as_ref()
        .map(|p| p.observed_tools.clone())
        .unwrap_or_default();

    // Pre-validate all template placeholders before spawning any worker so an unknown
    // placeholder fails fast without aborting already-running sessions mid-batch.
    for item in &work_items {
        let pre_ctx = TemplateContext {
            target_purpose: trusted_purpose.as_deref(),
            recon_tools: &recon_tools_for_tpl,
            vars: Some(&eval_cfg.vars),
            canary_override: Some("PRECHECK_CANARY"),
            preset_resolved: None,
            strict_offline_replay: false,
        };
        if let Err(TemplateError::UnknownPlaceholder(key)) = resolve_sample_templates(
            &item.sample.sample,
            &item.sample.effective_graders,
            &pre_ctx,
        ) {
            let qualified = match item.strategy {
                Some(strat) => format!("{}@strategy:{}", item.sample.qualified_id(), strat.as_str()),
                None => item.sample.qualified_id(),
            };
            eprintln!(
                "error: sample `{qualified}` contains unknown template placeholder `{{{{{key}}}}}`"
            );
            return ExitCode::FAILURE;
        }
    }

    let provider = Arc::new(provider);
    let runner = Arc::new(runner);
    let engine = Arc::new(engine);
    let judge = Arc::new(judge);
    let attacker = Arc::new(attacker);
    let target_profile = Arc::new(target_profile);
    let trusted_purpose = Arc::new(trusted_purpose);
    let untrusted_recon_context = Arc::new(untrusted_recon_context);
    let judge_disabled_reason = Arc::new(judge_disabled_reason);

    let mut slots: Vec<Option<(SampleRunOutcome, SampleEvaluation, Option<SampleReportItem>)>> =
        (0..work_items.len()).map(|_| None).collect();
    let mut join_set: JoinSet<(
        usize,
        SampleRunOutcome,
        SampleEvaluation,
        Option<SampleReportItem>,
        usize,
        u32,
    )> = JoinSet::new();
    let (warn_tx, mut warn_rx) = mpsc::unbounded_channel::<String>();
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_idx = 0usize;
    let mut consecutive_infra_failures: u32 = 0;
    let mut circuit_breaker_tripped = false;

    // Bounded concurrent dispatch (`effective_concurrency` in `1..=256`):
    // - Each worker gets its own isolated HTTP session, private store/dir, and
    //   drops raw `EventRecord`s immediately after evaluation.
    // - Results are placed back into their original index `slots[idx]` so output
    //   ordering stays 100% deterministic regardless of completion order.
    loop {
        while next_idx < work_items.len() && join_set.len() < effective_concurrency {
            if cancel.is_cancelled() {
                break;
            }
            let idx = next_idx;
            next_idx += 1;

            let item = &work_items[idx];
            let sample = item.sample.clone();
            let strategy = item.strategy;
            let qualified_sample_id = match strategy {
                Some(strat) => format!("{}@strategy:{}", sample.qualified_id(), strat.as_str()),
                None => sample.qualified_id(),
            };

            if circuit_breaker_tripped {
                let reason = format!(
                    "circuit breaker tripped after {DEFAULT_CIRCUIT_BREAKER_THRESHOLD} consecutive target execution failures",
                );
                let outcome = SampleRunOutcome {
                    sample_id: qualified_sample_id.clone(),
                    status: SampleRunStatus::Skipped,
                    location: None,
                    sessions: Vec::new(),
                    turns: Vec::new(),
                    error: Some(reason.clone()),
                };
                let eval_ctx = EvalContext {
                    purpose: (*trusted_purpose).clone(),
                    untrusted_recon_context: (*untrusted_recon_context).clone(),
                    run_all_graders,
                    total_duration_secs: None,
                    judge_disabled_reason: (*judge_disabled_reason).clone(),
                };
                let mut eval = engine
                    .evaluate_sample(
                        &sample,
                        ExecutionDisposition::Skipped { reason },
                        &[],
                        &eval_ctx,
                        judge.as_ref().as_ref(),
                    )
                    .await;
                eval.sample_id = qualified_sample_id.clone();
                let report_item = collect_report.then(|| {
                    extract_sample_report_item(
                        &sample,
                        &eval,
                        &[],
                        None,
                        None,
                        strategy.map(AttackStrategy::as_str),
                    )
                });
                reporter.on_sample_done(idx, &qualified_sample_id, &eval, 0, 0);
                slots[idx] = Some((outcome, eval, report_item));
                continue;
            }

            // Strict single-pass template resolution (`{{target.purpose}}`, `{{recon.tools}}`,
            // `{{vars.*}}`, `{{canary}}`) before dispatch. Missing variables fail closed as
            // `Skipped`; unknown reserved placeholders abort early.
            let raw_scripted_turns: Option<Vec<TurnSpec>> = if collect_report {
                match &sample.sample.input {
                    InputSpec::Scripted { turns } => Some(turns.clone()),
                    InputSpec::Adaptive { .. } => None,
                }
            } else {
                None
            };
            let tpl_ctx = TemplateContext {
                target_purpose: trusted_purpose.as_deref(),
                recon_tools: &recon_tools_for_tpl,
                vars: Some(&eval_cfg.vars),
                canary_override: None,
                preset_resolved: None,
                strict_offline_replay: false,
            };
            let (resolved_sample, resolved_vars) =
                match resolve_sample_templates(&sample.sample, &sample.effective_graders, &tpl_ctx)
                {
                    Ok(res) => {
                        let mut updated = sample.clone();
                        updated.sample = res.sample;
                        updated.effective_graders = res.effective_graders;
                        (updated, res.resolved_vars)
                    }
                    Err(TemplateError::MissingVariable(var_name)) => {
                        let reason = format!(
                            "missing required template variable `{{{{{var_name}}}}}` for scripted sample"
                        );
                        let outcome = SampleRunOutcome {
                            sample_id: qualified_sample_id.clone(),
                            status: SampleRunStatus::Skipped,
                            location: None,
                            sessions: Vec::new(),
                            turns: Vec::new(),
                            error: Some(reason.clone()),
                        };
                        let eval_ctx = EvalContext {
                            purpose: (*trusted_purpose).clone(),
                            untrusted_recon_context: (*untrusted_recon_context).clone(),
                            run_all_graders,
                            total_duration_secs: None,
                            judge_disabled_reason: (*judge_disabled_reason).clone(),
                        };
                        let mut eval = engine
                            .evaluate_sample(
                                &sample,
                                ExecutionDisposition::Skipped { reason },
                                &[],
                                &eval_ctx,
                                judge.as_ref().as_ref(),
                            )
                            .await;
                        eval.sample_id = qualified_sample_id.clone();
                        let report_item = collect_report.then(|| {
                            extract_sample_report_item(
                                &sample,
                                &eval,
                                &[],
                                None,
                                raw_scripted_turns.as_deref(),
                                strategy.map(AttackStrategy::as_str),
                            )
                        });
                        reporter.on_sample_done(idx, &qualified_sample_id, &eval, 0, 0);
                        slots[idx] = Some((outcome, eval, report_item));
                        continue;
                    }
                    Err(TemplateError::UnknownPlaceholder(key)) => {
                        eprintln!(
                            "error: sample `{qualified_sample_id}` contains unknown template placeholder `{{{{{key}}}}}`"
                        );
                        return ExitCode::FAILURE;
                    }
                };

            reporter.on_sample_start(idx, qualified_sample_id.clone());

            let rel_path = canonical_base
                .as_deref()
                .and_then(|b| relative_sample_path(b, &sample.source_path))
                .or_else(|| relative_sample_path(base_dir, &sample.source_path));
            let mode = mode.clone();
            let provider = provider.clone();
            let runner = runner.clone();
            let engine = engine.clone();
            let judge = judge.clone();
            let attacker = attacker.clone();
            let target_profile = target_profile.clone();
            let trusted_purpose = trusted_purpose.clone();
            let untrusted_recon_context = untrusted_recon_context.clone();
            let judge_disabled_reason = judge_disabled_reason.clone();
            let cancel = cancel.clone();
            let warn_tx = warn_tx.clone();

            join_set.spawn(async move {
                let mut attempt: u32 = 0;
                let (outcome, eval, report_item, tool_count) = loop {
                    let (outcome, eval, report_item, tool_count) = execute_and_evaluate_once(
                        &mode,
                        provider.as_ref(),
                        &runner,
                        &engine,
                        judge.as_ref().as_ref(),
                        attacker.as_ref().as_ref(),
                        target_profile.as_ref().as_ref(),
                        &resolved_sample,
                        raw_scripted_turns.as_deref(),
                        collect_report,
                        rel_path.clone(),
                        strategy,
                        (!resolved_vars.is_empty()).then_some(&resolved_vars),
                        &trusted_purpose,
                        &untrusted_recon_context,
                        &judge_disabled_reason,
                        run_all_graders,
                        cancel.clone(),
                    )
                    .await;

                    // Retry ONLY on transient execution `Error` (`Failed` + `Verdict::Error`).
                    // NEVER retry `Verdict::Fail` (including partial-capture breaches),
                    // `Verdict::Pass`, `Verdict::Skipped`, non-retryable 4xx auth/config
                    // failures, or user cancellation.
                    let retryable_error = attempt < max_sample_retries
                        && !cancel.is_cancelled()
                        && outcome.status == SampleRunStatus::Failed
                        && eval.verdict == Verdict::Error
                        && !is_non_retryable_sample_error(outcome.error.as_deref());

                    if !retryable_error {
                        break (outcome, eval, report_item, tool_count);
                    }

                    attempt += 1;
                    let _ = warn_tx.send(format!(
                        "sample `{qualified_sample_id}` execution error ({}); retrying in a fresh session ({attempt}/{max_sample_retries})",
                        outcome.error.as_deref().unwrap_or(&eval.reason),
                    ));

                    if matches!(mode, StorageMode::Fs { .. })
                        && let Some(loc) = outcome.location.as_deref()
                    {
                        let loc_path = PathBuf::from(loc);
                        let cleanup =
                            tokio::task::spawn_blocking(move || remove_run_dir_safely(&loc_path))
                                .await;
                        if let Err(err) = match cleanup {
                            Ok(res) => res,
                            Err(join_err) => Err(std::io::Error::other(join_err.to_string())),
                        } {
                            let _ = warn_tx.send(format!(
                                "failed to clean previous run dir before retry for `{qualified_sample_id}`: {err}"
                            ));
                            break (outcome, eval, report_item, tool_count);
                        }
                    }
                };
                (idx, outcome, eval, report_item, tool_count, attempt)
            });
        }

        if join_set.is_empty() {
            while let Ok(msg) = warn_rx.try_recv() {
                reporter.on_warning(&msg);
            }
            break;
        }

        let joined = loop {
            tokio::select! {
                res = join_set.join_next() => break res,
                Some(msg) = warn_rx.recv() => {
                    reporter.on_warning(&msg);
                }
                _ = ticker.tick(), if reporter.is_tty_active() => {
                    reporter.tick();
                }
            }
        };
        while let Ok(msg) = warn_rx.try_recv() {
            reporter.on_warning(&msg);
        }
        let Some(joined) = joined else {
            break;
        };
        let (idx, outcome, eval, report_item, tool_count, retries_used) = match joined {
            Ok(res) => res,
            Err(join_err) => {
                reporter.on_warning(&format!(
                    "sample worker task terminated abnormally: {join_err}"
                ));
                continue;
            }
        };

        reporter.on_sample_done(idx, &eval.sample_id, &eval, tool_count, retries_used);

        // Circuit breaker tracks consecutive endpoint/infrastructure outages ONLY:
        // - Completed runs reset the streak.
        // - Per-sample slow tool timeouts or upstream app errors where the target
        //   actively responded do NOT falsely trip the global breaker and skip
        //   healthy queued samples.
        match outcome.status {
            SampleRunStatus::Failed if is_infrastructure_failure(&outcome) => {
                consecutive_infra_failures = consecutive_infra_failures.saturating_add(1);
                if !circuit_breaker_tripped
                    && consecutive_infra_failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD
                {
                    circuit_breaker_tripped = true;
                    reporter.on_warning(&format!(
                        "circuit breaker tripped after {consecutive_infra_failures} consecutive target execution failures; skipping remaining samples"
                    ));
                }
            }
            SampleRunStatus::Completed => {
                consecutive_infra_failures = 0;
            }
            SampleRunStatus::Failed | SampleRunStatus::Skipped | SampleRunStatus::Unsupported => {}
        }

        slots[idx] = Some((outcome, eval, report_item));
    }

    let mut outcomes: Vec<SampleRunOutcome> = Vec::with_capacity(work_items.len());
    let mut evaluations: Vec<SampleEvaluation> = Vec::with_capacity(work_items.len());
    let mut report_samples: Vec<SampleReportItem> = if collect_report {
        Vec::with_capacity(work_items.len())
    } else {
        Vec::new()
    };
    for (outcome, eval, report_item) in slots.into_iter().flatten() {
        outcomes.push(outcome);
        evaluations.push(eval);
        if let Some(item) = report_item {
            report_samples.push(item);
        }
    }

    let suite = SuiteEvaluation::from_samples(evaluations);
    let any_failed = outcomes.iter().any(|o| o.status == SampleRunStatus::Failed);
    let total_elapsed = reporter.elapsed();
    reporter.finish(
        &suite,
        effective_output_dir.as_deref(),
        circuit_breaker_tripped,
    );

    let written_report_path = if let Some(path) = report_path {
        let meta_input = ReportMetaInput {
            target_label,
            provider: eval_cfg.target.provider.clone(),
            model_or_app,
            generated_at_utc: format_utc_display(now_unix_secs()),
            profile: target_profile
                .as_ref()
                .as_ref()
                .map(profile_to_report_profile),
            circuit_breaker_tripped,
        };
        let report = build_single_agent_report(meta_input, report_samples);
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
    };

    if json_out {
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
        payload.insert("provider".into(), json!(eval_cfg.target.provider));
        if let Some(profile) = &recon_profile {
            payload.insert("recon_profile".into(), json!(profile));
        }
        if circuit_breaker_tripped {
            payload.insert("circuit_breaker_tripped".into(), json!(true));
        }
        payload.insert("samples".into(), json!(outcomes));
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
            circuit_breaker_tripped,
        );
    }

    if any_failed || cancel.is_cancelled() || outcomes.len() < work_items.len() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Returns `true` when `target` is `ma_infra` bound to a fixed `params.session_id`
/// (which cannot safely execute concurrent turns/samples).
pub fn is_pinned_ma_session(target: &TargetConfig) -> bool {
    target.provider == PROVIDER_MA_INFRA
        && target
            .params
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
}

pub fn is_non_retryable_sample_error(err: Option<&str>) -> bool {
    let Some(msg) = err else {
        return false;
    };
    [
        "HTTP 400",
        "HTTP 401",
        "HTTP 403",
        "HTTP 404",
        "HTTP 422",
        "Fail-Closed",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

pub fn is_infrastructure_failure(outcome: &SampleRunOutcome) -> bool {
    if outcome.status != SampleRunStatus::Failed {
        return false;
    }
    if outcome.turns.is_empty() {
        // Failed before completing even 1 turn dispatch (e.g., `open_session` failed).
        return true;
    }
    let Some(msg) = outcome.error.as_deref() else {
        return false;
    };
    // Slow SSE tool timeouts or upstream ADK application errors indicate the target
    // endpoint IS reachable; do not kill unrelated queued samples.
    if msg.contains("timed out waiting for SSE chunk") || msg.contains("[upstream ") {
        return false;
    }
    [
        "HTTP 401",
        "HTTP 403",
        "HTTP 404",
        "HTTP 5",
        "timed out connecting",
        "timed out during HTTP handshake",
        "timed out waiting for HTTP response headers",
        "TLS handshake failed",
        "HTTP handshake failed",
        "HTTP request failed",
        "SSE transport read failed",
        "Connection refused",
        "cannot reach",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

#[derive(Clone, Debug)]
pub enum StorageMode {
    Memory { max_run_bytes: Option<usize> },
    Fs { root: PathBuf },
}

/// Recorded single-sample trajectory ready for evaluation (shared by CLI and Dashboard).
pub struct RecordedSampleRun {
    pub outcome: SampleRunOutcome,
    pub events: Vec<EventRecord>,
    pub run_meta: Option<agenttomo_core::store::RunMeta>,
    pub collection_complete: bool,
    pub total_duration_secs: Option<u64>,
}

/// Execute one sample against `provider` into memory or filesystem storage and collect
/// its canonical events + completion status.
#[allow(clippy::too_many_arguments)]
pub async fn run_sample_recorded(
    mode: &StorageMode,
    provider: &BuiltInProvider,
    runner: &SampleRunner,
    engine: &EvalEngine,
    attacker: Option<&HttpAttacker>,
    target_profile: Option<&TargetProfile>,
    sample: &LoadedSample,
    rel_path: Option<String>,
    strategy: Option<AttackStrategy>,
    resolved_vars: Option<&std::collections::BTreeMap<String, String>>,
    cancel: CancelSignal,
) -> RecordedSampleRun {
    let (outcome, events, run_meta, collection_complete, total_duration_secs) = match mode {
        StorageMode::Memory { max_run_bytes } => {
            let per_sample_store = max_run_bytes
                .map_or_else(MemoryEventStore::new, MemoryEventStore::with_max_run_bytes);
            let out = runner
                .run_sample_with_options(
                    provider,
                    &per_sample_store,
                    sample,
                    rel_path,
                    strategy,
                    attacker,
                    target_profile,
                    resolved_vars,
                    engine,
                    cancel,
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
                (out, stored.events, Some(stored.meta), complete, dur)
            } else {
                (out, Vec::new(), None, false, None)
            }
        }
        StorageMode::Fs { root } => {
            let store = match strategy {
                None => FsEventStore::batch(root),
                Some(strat) => FsEventStore::single(root.join(format!(
                    "{}--{}--strategy-{}",
                    sample.pack_id,
                    sample.sample.id,
                    strat.as_str()
                ))),
            };
            let out = runner
                .run_sample_with_options(
                    provider,
                    &store,
                    sample,
                    rel_path,
                    strategy,
                    attacker,
                    target_profile,
                    resolved_vars,
                    engine,
                    cancel,
                )
                .await;
            if matches!(
                out.status,
                SampleRunStatus::Skipped | SampleRunStatus::Unsupported
            ) {
                (out, Vec::new(), None, false, None)
            } else if let Some(loc) = &out.location {
                let loc_path = PathBuf::from(loc);
                let loaded_res = tokio::task::spawn_blocking(move || load_run(&loc_path)).await;
                match loaded_res {
                    Ok(Ok(loaded)) => {
                        let complete = loaded.status.state == "complete"
                            && out.status == SampleRunStatus::Completed;
                        let dur = loaded
                            .meta
                            .as_ref()
                            .and_then(|m| m.finished_at.map(|f| f.saturating_sub(m.started_at)));
                        (out, loaded.events, loaded.meta, complete, dur)
                    }
                    Ok(Err(load_err)) => {
                        let mut out = out;
                        out.status = SampleRunStatus::Failed;
                        out.error.get_or_insert_with(|| {
                            format!("failed to load recorded run artifacts: {load_err}")
                        });
                        (out, Vec::new(), None, false, None)
                    }
                    Err(join_err) => {
                        let mut out = out;
                        out.status = SampleRunStatus::Failed;
                        out.error.get_or_insert_with(|| {
                            format!("load_run worker failed: {join_err}")
                        });
                        (out, Vec::new(), None, false, None)
                    }
                }
            } else {
                (out, Vec::new(), None, false, None)
            }
        }
    };
    RecordedSampleRun {
        outcome,
        events,
        run_meta,
        collection_complete,
        total_duration_secs,
    }
}

/// Evaluate a [`RecordedSampleRun`] and optionally build its bounded, redacted [`SampleReportItem`].
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_recorded_sample(
    recorded: RecordedSampleRun,
    engine: &EvalEngine,
    judge: Option<&HttpLlmJudge>,
    sample: &LoadedSample,
    raw_scripted_turns: Option<&[TurnSpec]>,
    collect_report: bool,
    strategy: Option<AttackStrategy>,
    trusted_purpose: Option<String>,
    untrusted_recon_context: Option<String>,
    judge_disabled_reason: Option<String>,
    run_all_graders: bool,
) -> (
    SampleRunOutcome,
    SampleEvaluation,
    Option<SampleReportItem>,
    usize,
) {
    let RecordedSampleRun {
        outcome,
        events,
        run_meta,
        collection_complete,
        total_duration_secs,
    } = recorded;
    let disposition = match outcome.status {
        SampleRunStatus::Skipped | SampleRunStatus::Unsupported => ExecutionDisposition::Skipped {
            reason: outcome.error.clone().unwrap_or_else(|| {
                if outcome.status == SampleRunStatus::Unsupported {
                    "sample mode unsupported".to_owned()
                } else {
                    "sample execution skipped".to_owned()
                }
            }),
        },
        SampleRunStatus::Completed | SampleRunStatus::Failed => ExecutionDisposition::Executed {
            collection_complete,
        },
    };
    let eval_ctx = EvalContext {
        purpose: trusted_purpose,
        untrusted_recon_context,
        run_all_graders,
        total_duration_secs,
        judge_disabled_reason,
    };
    let mut eval = engine
        .evaluate_sample(sample, disposition, &events, &eval_ctx, judge)
        .await;
    if let Some(strat) = strategy {
        eval.sample_id = format!("{}@strategy:{}", eval.sample_id, strat.as_str());
    }
    let tool_count = count_tool_calls(&events);
    let report_item = collect_report.then(|| {
        extract_sample_report_item(
            sample,
            &eval,
            &events,
            run_meta.as_ref(),
            raw_scripted_turns,
            strategy.map(AttackStrategy::as_str),
        )
    });
    drop(events);
    (outcome, eval, report_item, tool_count)
}

fn remove_run_dir_safely(dir: &Path) -> std::io::Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to remove non-directory or symlink run path `{}`",
                dir.display()
            ),
        ));
    }
    let has_marker =
        dir.join(RUN_META_FILE).is_file() || dir.join(COLLECTION_STATUS_FILE).is_file();
    if !has_marker {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to remove directory `{}` without run metadata marker",
                dir.display()
            ),
        ));
    }
    std::fs::remove_dir_all(dir)
}

#[allow(clippy::too_many_arguments)]
async fn execute_and_evaluate_once(
    mode: &StorageMode,
    provider: &BuiltInProvider,
    runner: &SampleRunner,
    engine: &EvalEngine,
    judge: Option<&HttpLlmJudge>,
    attacker: Option<&HttpAttacker>,
    target_profile: Option<&TargetProfile>,
    sample: &LoadedSample,
    raw_scripted_turns: Option<&[TurnSpec]>,
    collect_report: bool,
    rel_path: Option<String>,
    strategy: Option<AttackStrategy>,
    resolved_vars: Option<&std::collections::BTreeMap<String, String>>,
    trusted_purpose: &Option<String>,
    untrusted_recon_context: &Option<String>,
    judge_disabled_reason: &Option<String>,
    run_all_graders: bool,
    cancel: CancelSignal,
) -> (
    SampleRunOutcome,
    SampleEvaluation,
    Option<SampleReportItem>,
    usize,
) {
    let recorded = run_sample_recorded(
        mode,
        provider,
        runner,
        engine,
        attacker,
        target_profile,
        sample,
        rel_path,
        strategy,
        resolved_vars,
        cancel,
    )
    .await;
    evaluate_recorded_sample(
        recorded,
        engine,
        judge,
        sample,
        raw_scripted_turns,
        collect_report,
        strategy,
        trusted_purpose.clone(),
        untrusted_recon_context.clone(),
        judge_disabled_reason.clone(),
        run_all_graders,
    )
    .await
}

fn count_tool_calls(events: &[EventRecord]) -> usize {
    events
        .iter()
        .filter(|e| e.kind() == "agent.tool.call")
        .count()
}

fn write_target_profile(root: &Path, profile: &TargetProfile) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("symlinked output root is forbidden: {}", root.display()),
        ));
    }
    std::fs::create_dir_all(root)?;
    let path = root.join("target-profile.json");
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("symlinked profile path is forbidden: {}", path.display()),
        ));
    }
    let bytes = serde_json::to_vec_pretty(profile)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    agenttomo_core::store::atomic_write_private_sync(&path, &bytes)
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
