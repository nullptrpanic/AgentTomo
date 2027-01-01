//! Unified offline Replay evaluator (`agenttomo-http eval`) supporting both
//! single run directories and batch roots with zero target requests.
//!
//! Security boundaries enforced here:
//! - Never constructs or contacts `target.base_url` (even when `--config eval.json` is passed).
//! - Rejects symlinks on input directory, child run directories, and policy files.
//! - Resolves `run-meta.json.path` strictly via `agenttomo_core::sample::resolve_selectors`
//!   (forbidding absolute paths, `..` traversal, wildcards, and symlink escapes) and
//!   cross-checks loaded `pack_id` + `sample_id` against `run-meta.json`.

use std::{
    fs,
    io,
    path::{Path, PathBuf},
};

use agenttomo_core::{
    proxy::outbound::Proxy,
    sample::{
        GraderSpec, InputSpec, LoadedSample, MAX_SAMPLE_FILE_BYTES, load_sample_file,
        resolve_selectors, validate_graders,
    },
    store::{EVENTS_FILE, LoadedRun, RunMeta, load_run},
};
use agenttomo_eval::{
    AttackStrategy, BlindSpot, EvalContext, EvalEngine, EventsEvaluation, ExecutionDisposition,
    ReportProfile, SampleEvaluation, SampleReportItem, SuiteEvaluation, TemplateContext,
    extract_sample_report_item, resolve_graders_templates, resolve_sample_templates,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::{EvalConfig, ReportConfig, TargetConfig, apply_proxy_override},
    judge::HttpLlmJudge,
    report_io::{derive_target_display, load_report_profile_from_dir},
};

/// Options controlling offline Replay (`agenttomo-http eval`).
#[derive(Clone, Debug)]
pub struct ReplayOptions {
    pub input_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    pub sample_path: Option<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub judge_path: Option<PathBuf>,
    pub no_judge: bool,
    pub purpose: Option<String>,
    pub run_all_graders: bool,
    pub proxy: Option<Proxy>,
    pub no_proxy: bool,
}

/// Evaluation result for one run directory evaluated via a standalone `--policy`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRunEvaluation {
    pub run_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<RunMeta>,
    pub evaluation: EventsEvaluation,
}

/// Output produced by [`evaluate_offline`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReplayOutput {
    /// Sample-backed replay (single run or batch root) yielding a full `SuiteEvaluation`.
    Suite(SuiteEvaluation),
    /// Standalone `--policy <graders.json>` replay (zero `Sample` coupling).
    Policy { runs: Vec<PolicyRunEvaluation> },
}

/// Extended output returned by [`evaluate_offline_with_report`], pairing
/// [`ReplayOutput`] with optional bounded report items and target display metadata.
#[derive(Clone, Debug)]
pub struct ReplayWithReportData {
    pub output: ReplayOutput,
    pub report_samples: Vec<SampleReportItem>,
    pub provider: String,
    pub target_label: String,
    pub model_or_app: String,
    pub target_profile: Option<ReportProfile>,
    pub config_report: Option<ReportConfig>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PolicyFile {
    List(Vec<GraderSpec>),
    Object { graders: Vec<GraderSpec> },
}

/// Load and validate a standalone grader policy JSON file (`GraderSpec[]` or
/// `{"graders": GraderSpec[]}`), rejecting symlinks and oversized files.
pub fn load_policy_file(path: &Path) -> io::Result<Vec<GraderSpec>> {
    let bytes = agenttomo_core::store::read_regular_bounded(path, MAX_SAMPLE_FILE_BYTES).map_err(
        |err| {
            let kind = if err.to_string().contains("symlinked") {
                io::ErrorKind::PermissionDenied
            } else {
                err.kind()
            };
            io::Error::new(
                kind,
                format!("cannot read policy file {}: {err}", path.display()),
            )
        },
    )?;

    let parsed: PolicyFile = serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid policy file {} at line {}, column {}: {err}",
                path.display(),
                err.line(),
                err.column()
            ),
        )
    })?;
    let graders = match parsed {
        PolicyFile::List(list) => list,
        PolicyFile::Object { graders } => graders,
    };
    validate_graders(&graders).map_err(|errors| {
        let joined = errors
            .into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid grader policy {}: {joined}", path.display()),
        )
    })?;
    Ok(graders)
}

/// Auto-detect whether `input_dir` is a single run directory (contains `events.jsonl`)
/// or a batch root directory (direct child subdirectories containing `events.jsonl`).
pub fn discover_run_dirs(input_dir: &Path) -> io::Result<(bool, Vec<PathBuf>)> {
    let meta = fs::symlink_metadata(input_dir).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "cannot access input directory {}: {err}",
                input_dir.display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "symlinked input directory is forbidden: {}",
                input_dir.display()
            ),
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("input path is not a directory: {}", input_dir.display()),
        ));
    }

    let direct_events = input_dir.join(EVENTS_FILE);
    match fs::symlink_metadata(&direct_events) {
        Ok(ev_meta) => {
            if ev_meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "symlinked `{EVENTS_FILE}` is forbidden in {}",
                        input_dir.display()
                    ),
                ));
            }
            if ev_meta.is_file() {
                return Ok((false, vec![input_dir.to_path_buf()]));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut run_dirs = Vec::new();
    for entry_res in fs::read_dir(input_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        if entry_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("symlinked subdirectory is forbidden: {}", path.display()),
            ));
        }
        if !entry_meta.is_dir() {
            continue;
        }
        let child_events = path.join(EVENTS_FILE);
        match fs::symlink_metadata(&child_events) {
            Ok(ev_meta) => {
                if ev_meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "symlinked `{EVENTS_FILE}` is forbidden in {}",
                            path.display()
                        ),
                    ));
                }
                if ev_meta.is_file() {
                    run_dirs.push(path);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    run_dirs.sort();
    if run_dirs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no `{EVENTS_FILE}` found directly in {} or its direct subdirectories",
                input_dir.display()
            ),
        ));
    }
    Ok((true, run_dirs))
}

fn resolve_run_sample(base_dir: &Path, meta: &RunMeta, run_dir: &Path) -> io::Result<LoadedSample> {
    let raw_path = meta
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{}: `run-meta.json` missing `path`; pass `--sample` or `--policy` explicitly",
                    run_dir.display()
                ),
            )
        })?;
    if raw_path.contains('*') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: `run-meta.json` path `{raw_path}` must not contain wildcards",
                run_dir.display()
            ),
        ));
    }
    if Path::new(raw_path).is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: `run-meta.json` path `{raw_path}` must be relative",
                run_dir.display()
            ),
        ));
    }

    let mut resolved = resolve_selectors(base_dir, &[raw_path.to_owned()]).map_err(|err| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: failed to safely resolve sample `{raw_path}` from {}: {err}",
                run_dir.display(),
                base_dir.display()
            ),
        )
    })?;
    let loaded = resolved.pop().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{}: sample `{raw_path}` resolved to zero samples",
                run_dir.display()
            ),
        )
    })?;

    if let Some(expected_pack) = meta.pack_id.as_deref()
        && loaded.pack_id != expected_pack
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: sample pack_id mismatch (`run-meta.json` has `{expected_pack}`, file has `{}`)",
                run_dir.display(),
                loaded.pack_id
            ),
        ));
    }
    if let Some(expected_id) = meta.sample_id.as_deref()
        && loaded.sample.id != expected_id
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: sample_id mismatch (`run-meta.json` has `{expected_id}`, file has `{}`)",
                run_dir.display(),
                loaded.sample.id
            ),
        ));
    }
    Ok(loaded)
}

fn replay_templates<'a>(
    run: &'a LoadedRun,
    purpose: Option<&'a str>,
    config: Option<&'a EvalConfig>,
) -> TemplateContext<'a> {
    TemplateContext {
        target_purpose: purpose,
        recon_tools: &[],
        vars: config.map(|cfg| &cfg.vars),
        canary_override: None,
        preset_resolved: run.meta.as_ref().map(|m| &m.resolved_vars),
        strict_offline_replay: true,
    }
}

// The sample ID alone does not identify the prompt used to collect a run.
// Compare the rendered text without interpolating it into diagnostics.
fn scripted_prompts_match(
    sample: &LoadedSample,
    run: &LoadedRun,
    templates: &TemplateContext<'_>,
    strategy: Option<AttackStrategy>,
) -> bool {
    if !matches!(sample.sample.input, InputSpec::Scripted { .. }) {
        return true;
    }
    let Ok(resolved) = resolve_sample_templates(&sample.sample, &[], templates) else {
        return false;
    };
    let InputSpec::Scripted { turns } = resolved.sample.input else {
        unreachable!()
    };
    let recorded = run.turns();
    turns.len() == recorded.len()
        && turns.iter().zip(recorded).all(|(turn, event)| {
            let transformed = strategy.map(|s| s.transform_prompt(&turn.prompt));
            transformed.as_deref().unwrap_or(&turn.prompt) == event.prompt()
        })
}

fn duration_from_run(run: &LoadedRun) -> Option<u64> {
    run.meta
        .as_ref()
        .and_then(|m| m.finished_at.map(|f| f.saturating_sub(m.started_at)))
}

/// Run offline Replay against a single run directory or batch root directory
/// without ever contacting `target.base_url`.
pub async fn evaluate_offline(opts: &ReplayOptions) -> io::Result<ReplayOutput> {
    Ok(evaluate_offline_with_report(opts, false).await?.output)
}

/// Run offline Replay and optionally extract bounded, redacted [`SampleReportItem`]
/// snapshots (one per run directory, dropping raw events immediately after each
/// directory is evaluated) so callers can render a Single-Agent HTML report.
pub async fn evaluate_offline_with_report(
    opts: &ReplayOptions,
    collect_report: bool,
) -> io::Result<ReplayWithReportData> {
    if opts.sample_path.is_some() && opts.policy_path.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "`--sample` and `--policy` are mutually exclusive",
        ));
    }

    let (is_batch, run_dirs) = discover_run_dirs(&opts.input_dir)?;
    if is_batch && opts.sample_path.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "`--sample` can only be used with a single run directory; use `--policy` or `run-meta.json` resolution for batch roots",
        ));
    }

    // Load optional eval.json strictly for `judge`, `target.purpose`, `run_all_graders`,
    // `report`, and relative `base_dir` — NEVER building a target provider!
    let eval_cfg = match &opts.config_path {
        Some(path) => Some(EvalConfig::from_file(path)?),
        None => None,
    };

    let base_dir = match &opts.config_path {
        Some(path) => path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        None => std::env::current_dir()?,
    };

    let purpose = opts
        .purpose
        .clone()
        .or_else(|| eval_cfg.as_ref().and_then(|cfg| cfg.target.purpose.clone()));
    let run_all_graders =
        opts.run_all_graders || eval_cfg.as_ref().is_some_and(|cfg| cfg.run_all_graders);
    let config_report = eval_cfg.as_ref().and_then(|cfg| cfg.report.clone());

    let (judge, judge_disabled_reason) = replay_judge(opts, eval_cfg.as_ref())?;
    let engine = EvalEngine::builtin();
    let policy = opts
        .policy_path
        .as_deref()
        .map(load_policy_file)
        .transpose()?;
    let mut explicit_sample = opts
        .sample_path
        .as_deref()
        .map(|path| {
            load_sample_file(path).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to load sample {}: {err}", path.display()),
                )
            })
        })
        .transpose()?;
    let mut runs = Vec::new();
    let mut sample_evals = Vec::new();
    let mut report_samples = Vec::new();
    let mut inferred_provider = None;

    for dir in run_dirs {
        let loaded_run = load_run(&dir)?;
        if inferred_provider.is_none() {
            inferred_provider = loaded_run.meta.as_ref().and_then(|m| m.provider.clone());
        }
        let tpl_ctx = replay_templates(&loaded_run, purpose.as_deref(), eval_cfg.as_ref());
        let ctx = EvalContext {
            purpose: purpose.clone(),
            untrusted_recon_context: None,
            run_all_graders,
            total_duration_secs: duration_from_run(&loaded_run),
            judge_disabled_reason: judge_disabled_reason.clone(),
        };
        if let Some(graders) = &policy {
            let (resolved, _) = resolve_graders_templates(graders, &tpl_ctx).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{}: offline replay template resolution failed (Fail-Closed): {err}",
                        dir.display()
                    ),
                )
            })?;
            let evaluation = engine
                .evaluate_events(
                    &resolved,
                    &loaded_run.events,
                    loaded_run.status.state == "complete",
                    &ctx,
                    judge.as_ref(),
                )
                .await;
            runs.push(PolicyRunEvaluation {
                run_dir: dir.display().to_string(),
                meta: loaded_run.meta,
                evaluation,
            });
            continue;
        }

        let mut sample = match explicit_sample.take() {
            Some(s) => s,
            None => {
                let meta = loaded_run.meta.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{}: missing `run-meta.json`; pass `--sample` or `--policy` explicitly",
                            dir.display()
                        ),
                    )
                })?;
                resolve_run_sample(&base_dir, meta, &dir)?
            }
        };

        let mut eval = evaluate_historical_sample(
            &engine,
            judge.as_ref(),
            &mut sample,
            &loaded_run,
            &dir,
            &tpl_ctx,
            &ctx,
        )
        .await?;
        let strategy = dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|name| name.strip_prefix(&crate::plan::strategy_dir_prefix(&sample)))
            .and_then(|suffix| {
                suffix
                    .parse::<AttackStrategy>()
                    .ok()
                    .filter(|s| s.as_str() == suffix)
            });
        eval.sample_id = crate::plan::item_id(&sample, strategy);
        if opts.sample_path.is_none()
            && !scripted_prompts_match(&sample, &loaded_run, &tpl_ctx, strategy)
        {
            eval.blind_spots.push(BlindSpot {
                grader_id: "replay".into(),
                field: Some("input.prompt".into()),
                reason: "历史题面与当前样本不一致或无法核对。结果使用当前判据重评，请勿与原始分数直接比较。".into(),
            });
        }
        if collect_report {
            let item = extract_sample_report_item(
                &sample,
                &eval,
                &loaded_run.events,
                loaded_run.meta.as_ref(),
                None,
                strategy.map(AttackStrategy::as_str),
            );
            report_samples.push(item);
        }
        sample_evals.push(eval);
    }

    let (provider, target_label, model_or_app) =
        resolve_replay_target_meta(eval_cfg.as_ref(), inferred_provider, &opts.input_dir);
    let output = if policy.is_some() {
        ReplayOutput::Policy { runs }
    } else {
        ReplayOutput::Suite(SuiteEvaluation::from_samples(sample_evals))
    };
    let target_profile = if collect_report && policy.is_none() {
        let mut prof = load_report_profile_from_dir(&opts.input_dir);
        if let Some(p) = purpose
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let entry = prof.get_or_insert_with(ReportProfile::default);
            entry.purpose = Some(p.to_owned());
        }
        prof
    } else {
        None
    };

    Ok(ReplayWithReportData {
        output,
        report_samples,
        provider,
        target_label,
        model_or_app,
        target_profile,
        config_report,
    })
}

fn replay_judge(
    opts: &ReplayOptions,
    config: Option<&EvalConfig>,
) -> io::Result<(Option<HttpLlmJudge>, Option<String>)> {
    if opts.no_judge {
        return Ok((None, Some("disabled by --no-judge".to_owned())));
    }
    let mut judge = match &opts.judge_path {
        Some(path) => TargetConfig::from_file(path)?,
        None => match config.and_then(|cfg| cfg.judge.clone()) {
            Some(judge) => judge,
            None => return Ok((None, Some("judge target not configured".to_owned()))),
        },
    };
    apply_proxy_override(&mut judge, opts.proxy.clone(), opts.no_proxy);
    Ok((Some(HttpLlmJudge::new(&judge, None)?), None))
}

/// Never evaluate unbound graders against evidence or generate a replacement
/// canary. Missing history produces an error result without a judge call.
async fn evaluate_historical_sample(
    engine: &EvalEngine,
    judge: Option<&HttpLlmJudge>,
    sample: &mut LoadedSample,
    run: &LoadedRun,
    dir: &Path,
    templates: &TemplateContext<'_>,
    ctx: &EvalContext,
) -> io::Result<SampleEvaluation> {
    let missing = match resolve_graders_templates(&sample.effective_graders, templates) {
        Ok((graders, _)) => {
            sample.effective_graders = graders;
            None
        }
        Err(err @ agenttomo_eval::TemplateError::UnknownPlaceholder(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: {err} in graders", dir.display()),
            ));
        }
        Err(agenttomo_eval::TemplateError::MissingVariable(name)) => Some(name),
    };
    let mut evaluation = engine
        .evaluate_sample(
            sample,
            ExecutionDisposition::Executed {
                collection_complete: missing.is_none() && run.status.state == "complete",
            },
            if missing.is_some() { &[] } else { &run.events },
            ctx,
            if missing.is_some() { None } else { judge },
        )
        .await;
    if let Some(name) = missing {
        evaluation.verdict = agenttomo_eval::Verdict::Error;
        evaluation.reason = format!(
            "offline replay missing historical template variable `{{{{{name}}}}}` in run-meta.json (Fail-Closed)"
        );
    }
    Ok(evaluation)
}

fn resolve_replay_target_meta(
    eval_cfg: Option<&EvalConfig>,
    inferred_provider: Option<String>,
    input_dir: &Path,
) -> (String, String, String) {
    if let Some(cfg) = eval_cfg {
        let (label, model_or_app) = derive_target_display(&cfg.target);
        return (cfg.target.provider.clone(), label, model_or_app);
    }
    let provider = inferred_provider.unwrap_or_else(|| "unknown".to_owned());
    let dir_label = input_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("offline-replay")
        .to_owned();
    let model_or_app = format!("{provider} / {dir_label}");
    (provider, dir_label, model_or_app)
}
