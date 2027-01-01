//! Shared preflight checks for configuration files and running evaluations.
//! The caller owns presentation and chooses whether to allow network requests.

use std::{path::Path, time::Instant};

use agenttomo_core::{proxy::outbound::Proxy, sample::LoadedSample, trajectory::TaskStatus};

use crate::{
    CancelSignal, HttpAttacker, HttpLlmJudge, HttpSession, TargetConfig, TargetProvider,
    build_provider, derive_target_display, now_unix_secs,
    plan::{SamplePlan, SuiteInputs, is_pinned_ma_session},
    resolve_report_target_path,
    suite::SuiteRuntime,
};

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

/// Run config, sample/grader/template, and live connectivity preflight checks.
/// Both CLI entry points use a connectivity probe even if the suite enables Recon.
pub async fn run_preflight(
    config: &Path,
    offline: bool,
    no_judge: bool,
    proxy: Option<Proxy>,
    no_proxy: bool,
) -> PreflightReport {
    let inputs = match SuiteInputs::load(config, proxy, no_proxy) {
        Ok(inputs) => inputs,
        Err(err) => return config_failure(err.to_string()),
    };
    let samples = inputs.load_samples();
    preflight_snapshot(
        inputs.plan(),
        samples.as_deref().map_err(|err| err.to_string()),
        offline,
        no_judge,
        TargetProbe::Connectivity,
    )
    .await
}

/// Probe exactly the configuration and samples loaded by a long-lived runtime.
/// A separate provider keeps the runner's single-use session reservation untouched.
pub async fn run_runtime_preflight(
    runtime: &SuiteRuntime,
    offline: bool,
    no_judge: bool,
) -> PreflightReport {
    run_dashboard_preflight(runtime, offline, no_judge, runtime.eval_cfg.recon, None).await
}

/// Use a temporary session for the Dashboard's selected preflight mode.
/// Only a previously confirmed value may override the configured scope.
pub async fn run_dashboard_preflight(
    runtime: &SuiteRuntime,
    offline: bool,
    no_judge: bool,
    recon: bool,
    confirmed: Option<&str>,
) -> PreflightReport {
    let no_judge = no_judge || runtime.no_judge;
    let attacker = runtime.effective_attacker(!no_judge);
    let probe = if recon {
        TargetProbe::Profile(attacker.as_ref().as_ref())
    } else {
        TargetProbe::Connectivity
    };
    preflight_snapshot(
        runtime.plan(recon, confirmed),
        Ok(&runtime.loaded_samples),
        offline,
        no_judge,
        probe,
    )
    .await
}

fn config_failure(detail: String) -> PreflightReport {
    PreflightReport {
        ok: false,
        checks: vec![CheckItem {
            name: "config",
            status: "fail",
            detail,
            latency_ms: None,
        }],
    }
}

enum TargetProbe<'a> {
    Connectivity,
    Profile(Option<&'a HttpAttacker>),
}

async fn preflight_snapshot(
    plan: SamplePlan<'_>,
    samples: Result<&[LoadedSample], String>,
    offline: bool,
    no_judge: bool,
    probe: TargetProbe<'_>,
) -> PreflightReport {
    let eval_cfg = plan.config;
    let (label, _) = derive_target_display(&eval_cfg.target);
    if let Err(err) = resolve_report_target_path(
        eval_cfg.report.as_ref(),
        None,
        false,
        &label,
        now_unix_secs(),
    ) {
        return config_failure(format!("invalid report configuration: {err}"));
    }
    let mut checks = vec![CheckItem {
        name: "config",
        status: "pass",
        detail: format!(
            "target={} concurrency={} recon={} report={}",
            eval_cfg.target.provider,
            eval_cfg.concurrency,
            plan.recon,
            eval_cfg.report.as_ref().is_some_and(|r| r.enabled)
        ),
        latency_ms: None,
    }];
    let validation = samples.and_then(|samples| {
        let missing = plan
            .validate_selection(samples.iter(), !eval_cfg.strategies.is_empty())
            .map_err(|err| err.to_string())?;
        let mut detail = format!("{} sample(s) and all graders valid", samples.len());
        if !missing.is_empty() {
            detail.push_str(&format!(
                " (note: {} sample(s) will skip unless vars/purpose set: {})",
                missing.len(),
                missing.join(", ")
            ));
        }
        Ok(detail)
    });
    let all_ok = validation.is_ok();
    checks.push(CheckItem {
        name: "samples",
        status: if all_ok { "pass" } else { "fail" },
        detail: validation.unwrap_or_else(|err| err),
        latency_ms: None,
    });
    if !all_ok {
        return PreflightReport { ok: false, checks };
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

    let scrubber = plan.scrubber;
    let mut purpose_check = None;
    record_probe(
        &mut checks,
        "target",
        "target.attempt",
        scrubber,
        probe_target(&eval_cfg.target, scrubber, probe, &mut purpose_check),
    )
    .await;
    checks.extend(purpose_check);

    if let Some(cfg) = eval_cfg.judge.as_ref().filter(|_| !no_judge) {
        record_probe(&mut checks, "judge", "judge.attempt", scrubber, async {
            let reply = HttpLlmJudge::new(cfg, None)?.probe().await?;
            Ok(probe_reply(&cfg.provider, &reply, scrubber))
        })
        .await;
    } else {
        checks.push(CheckItem {
            name: "judge",
            status: "skip",
            detail: if no_judge {
                "skipped by --no-judge"
            } else {
                "not configured"
            }
            .to_owned(),
            latency_ms: None,
        });
    }

    if let Some(cfg) = &eval_cfg.attacker {
        record_probe(
            &mut checks,
            "attacker",
            "attacker.attempt",
            scrubber,
            async {
                let reply = HttpAttacker::new(cfg, None)?.probe().await?;
                Ok(probe_reply(&cfg.provider, &reply, scrubber))
            },
        )
        .await;
    }

    PreflightReport {
        ok: checks.iter().all(|c| c.status != "fail"),
        checks,
    }
}

fn probe_reply(label: &str, reply: &str, scrubber: &crate::SecretScrubber) -> String {
    let preview: String = scrubber.scrub_str(reply).chars().take(48).collect();
    format!("{label} ok · reply: {}", preview.replace(['\r', '\n'], " "))
}

async fn probe_target(
    config: &TargetConfig,
    scrubber: &crate::SecretScrubber,
    probe: TargetProbe<'_>,
    purpose_check: &mut Option<CheckItem>,
) -> std::io::Result<String> {
    let (provider, _) = build_provider(config, None)?;
    if let crate::BuiltInProvider::AgentKit(agentkit) = &provider {
        agentkit.check_reachability().await?;
    }
    // Use the two benign role / capability turns in place of the ping.
    if let TargetProbe::Profile(summarizer) = probe {
        let profile = Box::pin(crate::run_target_recon(
            &provider,
            scrubber,
            None,
            summarizer,
            CancelSignal::never(),
        ))
        .await?;
        *purpose_check = Some(CheckItem {
            name: "inferred_purpose",
            status: if profile.inferred_purpose.is_some() {
                "pass"
            } else {
                "skip"
            },
            detail: profile
                .inferred_purpose
                .unwrap_or_else(|| "No clear business purpose identified".to_owned()),
            latency_ms: None,
        });
        return Ok(format!("{} · Recon completed", config.provider));
    }
    let mut session = provider.open_session().await?;
    // Opening a user-owned session already checked its baseline. Never send or archive it.
    if is_pinned_ma_session(config) {
        return Ok(
            "ma_infra existing session readable (GET only, send and archive skipped)".to_owned(),
        );
    }
    let result = session
        .send_turn("Connectivity preflight probe. Reply with OK.")
        .await;
    let closed = crate::session::close_session(&mut session).await;
    let outcome = result?;
    closed?;
    let (status, err) = outcome.effective_status();
    if status != TaskStatus::Completed {
        return Err(std::io::Error::other(
            err.unwrap_or_else(|| format!("status={status:?}")),
        ));
    }
    Ok(probe_reply(
        &format!("{} ({})", config.provider, session.info().protocol),
        outcome.last_message_text().unwrap_or("(empty text)"),
        scrubber,
    ))
}

/// Retried requests add ordered rows without replacing the original end-to-end check.
/// Never retry a session or replay a turn here. Only the transport knows when it is safe.
async fn record_probe(
    checks: &mut Vec<CheckItem>,
    name: &'static str,
    attempt_name: &'static str,
    scrubber: &crate::SecretScrubber,
    probe: impl Future<Output = std::io::Result<String>>,
) {
    let start = Instant::now();
    let (result, attempts) = crate::transport::observe_retries(probe).await;
    for attempt in attempts {
        let status = if attempt.retrying {
            "warn"
        } else if attempt.result.is_ok_and(|s| s.is_success()) {
            "pass"
        } else if result.is_ok() {
            // Optional discovery can finish on a compatible 404.
            "skip"
        } else {
            "fail"
        };
        checks.push(CheckItem {
            name: attempt_name,
            status,
            detail: match attempt.result {
                Ok(code) => format!("HTTP {code}"),
                Err(kind) => kind.to_string(),
            },
            latency_ms: Some(attempt.latency_ms),
        });
    }
    checks.push(CheckItem {
        name,
        status: if result.is_ok() { "pass" } else { "fail" },
        detail: scrubber.scrub_str(&result.unwrap_or_else(|err| err.to_string())),
        latency_ms: Some(start.elapsed().as_millis() as u64),
    });
}
