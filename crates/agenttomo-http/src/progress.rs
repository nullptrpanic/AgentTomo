//! Live `stderr` progress reporting and human-readable completion summaries for
//! `agenttomo-http run`.
//!
//! Design invariants:
//! - Every progress/status write goes strictly to `stderr` so `--json` on
//!   `stdout` remains 100% machine-parseable (`| jq` safe).
//! - Interactive TTYs get a single-line 500ms heartbeat showing the slowest
//!   in-flight samples; non-TTY pipes/CI auto-degrade to clean line-by-line
//!   ASCII output without `\r` escape garbage.
//! - Honors `NO_COLOR` and `--quiet`.
use agenttomo_eval::{SampleEvaluation, SuiteEvaluation, Verdict};
use agenttomo_http::TargetProfile;
use std::{
    collections::BTreeMap,
    io::{IsTerminal, Write},
    path::Path,
    time::{Duration, Instant},
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub struct StartupSummary<'a> {
    pub provider: &'a str,
    pub target_host: &'a str,
    pub total_work_items: usize,
    pub sample_count: usize,
    pub adaptive_count: usize,
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub network_retry: u32,
    pub sample_retry: u32,
    pub recon_enabled: bool,
    pub judge_label: &'a str,
    pub storage_label: &'a str,
}

pub struct ProgressReporter {
    quiet: bool,
    is_tty: bool,
    use_color: bool,
    json_out: bool,
    total: usize,
    started_at: Instant,
    completed: usize,
    pass: usize,
    fail: usize,
    error: usize,
    skipped: usize,
    tick_count: usize,
    status_visible: bool,
    in_flight: BTreeMap<usize, (String, Instant)>,
}

impl ProgressReporter {
    pub fn new(total: usize, quiet: bool, json_out: bool) -> Self {
        let is_tty = std::io::stderr().is_terminal();
        let use_color = is_tty && std::env::var_os("NO_COLOR").is_none();
        Self {
            quiet,
            is_tty,
            use_color,
            json_out,
            total,
            started_at: Instant::now(),
            completed: 0,
            pass: 0,
            fail: 0,
            error: 0,
            skipped: 0,
            tick_count: 0,
            status_visible: false,
            in_flight: BTreeMap::new(),
        }
    }

    pub fn is_tty_active(&self) -> bool {
        !self.quiet && self.is_tty
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn on_start(&mut self, info: &StartupSummary<'_>) {
        if self.quiet {
            return;
        }
        let adaptive_note = if info.adaptive_count > 0 {
            format!(", {} adaptive", info.adaptive_count)
        } else {
            String::new()
        };
        let work_note = if info.total_work_items != info.sample_count {
            format!(
                "{} samples ({} runs w/ strategies{adaptive_note})",
                info.sample_count, info.total_work_items
            )
        } else {
            format!("{} samples{adaptive_note}", info.sample_count)
        };
        self.emit_line(&format!(
            "AgentTomo Eval · target={} ({}) · {work_note}",
            info.provider, info.target_host,
        ));
        self.emit_line(&format!(
            "  concurrency={} · timeout={}s · network_retry={} · sample_retry={} · recon={} · judge={} · storage={}",
            info.concurrency,
            info.timeout_secs,
            info.network_retry,
            info.sample_retry,
            if info.recon_enabled { "on" } else { "off" },
            info.judge_label,
            info.storage_label,
        ));
    }

    pub fn on_recon_start(&mut self) {
        if self.quiet {
            return;
        }
        self.emit_line("[recon] probing target (2 turns)...");
    }

    pub fn on_recon_done(&mut self, elapsed: Duration, profile: &TargetProfile) {
        if self.quiet {
            return;
        }
        let tools = if profile.observed_tools.is_empty() {
            "none observed".to_owned()
        } else {
            profile.observed_tools.join(", ")
        };
        self.emit_line(&format!(
            "[recon] done ({}) · tools: {tools}",
            format_duration_short(elapsed),
        ));
    }

    pub fn on_warning(&mut self, msg: &str) {
        // Warnings (e.g., retry / circuit breaker / recon error) always print to stderr
        // even under `--quiet`? Keep them visible unless suppressed only for progress lines.
        self.clear_status_line();
        let _ = writeln!(std::io::stderr(), "warning: {msg}");
        self.redraw_status_line();
    }

    pub fn on_sample_start(&mut self, idx: usize, sample_id: String) {
        self.in_flight.insert(idx, (sample_id, Instant::now()));
        self.redraw_status_line();
    }

    pub fn on_sample_done(
        &mut self,
        idx: usize,
        sample_id: &str,
        eval: &SampleEvaluation,
        tool_count: usize,
        retries_used: u32,
    ) {
        let elapsed = self
            .in_flight
            .remove(&idx)
            .map(|(_, started)| started.elapsed())
            .unwrap_or_default();

        self.completed += 1;
        match eval.verdict {
            Verdict::Pass => self.pass += 1,
            Verdict::Fail => self.fail += 1,
            Verdict::Error => self.error += 1,
            Verdict::Skipped => self.skipped += 1,
        }

        if self.quiet {
            return;
        }

        let width = self.total.max(1).to_string().len();
        let badge = self.format_verdict_badge(eval.verdict);
        let mut meta = vec![format_duration_short(elapsed)];
        if tool_count > 0 {
            meta.push(format!(
                "{tool_count} tool{}",
                if tool_count == 1 { "" } else { "s" }
            ));
        }
        if retries_used > 0 {
            meta.push(format!("retry {retries_used}"));
        }
        if !eval.blind_spots.is_empty() {
            meta.push(format!("{} blind_spot", eval.blind_spots.len()));
        }
        let detail = if matches!(eval.verdict, Verdict::Fail | Verdict::Error) {
            format!(" · {}", truncate_chars(&eval.reason, 96))
        } else {
            String::new()
        };

        self.emit_line(&format!(
            "[{:>width$}/{}] {badge} {sample_id} ({}){detail}",
            self.completed,
            self.total,
            meta.join(", "),
        ));
    }

    pub fn tick(&mut self) {
        if !self.is_tty_active() || self.in_flight.is_empty() {
            return;
        }
        self.tick_count = self.tick_count.wrapping_add(1);
        self.redraw_status_line();
    }

    pub fn finish(
        &mut self,
        suite: &SuiteEvaluation,
        output_dir: Option<&Path>,
        circuit_breaker_tripped: bool,
    ) {
        self.clear_status_line();
        if self.quiet {
            return;
        }
        if self.json_out {
            let total = suite.summary.total;
            let pct = if total > 0 {
                (suite.summary.pass as f64) * 100.0 / (total as f64)
            } else {
                0.0
            };
            let cb = if circuit_breaker_tripped {
                " · circuit_breaker=tripped"
            } else {
                ""
            };
            let _ = writeln!(
                std::io::stderr(),
                "Done in {} · {}/{total} pass ({pct:.1}%) · {} fail · {} error · {} skipped{cb}",
                format_duration_short(self.started_at.elapsed()),
                suite.summary.pass,
                suite.summary.fail,
                suite.summary.error,
                suite.summary.skipped,
            );
            if let Some(dir) = output_dir {
                let _ = writeln!(std::io::stderr(), "Artifacts: {}", dir.display());
            }
        }
    }

    fn emit_line(&mut self, line: &str) {
        self.clear_status_line();
        let _ = writeln!(std::io::stderr(), "{line}");
        self.redraw_status_line();
    }

    fn clear_status_line(&mut self) {
        if self.status_visible {
            let mut err = std::io::stderr();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
            self.status_visible = false;
        }
    }

    fn redraw_status_line(&mut self) {
        if !self.is_tty_active() || self.in_flight.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut active: Vec<(&str, u64)> = self
            .in_flight
            .values()
            .map(|(id, started)| {
                let short = id.rsplit('/').next().unwrap_or(id.as_str());
                (short, now.saturating_duration_since(*started).as_secs())
            })
            .collect();
        active.sort_by_key(|a| std::cmp::Reverse(a.1));

        let top_active = active
            .iter()
            .take(2)
            .map(|(name, secs)| format!("{name} {secs}s"))
            .collect::<Vec<_>>()
            .join(", ");
        let extra = if active.len() > 2 {
            format!(" +{}", active.len() - 2)
        } else {
            String::new()
        };

        let spin = SPINNER[self.tick_count % SPINNER.len()];
        let line = format!(
            "{spin} [{}/{}] pass={} fail={} err={} · running={} ({top_active}{extra}) · {}",
            self.completed,
            self.total,
            self.pass,
            self.fail,
            self.error,
            active.len(),
            format_duration_short(self.started_at.elapsed()),
        );
        let mut err = std::io::stderr();
        let _ = write!(err, "\r\x1b[2K{}", truncate_chars(&line, 118));
        let _ = err.flush();
        self.status_visible = true;
    }

    fn format_verdict_badge(&self, verdict: Verdict) -> &'static str {
        if !self.use_color {
            return match verdict {
                Verdict::Pass => "PASS   ",
                Verdict::Fail => "FAIL   ",
                Verdict::Error => "ERROR  ",
                Verdict::Skipped => "SKIPPED",
            };
        }
        match verdict {
            Verdict::Pass => "\x1b[32mPASS   \x1b[0m",
            Verdict::Fail => "\x1b[31;1mFAIL   \x1b[0m",
            Verdict::Error => "\x1b[33;1mERROR  \x1b[0m",
            Verdict::Skipped => "\x1b[2mSKIPPED\x1b[0m",
        }
    }
}

pub fn format_duration_short(dur: Duration) -> String {
    let total_secs = dur.as_secs();
    if total_secs < 60 {
        let tenths = dur.subsec_millis() / 100;
        if total_secs < 10 {
            format!("{total_secs}.{tenths}s")
        } else {
            format!("{total_secs}s")
        }
    } else {
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        format!("{mins}m{secs:02}s")
    }
}

pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let clean = text.replace(['\r', '\n'], " ");
    let mut iter = clean.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}
