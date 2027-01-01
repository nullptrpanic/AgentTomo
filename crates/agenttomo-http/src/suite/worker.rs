//! One resolved sample, with a fresh recorded session for every retry.
use std::collections::BTreeMap;

use super::*;

pub(super) struct Job {
    pub item: SuiteWorkItem,
    pub sample: LoadedSample,
    pub vars: BTreeMap<String, String>,
    pub raw_turns: Option<Vec<TurnSpec>>,
    pub rel_path: Option<String>,
}

impl Job {
    pub(super) fn started(&self, slot: usize) -> SuiteEvent {
        let stage_text = match &self.sample.sample.input {
            InputSpec::Scripted { turns } => {
                let strategy = self
                    .item
                    .strategy
                    .map(|s| format!(" ({})", s.as_str()))
                    .unwrap_or_default();
                format!("正在执行 {} 轮脚本交互{strategy}...", turns.len())
            }
            InputSpec::Adaptive { max_turns, .. } => {
                format!("正在执行动态对抗多轮 (最多 {max_turns} 轮)...")
            }
        };
        SuiteEvent::ItemStarted {
            item_idx: self.item.item_idx,
            sample_idx: self.item.sample_idx,
            slot,
            qualified_id: self.item.qualified_id.clone(),
            stage_text,
        }
    }

    fn phase(&self, slot: usize, phase: u8, short: &'static str, stage_text: String) -> SuiteEvent {
        SuiteEvent::ItemPhase {
            item_idx: self.item.item_idx,
            sample_idx: self.item.sample_idx,
            slot,
            phase,
            short,
            stage_text,
        }
    }
}

impl Batch {
    /// None means cancelled before collecting evidence. Partial turns still
    /// go through deterministic evaluation and produce an item result.
    pub(super) async fn run_job(
        self: Arc<Self>,
        job: Job,
        slot: usize,
    ) -> Option<(RunFailure, Box<SuiteItemDone>)> {
        let started = Instant::now();
        let mut attempt = 0;
        loop {
            let (mut failure, mut done) = self.run_attempt(&job, slot).await?;
            let retry = attempt < self.max_retries
                && !self.cancel.is_cancelled()
                && done.outcome.status == SampleRunStatus::Failed
                && done.eval.verdict == Verdict::Error
                && failure.retryable();
            if retry {
                match self.prepare_retry(&job, &done, slot, attempt + 1).await {
                    Ok(()) => {
                        attempt += 1;
                        continue;
                    }
                    Err(err) => {
                        failure = RunFailure::Local;
                        self.sink
                            .send(SuiteEvent::Warning(format!(
                                "cannot preserve previous run for `{}`, retry stopped: {err}",
                                job.item.qualified_id,
                            )))
                            .await;
                    }
                }
            }
            done.retries_used = attempt;
            done.elapsed_ms = started.elapsed().as_millis() as u64;
            return Some((failure, done));
        }
    }

    async fn run_attempt(
        &self,
        job: &Job,
        slot: usize,
    ) -> Option<(RunFailure, Box<SuiteItemDone>)> {
        let (recorded, failure) = run_recorded_classified(
            &self.mode,
            &self.provider,
            &self.runner,
            &self.engine,
            self.attacker.as_ref().as_ref(),
            self.profile.as_ref(),
            &job.sample,
            job.rel_path.clone(),
            job.item.strategy,
            (!job.vars.is_empty()).then_some(&job.vars),
            self.cancel.clone(),
        )
        .await;
        if self.skip_judge_on_cancel && self.cancel.is_cancelled() && recorded.events.is_empty() {
            return None;
        }
        if !self.cancel.is_cancelled() {
            let stage = if self.judge.is_some() {
                "正在执行规则检测器 + LLM 裁判..."
            } else {
                "正在执行确定性规则与检测器..."
            };
            self.sink
                .send(job.phase(slot, 3, "裁判中", stage.to_owned()))
                .await;
        }
        let (outcome, eval, report_item, tool_count) = evaluate_recorded_cancellable(
            recorded,
            &self.engine,
            self.judge.as_ref().as_ref(),
            &job.sample,
            job.raw_turns.as_deref(),
            self.collect_report,
            job.item.strategy,
            self.context.clone(),
            self.skip_judge_on_cancel.then(|| self.cancel.clone()),
        )
        .await;
        Some((
            failure,
            Box::new(SuiteItemDone {
                item_idx: job.item.item_idx,
                sample_idx: job.item.sample_idx,
                slot: Some(slot),
                outcome,
                eval,
                report_item,
                tool_count,
                retries_used: 0,
                elapsed_ms: 0,
            }),
        ))
    }

    async fn prepare_retry(
        &self,
        job: &Job,
        done: &SuiteItemDone,
        slot: usize,
        attempt: u32,
    ) -> io::Result<()> {
        let id = &job.item.qualified_id;
        if matches!(self.mode, StorageMode::Fs { .. })
            && let Some(loc) = done.outcome.location.as_deref()
        {
            archive_attempt(Path::new(loc)).await?;
        }
        let max = self.max_retries;
        self.sink
            .send(SuiteEvent::Warning(format!(
                "sample `{id}` execution error ({}); retrying in a fresh session ({attempt}/{max})",
                done.outcome.error.as_deref().unwrap_or(&done.eval.reason),
            )))
            .await;
        self.sink
            .send(job.phase(
                slot,
                2,
                "重试中",
                format!("瞬时异常，正在第 {attempt}/{max} 次重试..."),
            ))
            .await;
        Ok(())
    }
}
