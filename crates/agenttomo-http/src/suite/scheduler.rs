//! Admission, slot ownership and ordered results stay on the scheduler task.
use std::collections::{HashMap, VecDeque};
use tokio::task::JoinSet;

use super::{worker::Job, *};

#[derive(Default)]
struct CircuitBreaker {
    failures: u32,
}

impl CircuitBreaker {
    fn tripped(&self) -> bool {
        self.failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD
    }

    /// Only the transition to open emits a warning. A later completion from
    /// an already active worker must not re-open admission.
    fn observe(&mut self, status: &SampleRunStatus, failure: RunFailure) -> bool {
        if self.tripped() {
            return false;
        }
        match status {
            SampleRunStatus::Failed if failure.infrastructure() => self.failures += 1,
            SampleRunStatus::Completed => self.failures = 0,
            _ => {}
        }
        self.tripped()
    }
}

impl Batch {
    pub(super) async fn schedule(
        self: Arc<Self>,
        runtime: &SuiteRuntime,
        plan: &SamplePlan<'_>,
        items: Vec<SuiteWorkItem>,
        concurrency: usize,
        mut output: SuiteRunOutput,
    ) -> io::Result<SuiteRunOutput> {
        let mut results = OrderedResults::new(
            if matches!(self.sink, SuiteSink::Stream { .. }) {
                0
            } else {
                items.len()
            },
            true,
        );
        let mut queue = VecDeque::from(items);
        let mut free: VecDeque<_> = (0..concurrency).collect();
        let mut tasks = JoinSet::new();
        let mut assignments = HashMap::new();
        let mut breaker = CircuitBreaker::default();

        loop {
            while !self.cancel.is_cancelled() && !breaker.tripped() && !free.is_empty() {
                let Some(item) = queue.pop_front() else { break };
                let Some(job) = self.prepare_job(runtime, plan, item, &mut results).await? else {
                    continue;
                };
                let slot = free.pop_front().expect("available slot");
                self.sink.send(job.started(slot)).await;
                let assignment = (slot, job.item.item_idx, job.item.sample_idx);
                let handle = tasks.spawn(self.clone().run_job(job, slot));
                assignments.insert(handle.id(), assignment);
            }

            let Some(joined) = tasks.join_next_with_id().await else {
                break;
            };
            let id = match &joined {
                Ok((id, _)) => *id,
                Err(err) => err.id(),
            };
            let (slot, item_idx, sample_idx) = assignments.remove(&id).expect("assigned worker");
            free.push_back(slot);
            let event = match joined {
                Ok((_, Some((failure, done)))) => {
                    if breaker.observe(&done.outcome.status, failure) {
                        self.sink.send(SuiteEvent::Warning(format!(
                            "circuit breaker tripped after {} consecutive target execution failures; skipping remaining samples",
                            breaker.failures,
                        ))).await;
                    }
                    SuiteEvent::ItemDone(done)
                }
                Ok((_, None)) => SuiteEvent::ItemCancelled {
                    item_idx,
                    sample_idx,
                    slot,
                },
                Err(err) => SuiteEvent::WorkerPanicked {
                    item_idx,
                    sample_idx,
                    slot,
                    error: err.to_string(),
                },
            };
            self.emit_result(&mut results, event).await;
            if breaker.tripped() && !queue.is_empty() {
                self.skip_remaining(runtime, &mut queue, breaker.failures, &mut results)
                    .await;
            }
        }
        output.circuit_breaker_tripped = breaker.tripped();
        Ok(results.finish(output))
    }

    async fn emit_result(&self, results: &mut OrderedResults, event: SuiteEvent) {
        match &self.sink {
            SuiteSink::Stream { .. } => return self.sink.send(event).await,
            SuiteSink::Legacy(_) => self.sink.send(event.clone()).await,
            SuiteSink::Silent => {}
        }
        results.record(event);
    }

    async fn prepare_job(
        &self,
        runtime: &SuiteRuntime,
        plan: &SamplePlan<'_>,
        item: SuiteWorkItem,
        results: &mut OrderedResults,
    ) -> io::Result<Option<Job>> {
        let sample = &runtime.loaded_samples[item.sample_idx];
        let raw_turns = match &sample.sample.input {
            InputSpec::Scripted { turns } if self.collect_report => Some(turns.as_slice()),
            _ => None,
        };
        let tools = self
            .profile
            .as_ref()
            .map(|p| p.observed_tools.as_slice())
            .unwrap_or_default();
        let resolved = match plan.resolve(sample, tools) {
            Ok(resolved) => resolved,
            Err(TemplateError::MissingVariable(name)) => {
                let reason =
                    format!("missing required template variable `{{{{{name}}}}}` for sample");
                let skipped = self.skipped(&item, sample, reason, raw_turns).await;
                self.emit_result(
                    results,
                    SuiteEvent::ItemDone(Box::new(SuiteItemDone {
                        item_idx: item.item_idx,
                        sample_idx: item.sample_idx,
                        slot: None,
                        outcome: skipped.outcome,
                        eval: skipped.eval,
                        report_item: skipped.report_item,
                        tool_count: 0,
                        retries_used: 0,
                        elapsed_ms: 0,
                    })),
                )
                .await;
                return Ok(None);
            }
            Err(err @ TemplateError::UnknownPlaceholder(_)) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
            }
        };
        let rel_path = runtime
            .canonical_base
            .as_deref()
            .and_then(|base| relative_sample_path(base, &sample.source_path))
            .or_else(|| relative_sample_path(&runtime.base_dir, &sample.source_path));
        Ok(Some(Job {
            item,
            sample: LoadedSample {
                pack_id: sample.pack_id.clone(),
                source_path: sample.source_path.clone(),
                sample: resolved.sample,
                effective_graders: resolved.effective_graders,
            },
            vars: resolved.resolved_vars,
            raw_turns: raw_turns.map(<[_]>::to_vec),
            rel_path,
        }))
    }

    async fn skip_remaining(
        &self,
        runtime: &SuiteRuntime,
        queue: &mut VecDeque<SuiteWorkItem>,
        consecutive_failures: u32,
        results: &mut OrderedResults,
    ) {
        // Bound stream events while preserving the legacy single-event API.
        let limit = if matches!(self.sink, SuiteSink::Stream { .. }) {
            32
        } else {
            queue.len()
        };
        let reason = format!(
            "circuit breaker tripped after {consecutive_failures} consecutive target execution failures"
        );
        while !queue.is_empty() {
            let mut skipped = Vec::with_capacity(limit.min(queue.len()));
            for item in queue.drain(..limit.min(queue.len())) {
                let sample = &runtime.loaded_samples[item.sample_idx];
                skipped.push(self.skipped(&item, sample, reason.clone(), None).await);
            }
            self.emit_result(
                results,
                SuiteEvent::CircuitBreakerSkipped {
                    consecutive_failures,
                    skipped,
                },
            )
            .await;
            if self.cancel.is_cancelled() {
                break;
            }
        }
    }

    async fn skipped(
        &self,
        item: &SuiteWorkItem,
        sample: &LoadedSample,
        reason: String,
        raw_scripted_turns: Option<&[TurnSpec]>,
    ) -> SkippedSuiteItem {
        let outcome = SampleRunOutcome {
            sample_id: item.qualified_id.clone(),
            status: SampleRunStatus::Skipped,
            location: None,
            sessions: Vec::new(),
            turns: Vec::new(),
            error: Some(reason.clone()),
        };
        let mut eval = self
            .engine
            .evaluate_sample::<DisabledJudge>(
                sample,
                ExecutionDisposition::Skipped { reason },
                &[],
                &self.context,
                None,
            )
            .await;
        eval.sample_id = item.qualified_id.clone();
        let report_item = self.collect_report.then(|| {
            extract_sample_report_item(
                sample,
                &eval,
                &[],
                None,
                raw_scripted_turns,
                item.strategy.map(AttackStrategy::as_str),
            )
        });
        SkippedSuiteItem {
            item_idx: item.item_idx,
            sample_idx: item.sample_idx,
            outcome,
            eval,
            report_item,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_ignores_local_errors_resets_on_success_and_stays_open() {
        let mut breaker = CircuitBreaker::default();
        for _ in 1..DEFAULT_CIRCUIT_BREAKER_THRESHOLD {
            assert!(!breaker.observe(&SampleRunStatus::Failed, RunFailure::Unavailable));
        }
        assert!(!breaker.observe(&SampleRunStatus::Failed, RunFailure::Local));
        assert_eq!(breaker.failures, DEFAULT_CIRCUIT_BREAKER_THRESHOLD - 1);
        assert!(!breaker.observe(&SampleRunStatus::Completed, RunFailure::None));
        for _ in 1..DEFAULT_CIRCUIT_BREAKER_THRESHOLD {
            assert!(!breaker.observe(&SampleRunStatus::Failed, RunFailure::Rejected));
        }
        assert!(breaker.observe(&SampleRunStatus::Failed, RunFailure::Unavailable));
        assert!(!breaker.observe(&SampleRunStatus::Completed, RunFailure::None));
        assert!(breaker.tripped());
    }
}
