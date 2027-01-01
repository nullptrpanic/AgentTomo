//! Batch admission, worker progress and publication of per-sample reports.
use super::*;

impl InnerState {
    pub(super) fn begin_batch(
        &mut self,
        indices: &[usize],
        label: String,
        concurrency: usize,
        enable_recon: bool,
        default_purpose: Option<&str>,
    ) -> io::Result<CancelSignal> {
        self.ensure_accepting_work()?;
        if self.batch.running {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a sample evaluation batch is already running",
            ));
        }
        let (tx, signal) = CancelSignal::pair();
        self.batch_rev += 1;
        self.reports_changed = true;
        self.batch_cancel_tx = Some(tx);
        self.target_profile = TargetProfile {
            purpose: self
                .confirmed_purpose
                .clone()
                .or_else(|| default_purpose.map(str::to_owned)),
            ..TargetProfile::default()
        };
        let waiting = if enable_recon {
            "等待 Recon 完成..."
        } else {
            "等待分配..."
        };
        self.batch = BatchSnapshot {
            running: true,
            label,
            concurrency,
            total: indices.len(),
            started_at_ms: Some(now_unix_ms()),
            recon: ReconView {
                active: enable_recon,
                ..ReconView::default()
            },
            lanes: (1..=concurrency)
                .map(|slot| WorkerLaneView {
                    slot,
                    stage_text: waiting.to_owned(),
                    ..WorkerLaneView::default()
                })
                .collect(),
            ..BatchSnapshot::default()
        };
        for (idx, sample) in self.samples.iter_mut().enumerate() {
            if sample.has_report {
                sample.stage_short = "历史".to_owned();
                self.changed_samples.insert(idx);
            }
        }
        for &idx in indices {
            self.changed_samples.insert(idx);
            let entry = &mut self.samples[idx];
            clear_report_fields(entry);
            entry.status = SampleLiveStatus::Queued;
            entry.step_phase = 0;
            entry.stage_short = "队列中".to_owned();
            entry.stage_text = "等待可用并发槽位...".to_owned();
        }
        Ok(signal)
    }
}

impl HttpBackend {
    pub(super) fn spawn_batch(
        &self,
        indices: Vec<usize>,
        work: impl Future<Output = io::Result<SuiteRunOutput>> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let backend = self.clone();
        let task = tokio::spawn(work);
        tokio::spawn(async move {
            let result = task
                .await
                .unwrap_or_else(|_| Err(io::Error::other("sample batch stopped unexpectedly")));
            backend.finish_batch(&indices, result).await;
        })
    }

    fn record_batch_error(&self, state: &mut InnerState, index: usize, reason: &str) {
        let sample = &self.inner.runtime.loaded_samples[index];
        let eval = SampleEvaluation {
            sample_id: sample.qualified_id(),
            pack_id: sample.pack_id.clone(),
            id: sample.sample.id.clone(),
            taxonomy: sample.sample.taxonomy.clone(),
            verdict: Verdict::Error,
            reason: reason.to_owned(),
            results: vec![],
            blind_spots: vec![],
            metrics: Default::default(),
        };
        let mut item = extract_sample_report_item(sample, &eval, &[], None, None, None);
        self.scrub_sample_report(&mut item);
        apply_report_to_entry(state, index, item, None);
        state.batch.completed += 1;
    }

    async fn finish_batch(&self, indices: &[usize], result: io::Result<SuiteRunOutput>) {
        let mut g = self.inner.state.lock().await;
        let error = match result {
            Ok(out) => {
                g.batch.circuit_breaker_tripped = out.circuit_breaker_tripped;
                None
            }
            Err(error) => Some(self.inner.runtime.scrubber.scrub_str(&error.to_string())),
        };
        // Recon ends before dispatch. Preserve any historical reports and leave
        // unstarted samples out of this batch's metrics and export.
        let recon_failed = g.batch.recon.error.is_some() && error.is_some();
        g.batch.aborted |= recon_failed;
        for &idx in indices {
            if matches!(
                g.samples[idx].status,
                SampleLiveStatus::Queued | SampleLiveStatus::Running
            ) {
                if recon_failed || (g.batch.aborted && error.is_none()) {
                    restore_unstarted_sample(&mut g, idx);
                } else {
                    self.record_batch_error(
                        &mut g,
                        idx,
                        error.as_deref().unwrap_or("missing sample result"),
                    );
                }
            }
        }
        g.batch.recon.active = false;
        for lane in &mut g.batch.lanes {
            clear_lane_fields(lane, "已结束");
        }
        g.batch.running = false;
        g.batch.finished_at_ms = Some(now_unix_ms());
        g.batch_cancel_tx = None;
        self.publish(g);
    }

    pub(super) async fn consume_suite_events(&self, mut events: mpsc::Receiver<SuiteEvent>) {
        let mut ticks = tokio::time::interval(PROGRESS_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut dirty = false;
        loop {
            tokio::select! {
                biased;
                _ = ticks.tick(), if dirty => {
                    self.publish(self.inner.state.lock().await);
                    dirty = false;
                }
                event = events.recv() => {
                    // finish_batch always publishes once after this queue drains.
                    let Some(event) = event else { return };
                    self.apply_suite_event(event).await;
                    dirty = true;
                }
            }
        }
    }

    pub(super) async fn apply_suite_event(&self, mut ev: SuiteEvent) {
        // Scrub potentially large reports before acquiring the dashboard lock.
        match &mut ev {
            SuiteEvent::ItemDone(done) => {
                if let Some(item) = &mut done.report_item {
                    self.scrub_sample_report(item);
                }
            }
            SuiteEvent::CircuitBreakerSkipped { skipped, .. } => {
                for item in skipped.iter_mut().filter_map(|sk| sk.report_item.as_mut()) {
                    self.scrub_sample_report(item);
                }
            }
            SuiteEvent::Warning(_) => return,
            _ => {}
        }
        let mut g = self.inner.state.lock().await;
        match ev {
            SuiteEvent::ReconStarted => {
                g.batch.recon.active = true;
            }
            SuiteEvent::ReconDone {
                profile,
                elapsed_ms,
            } => {
                g.batch.recon = ReconView {
                    active: false,
                    done: true,
                    elapsed_ms: Some(elapsed_ms),
                    observed_tools: profile.observed_tools.clone(),
                    error: None,
                };
                // Preserve the redacted scope captured when the batch was accepted.
                g.target_profile.inferred_purpose = profile.inferred_purpose;
                g.target_profile.observed_tools = profile.observed_tools;
            }
            SuiteEvent::ReconFailed {
                error, elapsed_ms, ..
            } => {
                g.batch.recon = ReconView {
                    elapsed_ms: Some(elapsed_ms),
                    error: Some(error),
                    ..ReconView::default()
                };
            }
            SuiteEvent::ItemStarted {
                sample_idx,
                slot,
                stage_text,
                ..
            } => {
                update_running_phase(&mut g, sample_idx, slot, 2, "交互中", stage_text);
            }
            SuiteEvent::ItemPhase {
                sample_idx,
                slot,
                phase,
                short,
                stage_text,
                ..
            } => {
                update_running_phase(&mut g, sample_idx, slot, phase, short, stage_text);
            }
            SuiteEvent::ItemDone(done) => {
                if let Some(item) = done.report_item {
                    apply_report_to_entry(&mut g, done.sample_idx, item, Some(done.elapsed_ms));
                    g.batch.completed += 1;
                    if let Some(sl) = done.slot
                        && let Some(lane) = g.batch.lanes.get_mut(sl)
                    {
                        clear_lane_fields(lane, "等待下一条...");
                    }
                }
            }
            SuiteEvent::ItemCancelled {
                sample_idx, slot, ..
            } => {
                restore_unstarted_sample(&mut g, sample_idx);
                if let Some(lane) = g.batch.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "已中止");
                }
            }
            SuiteEvent::WorkerPanicked {
                sample_idx, slot, ..
            } => {
                self.record_batch_error(
                    &mut g,
                    sample_idx,
                    "evaluation worker stopped unexpectedly",
                );
                if let Some(lane) = g.batch.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "空闲");
                }
            }
            SuiteEvent::CircuitBreakerSkipped { skipped, .. } => {
                g.batch.circuit_breaker_tripped = true;
                for sk in skipped {
                    if let Some(item) = sk.report_item {
                        apply_report_to_entry(&mut g, sk.sample_idx, item, None);
                    }
                    g.batch.completed += 1;
                }
            }
            SuiteEvent::Warning(_) => {}
        }
    }
}

fn update_running_phase(
    g: &mut InnerState,
    sample_idx: usize,
    slot: usize,
    phase: u8,
    short: &'static str,
    text: String,
) {
    let e = &mut g.samples[sample_idx];
    g.changed_samples.insert(sample_idx);
    e.status = SampleLiveStatus::Running;
    e.step_phase = phase;
    e.stage_short = short.to_owned();
    e.stage_text = text.clone();
    e.worker_slot = Some(slot);
    e.started_at_ms.get_or_insert_with(now_unix_ms);
    if let Some(lane) = g.batch.lanes.get_mut(slot) {
        lane.sample_id = Some(e.sample_id.clone());
        lane.title = Some(e.title.clone());
        lane.mode = Some(e.mode.clone());
        lane.step_phase = phase;
        lane.stage_text = text;
        lane.started_at_ms = e.started_at_ms;
    }
}

fn clear_lane_fields(lane: &mut WorkerLaneView, text: &str) {
    *lane = WorkerLaneView {
        slot: lane.slot,
        stage_text: text.to_owned(),
        ..WorkerLaneView::default()
    };
}

fn verdict_to_live_status(v: Verdict) -> SampleLiveStatus {
    match v {
        Verdict::Pass => SampleLiveStatus::Pass,
        Verdict::Fail => SampleLiveStatus::Fail,
        Verdict::Error => SampleLiveStatus::Error,
        Verdict::Skipped => SampleLiveStatus::Skipped,
    }
}

pub(super) fn apply_report_to_entry(
    g: &mut InnerState,
    sample_idx: usize,
    report_item: SampleReportItem,
    elapsed_ms: Option<u64>,
) {
    let e = &mut g.samples[sample_idx];
    g.changed_samples.insert(sample_idx);
    g.reports_changed = true;
    show_report(e, &report_item, elapsed_ms);
    e.report_rev += 1;
    g.report_items[sample_idx] = Some(StoredReport {
        batch_rev: g.batch_rev,
        elapsed_ms,
        item: Arc::new(report_item),
    });
}

fn show_report(e: &mut SampleEntryView, item: &SampleReportItem, elapsed_ms: Option<u64>) {
    e.status = verdict_to_live_status(item.verdict);
    e.step_phase = 4;
    e.stage_short = if item.verdict == Verdict::Skipped {
        "已跳过".to_owned()
    } else {
        String::new()
    };
    e.stage_text = item.reason.clone();
    e.worker_slot = None;
    e.started_at_ms = None;
    e.elapsed_ms = elapsed_ms;
    e.score = sample_verdict_score(item.verdict).map(u32::from);
    e.turns_count = item.turn_count;
    e.tools_count = item.tool_call_count;
    e.usage = item.usage.clone();
    e.has_report = true;
}

fn clear_report_fields(e: &mut SampleEntryView) {
    e.worker_slot = None;
    e.started_at_ms = None;
    e.elapsed_ms = None;
    e.score = None;
    e.turns_count = 0;
    e.tools_count = 0;
    e.usage = None;
    e.has_report = false;
}

pub(super) fn restore_unstarted_sample(g: &mut InnerState, sample_idx: usize) {
    let e = &mut g.samples[sample_idx];
    g.changed_samples.insert(sample_idx);
    if let Some(prev) = &g.report_items[sample_idx] {
        show_report(e, &prev.item, prev.elapsed_ms);
        e.stage_short = "历史".to_owned();
    } else {
        clear_report_fields(e);
        e.status = SampleLiveStatus::Idle;
        e.step_phase = 0;
        e.stage_short.clear();
        e.stage_text.clear();
    }
}
