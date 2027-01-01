#[path = "../../../tests/common/mod.rs"]
mod common;

use agenttomo_eval::{SampleEvaluation, extract_sample_report_item};

use super::batch::{apply_report_to_entry, restore_unstarted_sample};
use super::*;

fn backend() -> HttpBackend {
    let fixture = common::create_fixture("127.0.0.1:12345".parse().unwrap());
    HttpBackend::from_options(HttpBackendOptions {
        config_path: fixture.eval_path.clone(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .unwrap()
}

fn passed(backend: &HttpBackend, index: usize) -> SampleReportItem {
    let sample = &backend.inner.runtime.loaded_samples[index];
    let eval = SampleEvaluation {
        sample_id: sample.qualified_id(),
        pack_id: sample.pack_id.clone(),
        id: sample.sample.id.clone(),
        taxonomy: sample.sample.taxonomy.clone(),
        verdict: Verdict::Pass,
        reason: "prior pass".to_owned(),
        results: vec![],
        blind_spots: vec![],
        metrics: Default::default(),
    };
    extract_sample_report_item(sample, &eval, &[], None, None, None)
}

#[tokio::test]
async fn worker_panic_replaces_prior_pass_with_a_scrubbed_error_report() {
    let backend = backend();
    let mut state = backend.inner.state.lock().await;
    apply_report_to_entry(&mut state, 0, passed(&backend, 0), Some(123));
    let old_revision = state.samples[0].report_rev;
    drop(state);
    backend
        .apply_suite_event(SuiteEvent::WorkerPanicked {
            item_idx: 0,
            sample_idx: 0,
            slot: 0,
            error: format!("unexpected failure with {}", common::TEST_SECRET),
        })
        .await;
    backend.publish(backend.inner.state.lock().await);

    let item = backend.sample_report_item(0).await.unwrap();
    assert_eq!(item.verdict, Verdict::Error);
    assert_ne!(item.reason, "prior pass");
    assert!(!item.reason.contains(common::TEST_SECRET));
    let row = &backend.snapshot().samples[0];
    assert!(row.report_rev > old_revision);
    assert_eq!(row.status, SampleLiveStatus::Error);
    assert!(!row.stage_text.contains(common::TEST_SECRET));
    assert_eq!(
        backend.export_report_data().await.unwrap().items[0].verdict,
        Verdict::Error
    );
}

#[tokio::test]
async fn live_latency_uses_report_duration_and_keeps_wall_time_on_a_cancelled_rerun() {
    let backend = backend();
    let mut state = backend.inner.state.lock().await;
    let mut report = passed(&backend, 0);
    report.duration_ms = Some(7);
    apply_report_to_entry(&mut state, 0, report, Some(42));
    backend.publish(state);
    assert_eq!(backend.snapshot().kpis.latency.total_ms, Some(7));
    assert_eq!(backend.snapshot().samples[0].elapsed_ms, Some(42));

    let mut state = backend.inner.state.lock().await;
    state.samples[0].elapsed_ms = None;
    restore_unstarted_sample(&mut state, 0);
    assert_eq!(state.samples[0].elapsed_ms, Some(42));
}

#[tokio::test]
async fn extreme_token_counts_saturate_on_live_chat_and_sample_summaries() {
    let backend = backend();
    let mut state = backend.inner.state.lock().await;
    let usage = Usage::from_counts(Some(u64::MAX), Some(2), None);
    let mut turn = make_error_turn(0, "session", "task", false, "failed", 1, "test", "failed");
    turn.usage = usage.clone();
    state.chat_turns.push(turn);
    state.chat_rev += 1;
    for index in 0..2 {
        let mut report = passed(&backend, index);
        report.usage = usage.clone();
        apply_report_to_entry(&mut state, index, report, None);
    }
    backend.publish(state);
    let snap = backend.snapshot();
    assert_eq!(snap.chat.total_tokens, u64::MAX);
    let total = snap.kpis.total_tokens.as_ref().unwrap();
    assert_eq!(total.total_tokens, Some(u64::MAX));
    assert_eq!(total.input_tokens, Some(u64::MAX));
    assert_eq!(total.output_tokens, Some(4));
}

#[tokio::test]
async fn chat_task_panic_releases_session_controls_and_reports_failure() {
    let backend = backend();
    let mut state = backend.inner.state.lock().await;
    state.chat_running = true;
    state.chat_cancel_tx = Some(CancelSignal::pair().0);
    state.chat_in_flight_prompt = Some("first prompt".into());
    state.chat_in_flight_started_at_ms = Some(now_unix_ms());
    backend.publish(state);

    let _ = backend
        .spawn_chat(async { panic!("untrusted task data") })
        .await;
    let snap = backend.snapshot();
    assert!(!snap.chat.running);
    assert!(snap.chat.in_flight_prompt.is_none());
    assert!(snap.chat.in_flight_started_at_ms.is_none());
    assert!(backend.inner.state.lock().await.chat_cancel_tx.is_none());
    let turn = &snap.chat.turns[0];
    assert_eq!(turn.status, "failed");
    assert_eq!(turn.prompt.text, "first prompt");
    assert!(
        !turn
            .error
            .as_deref()
            .unwrap()
            .contains("untrusted task data")
    );
    let next = backend.chat_new_session().await.unwrap();
    assert_ne!(next, snap.chat.session_id);
    assert_eq!(backend.snapshot().chat.turns.len(), 1);
    backend.chat_clear().await.unwrap();
    let cleared = backend.snapshot();
    assert_ne!(cleared.chat.session_id, next);
    assert!(cleared.chat.turns.is_empty());
    assert_eq!(snap.chat.turns.len(), 1);
    assert!(!backend.inner.state.lock().await.chat_needs_new_session);
}

#[tokio::test]
async fn shutdown_waits_for_both_workers_to_publish_terminal_states() {
    let backend = backend();
    let (chat_tx, mut chat_cancel) = CancelSignal::pair();
    let (batch_tx, mut batch_cancel) = CancelSignal::pair();
    let mut state = backend.inner.state.lock().await;
    state.chat_running = true;
    state.chat_cancel_tx = Some(chat_tx);
    state.batch.running = true;
    state.batch.total = 1;
    state.batch_cancel_tx = Some(batch_tx);
    state.samples[0].status = SampleLiveStatus::Running;
    backend.publish(state);

    let (release_chat, wait_chat) = tokio::sync::oneshot::channel();
    let (release_batch, wait_batch) = tokio::sync::oneshot::channel();
    let chat = backend.spawn_chat(async move {
        chat_cancel.cancelled().await;
        wait_chat.await.unwrap();
        panic!("chat worker stopped")
    });
    let batch = backend.spawn_batch(vec![0], async move {
        batch_cancel.cancelled().await;
        wait_batch.await.unwrap();
        Err(io::Error::other("batch worker stopped"))
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        let shutdown = backend.shutdown();
        tokio::pin!(shutdown);
        assert!(
            futures_util::poll!(&mut shutdown).is_pending(),
            "workers still active"
        );
        release_chat.send(()).unwrap();
        chat.await.unwrap();
        assert!(
            futures_util::poll!(&mut shutdown).is_pending(),
            "batch still active"
        );
        release_batch.send(()).unwrap();
        batch.await.unwrap();
        shutdown.await;
    })
    .await
    .unwrap();

    let snap = backend.snapshot();
    assert!(!snap.chat.running && !snap.batch.running);
    assert_eq!(snap.chat.turns[0].status, "failed");
    assert!(snap.batch.aborted && snap.batch.finished_at_ms.is_some());
    assert_eq!(snap.samples[0].status, SampleLiveStatus::Error);
    assert!(
        backend
            .chat_send(ChatSendRequest {
                prompt: "late".into()
            })
            .await
            .is_err()
    );
    assert!(
        backend
            .run_samples(RunSamplesRequest::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn shutdown_reports_timeout_if_a_worker_never_finishes() {
    let backend = backend();
    let mut state = backend.inner.state.lock().await;
    state.batch.running = true;
    backend.publish(state);
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        backend.drain(Duration::from_millis(20)),
    )
    .await
    .unwrap();
    assert!(result.unwrap_err().contains("超时"));
    assert!(
        backend.snapshot().batch.running,
        "cannot claim a stuck batch finished"
    );
}

#[tokio::test]
async fn shutdown_waits_for_close_after_cancelling_an_active_chat() {
    verify_shutdown_close(false).await;
}

#[tokio::test]
async fn shutdown_waits_for_close_after_chat_worker_panics() {
    verify_shutdown_close(true).await;
}

async fn verify_shutdown_close(panic_during_chat: bool) {
    use axum::{Json, Router, routing::post};
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    let entered_turn = Arc::new(Notify::new());
    let started = entered_turn.clone();
    let (close_tx, mut close_rx) = mpsc::channel(2);
    let release = Arc::new(Notify::new());
    let allowed = release.clone();
    let target = Router::new()
        .route(
            "/v1/turn",
            post(move || {
                let started = started.clone();
                async move {
                    started.notify_one();
                    if !panic_during_chat {
                        std::future::pending::<()>().await;
                    }
                    Json(json!({"reply":"ok"}))
                }
            }),
        )
        .route(
            "/v1/close",
            post(move || {
                let allowed = allowed.clone();
                close_tx.try_send(()).unwrap();
                async move {
                    allowed.notified().await;
                    Json(json!({}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = common::create_fixture(listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"]["provider"] = json!("generic_http");
    config["target"]["params"] = json!({
        "mode": "json", "session": {"close": {"path": "/close"}},
        "request": {"path": "/turn", "body": {"prompt": "{{prompt}}"}},
        "response": {"text_selector": "$.reply"}
    });
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let backend = HttpBackend::from_options(HttpBackendOptions {
        config_path: fixture.eval_path.clone(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        backend
            .chat_send(ChatSendRequest {
                prompt: "hello".into(),
            })
            .await
            .unwrap();
        entered_turn.notified().await;
        let shutdown = backend.shutdown();
        tokio::pin!(shutdown);
        if panic_during_chat {
            // Reuse the now-idle session for a second turn whose worker crashes.
            backend
                .subscribe_state()
                .wait_for(|s| !s.chat.running)
                .await
                .unwrap();
            let mut state = backend.inner.state.lock().await;
            state.chat_running = true;
            backend.publish(state);
            let worker = backend.clone();
            backend.spawn_chat(async move {
                let _active = worker.active_chat_session();
                panic!("worker crashed")
            });
        } else {
            assert!(
                futures_util::poll!(&mut shutdown).is_pending(),
                "active chat"
            );
        }
        close_rx.recv().await.unwrap();
        assert!(
            futures_util::poll!(&mut shutdown).is_pending(),
            "close in progress"
        );
        release.notify_one();
        shutdown.await;
        let snap = backend.snapshot();
        assert!(!snap.chat.running);
        let expected = if panic_during_chat {
            "failed"
        } else {
            "cancelled"
        };
        assert_eq!(snap.chat.turns.last().unwrap().status, expected);
        backend.shutdown().await;
        assert!(close_rx.try_recv().is_err(), "session closed twice");
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn batch_task_or_consumer_panic_terminates_every_pending_sample_and_allows_a_rerun() {
    for consumer_panic in [false, true] {
        let backend = backend();
        let mut state = backend.inner.state.lock().await;
        apply_report_to_entry(&mut state, 0, passed(&backend, 0), Some(123));
        state.batch_rev += 1;
        state.batch.running = true;
        state.batch_cancel_tx = Some(CancelSignal::pair().0);
        state.batch.total = 2;
        state.samples[0].status = SampleLiveStatus::Running;
        state.samples[1].status = SampleLiveStatus::Queued;
        backend.publish(state);

        let consumer = backend.clone();
        let _ = backend
            .spawn_batch(vec![0, 1], async move {
                if consumer_panic {
                    consumer
                        .apply_suite_event(SuiteEvent::ItemStarted {
                            item_idx: 0,
                            sample_idx: usize::MAX,
                            slot: 0,
                            qualified_id: "invalid".into(),
                            stage_text: "bad event".into(),
                        })
                        .await;
                    return Err(io::Error::other("invalid event"));
                }
                panic!("unexpected batch exit")
            })
            .await;
        let snap = backend.snapshot();
        assert!(!snap.batch.running);
        assert!(backend.inner.state.lock().await.batch_cancel_tx.is_none());
        assert_eq!(snap.batch.completed, 2);
        assert!(snap.batch.finished_at_ms.is_some());
        assert!(
            snap.samples
                .iter()
                .all(|s| s.status == SampleLiveStatus::Error)
        );
        let export = backend.export_report_data().await.unwrap();
        assert_eq!(export.items.len(), 2);
        assert!(export.items.iter().all(|s| s.verdict == Verdict::Error));
        let mut updates = backend.subscribe_state();
        backend
            .run_samples(RunSamplesRequest::default())
            .await
            .unwrap();
        backend.stop_samples().await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            updates.wait_for(|s| !s.batch.running),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(backend.export_report_data().await.is_err());
    }
}
