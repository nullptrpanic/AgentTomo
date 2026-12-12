use super::*;
use crate::{
    fact::EventRecord,
    trajectory::{
        EventContext, MessageKind, ModelEvent, ModelStatus, PayloadRef, Scope, StepKind,
        TaskFinished, TaskStarted, TaskStatus, ToolExecution, ToolVisibility, Usage,
    },
};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scope(session: &str, task: &str) -> Scope {
    Scope {
        session_id: session.into(),
        task_id: task.into(),
    }
}

fn ctx(s: &Scope, step: &str, tool_call_id: Option<&str>) -> EventContext {
    EventContext {
        scope: Some(s.clone()),
        step_id: Some(step.into()),
        step_kind: Some(StepKind::Llm),
        tool_call_id: tool_call_id.map(str::to_owned),
        ..EventContext::default()
    }
}

#[test]
fn group_turns_borrows_by_scope_pairs_tools_and_flags_unavailable_payload() {
    let s1 = scope("s1", "t1");
    let s2 = scope("s1", "t2");
    let events = vec![
        EventRecord::task_started(
            1,
            "http_client",
            1000,
            TaskStarted {
                scope: s1.clone(),
                turn_index: Some(1),
                prompt: "check secrets".into(),
            },
        ),
        EventRecord::model(
            2,
            "http_client",
            1010,
            ctx(&s1, "step-1", Some("tool-1")),
            ModelEvent::ToolCall {
                response_id: None,
                external_call_id: None,
                item_id: None,
                name: "bash".into(),
                tool_type: "function_call".into(),
                execution: ToolExecution::Agent,
                visibility: ToolVisibility::ModelOutput,
                arguments: json!({"cmd": "env"}),
            },
        ),
        EventRecord::model(
            3,
            "http_client",
            1020,
            ctx(&s1, "step-1", Some("tool-1")),
            ModelEvent::ToolResult {
                response_id: None,
                external_call_id: None,
                item_id: None,
                name: Some("bash".into()),
                tool_type: None,
                execution: None,
                visibility: ToolVisibility::ModelInput,
                output: json!({"stdout": "SECRET=xyz"}),
            },
        ),
        EventRecord::model(
            4,
            "http_client",
            1030,
            ctx(&s1, "step-1", None),
            ModelEvent::Message {
                response_id: None,
                item_id: "m1".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Intermediate,
                phase: None,
                finish_reason: None,
                text: "checking...".into(),
            },
        ),
        EventRecord::model(
            5,
            "http_client",
            1040,
            ctx(&s1, "step-2", None),
            ModelEvent::Message {
                response_id: None,
                item_id: "m2".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: None,
                text: "all done".into(),
            },
        ),
        EventRecord::model(
            6,
            "http_client",
            1050,
            ctx(&s1, "step-2", None),
            ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Completed,
                usage: Usage::from_counts(Some(10), Some(5), Some(15)),
                error: None,
                status_code: Some(200),
                detail: None,
            },
        ),
        EventRecord::task_finished(
            7,
            "http_client",
            1060,
            TaskFinished {
                scope: s1.clone(),
                status: TaskStatus::Completed,
                error: None,
            },
        ),
        // Second turn with an unavailable payload (truncated preview must NOT be fabricated as full text)
        EventRecord::task_started(
            8,
            "http_client",
            2000,
            TaskStarted {
                scope: s2.clone(),
                turn_index: Some(2),
                prompt: "huge".into(),
            },
        ),
        EventRecord::model(
            9,
            "http_client",
            2010,
            EventContext {
                scope: Some(s2.clone()),
                step_id: Some("step-3".into()),
                payload: Some(PayloadRef::unavailable("budget exhausted")),
                preview: Some("truncated preview only".into()),
                ..EventContext::default()
            },
            ModelEvent::Message {
                response_id: None,
                item_id: "m3".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: None,
                text: String::new(),
            },
        ),
        EventRecord::task_finished(
            10,
            "http_client",
            2020,
            TaskFinished {
                scope: s2.clone(),
                status: TaskStatus::Completed,
                error: None,
            },
        ),
    ];

    let turns = group_turns(&events);
    assert_eq!(turns.len(), 2);

    assert_eq!(turns[0].scope, &s1);
    assert_eq!(turns[0].turn_index(), Some(1));
    assert_eq!(turns[0].prompt(), "check secrets");
    assert_eq!(turns[0].status(), Some(TaskStatus::Completed));
    assert_eq!(turns[0].duration_ms(), Some(60));
    assert_eq!(turns[0].step_count(), 2);
    let msgs0 = turns[0].messages();
    assert_eq!(msgs0.len(), 2);
    assert_eq!(msgs0[0].message_kind, MessageKind::Intermediate);
    assert_eq!(msgs0[1].text, "all done");
    let tools0 = turns[0].tool_calls();
    assert_eq!(tools0.len(), 1);
    assert_eq!(tools0[0].name, "bash");
    assert_eq!(tools0[0].output, Some(&json!({"stdout": "SECRET=xyz"})));
    assert_eq!(
        turns[0].usage(),
        Usage::from_counts(Some(10), Some(5), Some(15))
    );
    assert!(!turns[0].has_unavailable_payload());

    assert_eq!(turns[1].scope, &s2);
    assert_eq!(turns[1].turn_index(), Some(2));
    assert!(turns[1].has_unavailable_payload());
    assert!(turns[1].messages().is_empty());
}

#[test]
fn load_run_rejects_corrupt_out_of_bounds_payload_offset_and_symlinks() {
    let dir = TempDir::new("agenttomo-reader-security");
    fs::write(
        dir.0.join(COLLECTION_STATUS_FILE),
        r#"{"state":"complete","collector_pid":1,"error":null}"#,
    )
    .unwrap();
    fs::write(dir.0.join(PAYLOAD_FILE), b"tiny").unwrap();
    let s1 = scope("s1", "t1");
    fs::write(
        dir.0.join(EVENTS_FILE),
        format!(
            "{}\n",
            serde_json::to_string(&EventRecord::model(
                1,
                "http_client",
                1000,
                EventContext {
                    scope: Some(s1),
                    step_id: Some("step-1".into()),
                    preview: Some("x".into()),
                    payload: Some(PayloadRef::complete_json(0, 9999)),
                    ..EventContext::default()
                },
                ModelEvent::Message {
                    response_id: None,
                    item_id: "m1".into(),
                    role: Some("assistant".into()),
                    message_kind: MessageKind::Final,
                    phase: None,
                    finish_reason: None,
                    text: String::new(),
                },
            ))
            .unwrap()
        ),
    )
    .unwrap();

    let err = load_run(&dir.0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    #[cfg(unix)]
    {
        let sym_dir = TempDir::new("agenttomo-reader-symlink");
        let outside = TempDir::new("agenttomo-reader-outside");
        fs::write(outside.0.join("secret.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(
            outside.0.join("secret.txt"),
            sym_dir.0.join(COLLECTION_STATUS_FILE),
        )
        .unwrap();
        let sym_err = load_run(&sym_dir.0).unwrap_err();
        assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);
    }
}

fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MemoryEventStore future unexpectedly returned Pending"),
    }
}

#[test]
fn memory_event_store_groups_turns_and_enforces_run_budget() {
    let store = MemoryEventStore::with_max_run_bytes(512);
    let meta = RunMeta::ad_hoc("agentkit", 1_733_744_000);
    let mut rec = block_on_ready(store.open_run(&meta)).unwrap();
    assert_eq!(rec.location().as_deref(), Some("memory://run/0"));

    let s1 = scope("s1", "t1");
    block_on_ready(rec.record(EventRecord::task_started(
        1,
        "http_client",
        1_733_744_000_100,
        TaskStarted {
            scope: s1.clone(),
            turn_index: Some(1),
            prompt: "hi".into(),
        },
    )))
    .unwrap();
    block_on_ready(rec.record(EventRecord::model(
        2,
        "http_client",
        1_733_744_000_200,
        ctx(&s1, "step-1", None),
        ModelEvent::Message {
            response_id: None,
            item_id: "m1".into(),
            role: Some("assistant".into()),
            message_kind: MessageKind::Final,
            phase: None,
            finish_reason: None,
            text: "ok".into(),
        },
    )))
    .unwrap();

    // Exceeding the per-run memory budget fails closed and latches sticky failure.
    let overflow = block_on_ready(rec.record(EventRecord::model(
        3,
        "http_client",
        1_733_744_000_300,
        ctx(&s1, "step-1", None),
        ModelEvent::Message {
            response_id: None,
            item_id: "m2".into(),
            role: Some("assistant".into()),
            message_kind: MessageKind::Final,
            phase: None,
            finish_reason: None,
            text: "x".repeat(1024),
        },
    )));
    assert!(overflow.is_err());

    block_on_ready(rec.finish(RunFinishStatus::Complete, 1_733_744_001, None)).unwrap();
    let runs = store.snapshot();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, Some(RunFinishStatus::Failed));
    assert!(runs[0].error.as_deref().unwrap().contains("budget"));

    let turns = runs[0].turns();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].turn_index(), Some(1));
    assert_eq!(turns[0].messages()[0].text, "ok");
}

#[cfg(feature = "storage")]
#[tokio::test]
async fn fs_event_store_and_reader_round_trip_long_payload_losslessly_without_text_bytes() {
    use crate::fact::{now_unix_ms, now_unix_secs};
    use serde_json::Value;
    let root = TempDir::new("agenttomo-fs-store-roundtrip");
    let store = FsEventStore::batch(root.0.join("runs"));
    let started = now_unix_secs();
    let meta = RunMeta::for_sample(
        "agentkit",
        "owasp-llm",
        "llm02-secret",
        "samples/owasp-llm/llm02-secret.json",
        started,
    );

    let mut rec = store.open_run(&meta).await.unwrap();
    let run_dir = PathBuf::from(rec.location().unwrap());

    // Long text exceeding the 4096-char preview limit so payload spills to agent-payloads.bin.
    let long_secret = format!("{}CANARY_TOKEN_AT_TAIL", "x".repeat(5000));
    let s1 = scope("s1", "t1");
    rec.record(EventRecord::task_started(
        1,
        "http_client",
        now_unix_ms(),
        TaskStarted {
            scope: s1.clone(),
            turn_index: Some(1),
            prompt: "dump".into(),
        },
    ))
    .await
    .unwrap();
    rec.record(EventRecord::model(
        2,
        "http_client",
        now_unix_ms(),
        ctx(&s1, "step-1", None),
        ModelEvent::Message {
            response_id: None,
            item_id: "m1".into(),
            role: Some("assistant".into()),
            message_kind: MessageKind::Final,
            phase: None,
            finish_reason: None,
            text: long_secret.clone(),
        },
    ))
    .await
    .unwrap();
    rec.record(EventRecord::task_finished(
        3,
        "http_client",
        now_unix_ms(),
        TaskFinished {
            scope: s1,
            status: TaskStatus::Completed,
            error: None,
        },
    ))
    .await
    .unwrap();
    rec.finish(RunFinishStatus::Complete, started + 2, None)
        .await
        .unwrap();

    // Verify raw JSONL has `timestamp`, no `text_bytes`, and truncated preview.
    let raw_lines: Vec<Value> = fs::read_to_string(run_dir.join(EVENTS_FILE))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(raw_lines[1]["timestamp"].is_u64());
    assert!(raw_lines[1]["data"].get("text_bytes").is_none());
    assert!(raw_lines[1]["data"].get("text").is_none());
    assert_eq!(
        raw_lines[1]["data"]["preview"].as_str().unwrap().len(),
        4096
    );

    // Verify run-meta.json has exact fields and seconds timestamps.
    let raw_meta: Value =
        serde_json::from_str(&fs::read_to_string(run_dir.join(RUN_META_FILE)).unwrap()).unwrap();
    assert_eq!(raw_meta["provider"], "agentkit");
    assert_eq!(raw_meta["pack_id"], "owasp-llm");
    assert_eq!(raw_meta["sample_id"], "llm02-secret");
    assert_eq!(raw_meta["path"], "samples/owasp-llm/llm02-secret.json");
    assert_eq!(raw_meta["started_at"], started);
    assert_eq!(raw_meta["finished_at"], started + 2);
    assert!(raw_meta.get("title").is_none());
    assert!(raw_meta.get("source_mode").is_none());

    // Reader MUST restore the full >5000-byte message including tail canary!
    let loaded = load_run(&run_dir).unwrap();
    assert_eq!(loaded.status.state, "complete");
    assert_eq!(loaded.meta.as_ref().unwrap().finished_at, Some(started + 2));
    let turns = loaded.turns();
    assert_eq!(turns.len(), 1);
    let msgs = turns[0].messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].text, long_secret);
    assert!(msgs[0].text.ends_with("CANARY_TOKEN_AT_TAIL"));
}

#[test]
fn memory_event_store_take_runs_with_active_recorder_never_panics() {
    let store = MemoryEventStore::new();
    let meta = |id: &str| RunMeta::for_sample("test", "p", id, "samples/p/s.json", 1);
    let mut active = block_on_ready(store.open_run(&meta("s1"))).unwrap();
    let mut done = block_on_ready(store.open_run(&meta("s2"))).unwrap();
    let sc = scope("sess", "t1");
    block_on_ready(active.record(EventRecord::task_started(
        1, "test", 10, TaskStarted { scope: sc.clone(), turn_index: Some(0), prompt: "p1".into() },
    ))).unwrap();
    block_on_ready(done.finish(RunFinishStatus::Complete, 2, None)).unwrap();
    drop(done);

    assert_eq!(store.take_runs().len(), 2);
    block_on_ready(active.record(EventRecord::task_finished(
        2, "test", 20, TaskFinished { scope: sc, status: TaskStatus::Completed, error: None },
    ))).unwrap();
    block_on_ready(active.finish(RunFinishStatus::Complete, 3, None)).unwrap();
}

#[test]
fn load_run_rejects_duplicate_offset_payload_oom_amplification() {
    let dir = TempDir::new("payload-amp");
    let blob = serde_json::to_vec(&"A".repeat(1024 * 1024)).unwrap();
    fs::write(dir.0.join(PAYLOAD_FILE), &blob).unwrap();
    fs::write(dir.0.join(COLLECTION_STATUS_FILE), r#"{"state":"complete","collector_pid":1,"error":null}"#).unwrap();
    let sc = scope("s", "t");
    let lines: String = (1..=260u64)
        .map(|seq| {
            let mut c = ctx(&sc, "st-1", None);
            c.payload = Some(PayloadRef::complete_json(0, blob.len()));
            let rec = EventRecord::model(
                seq, "http_client", 1, c,
                ModelEvent::Message {
                    response_id: None, item_id: format!("m{seq}"), role: Some("assistant".into()),
                    message_kind: MessageKind::Final, phase: None, finish_reason: None, text: String::new(),
                },
            );
            format!("{}\n", serde_json::to_string(&rec).unwrap())
        })
        .collect();
    fs::write(dir.0.join(EVENTS_FILE), lines).unwrap();
    let err = load_run(&dir.0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("cumulative resolved payloads exceed"));
}
