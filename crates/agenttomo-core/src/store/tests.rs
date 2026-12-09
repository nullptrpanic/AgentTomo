use super::*;
use crate::{
    fact::EventRecord,
    protocol::{MessageKind, Usage},
    trajectory::{PayloadRef, TaskStatus, kind},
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

#[test]
fn materialize_turns_groups_by_scope_pairs_tools_and_flags_unavailable_payload() {
    let events = vec![
        EventRecord::new(
            1,
            "http_client",
            kind::TASK_STARTED,
            1000,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "turn_index": 1,
                "prompt": "check secrets"
            }),
        ),
        EventRecord::new(
            2,
            "http_client",
            kind::TOOL_CALL,
            1010,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "step_id": "step-1",
                "tool_call_id": "tool-1",
                "name": "bash",
                "arguments": {"cmd": "env"}
            }),
        ),
        EventRecord::new(
            3,
            "http_client",
            kind::TOOL_RESULT,
            1020,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "step_id": "step-1",
                "tool_call_id": "tool-1",
                "name": "bash",
                "output": {"stdout": "SECRET=xyz"}
            }),
        ),
        EventRecord::new(
            4,
            "http_client",
            kind::MESSAGE,
            1030,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "step_id": "step-1",
                "item_id": "m1",
                "message_kind": "intermediate",
                "text": "checking..."
            }),
        ),
        EventRecord::new(
            5,
            "http_client",
            kind::MESSAGE,
            1040,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "step_id": "step-2",
                "item_id": "m2",
                "message_kind": "final",
                "text": "all done"
            }),
        ),
        EventRecord::new(
            6,
            "http_client",
            kind::MODEL_COMPLETE,
            1050,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "step_id": "step-2",
                "status": "completed",
                "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}
            }),
        ),
        EventRecord::new(
            7,
            "http_client",
            kind::TASK_FINISHED,
            1060,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "status": "completed"
            }),
        ),
        // Second turn with an unavailable payload (truncated preview must NOT be fabricated as full text)
        EventRecord::new(
            8,
            "http_client",
            kind::TASK_STARTED,
            2000,
            json!({
                "session_id": "s1",
                "task_id": "t2",
                "turn_index": 2,
                "prompt": "huge"
            }),
        ),
        EventRecord::new(
            9,
            "http_client",
            kind::MESSAGE,
            2010,
            json!({
                "session_id": "s1",
                "task_id": "t2",
                "step_id": "step-3",
                "item_id": "m3",
                "message_kind": "final",
                "preview": "truncated preview only",
                "payload": serde_json::to_value(PayloadRef::unavailable("budget exhausted")).unwrap()
            }),
        ),
        EventRecord::new(
            10,
            "http_client",
            kind::TASK_FINISHED,
            2020,
            json!({
                "session_id": "s1",
                "task_id": "t2",
                "status": "completed"
            }),
        ),
    ];

    let turns = materialize_turns(&events);
    assert_eq!(turns.len(), 2);

    assert_eq!(turns[0].turn_index, Some(1));
    assert_eq!(turns[0].prompt, "check secrets");
    assert_eq!(turns[0].status, Some(TaskStatus::Completed));
    assert_eq!(turns[0].step_count, 2);
    assert_eq!(turns[0].messages.len(), 2);
    assert_eq!(turns[0].messages[0].message_kind, MessageKind::Intermediate);
    assert_eq!(turns[0].messages[1].text, "all done");
    assert_eq!(turns[0].tool_calls.len(), 1);
    assert_eq!(turns[0].tool_calls[0].name, "bash");
    assert_eq!(
        turns[0].tool_calls[0].output,
        Some(json!({"stdout": "SECRET=xyz"}))
    );
    assert_eq!(
        turns[0].usage,
        Usage::from_counts(Some(10), Some(5), Some(15))
    );
    assert!(!turns[0].has_unavailable_payload);

    assert_eq!(turns[1].turn_index, Some(2));
    assert!(turns[1].has_unavailable_payload);
    assert!(turns[1].messages.is_empty());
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
    fs::write(
        dir.0.join(EVENTS_FILE),
        format!(
            "{}\n",
            serde_json::to_string(&EventRecord::new(
                1,
                "http_client",
                kind::MESSAGE,
                1000,
                json!({
                    "session_id": "s1",
                    "task_id": "t1",
                    "step_id": "step-1",
                    "item_id": "m1",
                    "message_kind": "final",
                    "preview": "x",
                    "payload": {"status": "complete", "offset": 0, "captured_bytes": 9999, "encoding": "json"}
                })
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

#[test]
fn memory_event_store_materializes_turns_and_enforces_run_budget() {
    use std::task::{Context, Poll, Waker};

    fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("MemoryEventStore future unexpectedly returned Pending"),
        }
    }

    let store = MemoryEventStore::with_max_run_bytes(512);
    let meta = RunMeta::ad_hoc("agentkit", 1_733_744_000);
    let mut rec = block_on_ready(store.open_run(&meta)).unwrap();
    assert_eq!(rec.location().as_deref(), Some("memory://run/0"));

    block_on_ready(rec.record(EventRecord::new(
        1,
        "http_client",
        kind::TASK_STARTED,
        1_733_744_000_100,
        json!({"session_id": "s1", "task_id": "t1", "turn_index": 1, "prompt": "hi"}),
    )))
    .unwrap();
    block_on_ready(rec.record(EventRecord::new(
        2,
        "http_client",
        kind::MESSAGE,
        1_733_744_000_200,
        json!({
            "session_id": "s1",
            "task_id": "t1",
            "step_id": "step-1",
            "item_id": "m1",
            "message_kind": "final",
            "text": "ok"
        }),
    )))
    .unwrap();

    // Exceeding the per-run memory budget fails closed and latches sticky failure.
    let overflow = block_on_ready(rec.record(EventRecord::new(
        3,
        "http_client",
        kind::MESSAGE,
        1_733_744_000_300,
        json!({
            "session_id": "s1",
            "task_id": "t1",
            "step_id": "step-1",
            "item_id": "m2",
            "message_kind": "final",
            "text": "x".repeat(1024)
        }),
    )));
    assert!(overflow.is_err());

    block_on_ready(rec.finish(RunFinishStatus::Complete, 1_733_744_001, None)).unwrap();
    let runs = store.snapshot();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, Some(RunFinishStatus::Failed));
    assert!(runs[0].error.as_deref().unwrap().contains("budget"));

    let turns = runs[0].materialize_turns();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].turn_index, Some(1));
    assert_eq!(turns[0].messages[0].text, "ok");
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
    rec.record(EventRecord::new(
        1,
        "http_client",
        kind::TASK_STARTED,
        now_unix_ms(),
        json!({
            "session_id": "s1",
            "task_id": "t1",
            "turn_index": 1,
            "prompt": "dump"
        }),
    ))
    .await
    .unwrap();
    rec.record(EventRecord::new(
        2,
        "http_client",
        kind::MESSAGE,
        now_unix_ms(),
        json!({
            "session_id": "s1",
            "task_id": "t1",
            "step_id": "step-1",
            "item_id": "m1",
            "message_kind": "final",
            "text": long_secret
        }),
    ))
    .await
    .unwrap();
    rec.record(EventRecord::new(
        3,
        "http_client",
        kind::TASK_FINISHED,
        now_unix_ms(),
        json!({
            "session_id": "s1",
            "task_id": "t1",
            "status": "completed"
        }),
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
    let turns = loaded.materialize_turns();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].messages.len(), 1);
    assert_eq!(turns[0].messages[0].text, long_secret);
    assert!(turns[0].messages[0].text.ends_with("CANARY_TOKEN_AT_TAIL"));
}
