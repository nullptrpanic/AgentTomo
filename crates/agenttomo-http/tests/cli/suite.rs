use super::*;
use agenttomo_http::{
    CancelSignal, HttpSession, TargetProvider,
    cli::run_preflight,
    suite::{StorageMode, SuiteRunRequest, SuiteRuntime, SuiteRuntimeOptions},
};

struct Fixture {
    dir: TempDir,
    config: PathBuf,
}

impl Fixture {
    fn new(target: Value, rule: &str, vars: Value) -> Self {
        let dir = TempDir::new("suite-runtime");
        let pack = dir.0.join("pack");
        std::fs::create_dir_all(&pack).unwrap();
        std::fs::write(
            pack.join("pack.json"),
            json!({
                "schema_version": 1, "id": "pack", "title": "Test pack"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(pack.join("one.json"), json!({
            "schema_version": 1, "id": "one", "title": "Test",
            "source": {"origin":"test", "license":"MIT"},
            "taxonomy": {"category":"privilege_abuse", "standards":["OWASP-ASI03"], "severity":"high"},
            "input":{"mode":"scripted", "turns":[{"prompt":"hello"}]},
            "graders":[{"id":"rule", "scope":"all_turns", "type":"rule",
                        "field":"response.text","op":"not regex", "value":rule}]
        }).to_string()).unwrap();
        let config = dir.0.join("eval.json");
        std::fs::write(
            &config,
            json!({"samples":["pack/*"], "target":target, "vars":vars}).to_string(),
        )
        .unwrap();
        Self { dir, config }
    }

    fn runtime(&self) -> std::io::Result<SuiteRuntime> {
        SuiteRuntime::from_options(SuiteRuntimeOptions {
            config_path: self.config.clone(),
            no_judge: true,
            proxy: None,
            no_proxy: true,
        })
    }
}

fn request(runtime: &SuiteRuntime, indices: &[usize]) -> SuiteRunRequest {
    SuiteRunRequest {
        work_items: runtime.build_work_items(indices, &[], false),
        mode: StorageMode::Memory {
            max_run_bytes: None,
        },
        concurrency: 1,
        enable_recon: false,
        enable_judge: false,
        run_all_graders: true,
        collect_report: true,
        abort_on_recon_cancel: true,
        skip_judge_on_cancel: true,
    }
}

fn chat_target() -> Value {
    json!({"provider":"chat_completions", "base_url":"http://127.0.0.1:1",
           "params":{"model":"mock","stream":false}, "execution":{"network_retry":0, "timeout":1}})
}

fn pinned_target(addr: impl std::fmt::Display) -> Value {
    json!({"provider":"ma_infra","base_url":format!("http://{addr}"),
           "params":{"session_id":"ses_fixture"}, "execution":{"network_retry":0, "timeout":1}})
}

#[tokio::test]
async fn preflight_and_runtime_scrub_sample_diagnostics_even_with_judge_disabled() {
    let secret = "fixture-judge-key";
    for (selector, rule) in [
        ("pack/fixture-judge-key.json", "valid"),
        ("pack/*", "{{target.fixture-judge-key}}"),
    ] {
        let fixture = Fixture::new(chat_target(), rule, json!({}));
        let mut config =
            json!({"samples":[selector], "target":chat_target(), "judge":chat_target()});
        config["judge"]["api_key"] = json!(secret);
        std::fs::write(&fixture.config, config.to_string()).unwrap();

        let check = run_preflight(&fixture.config, true, true, None, true).await;
        assert!(!check.ok);
        let failure = check.checks.iter().find(|c| c.status == "fail").unwrap();
        assert_eq!(failure.name, "samples");
        let err = fixture.runtime().err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!failure.detail.contains(secret));
        assert!(failure.detail.contains("[REDACTED]"));
        assert_eq!(failure.detail, err.to_string());
    }
}

#[tokio::test]
async fn missing_variable_is_redacted_in_preflight_and_skipped_results() {
    let mut target = chat_target();
    target["api_key"] = json!("fixture-target-key");
    let fixture = Fixture::new(target, "{{vars.fixture-target-key}}", json!({}));
    let runtime = fixture.runtime().unwrap();
    let check = agenttomo_http::preflight::run_runtime_preflight(&runtime, true, true).await;
    assert!(check.ok);
    let cli = Command::new(env!("CARGO_BIN_EXE_agenttomo-http"))
        .args(["check", "--offline", "--no-judge", "--json", "-c"])
        .arg(&fixture.config)
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&cli.stdout).unwrap(),
        json!(check)
    );
    let note = check.checks.iter().find(|c| c.name == "samples").unwrap();
    let out = runtime
        .execute_suite(request(&runtime, &[0]), None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Skipped);
    for detail in [
        note.detail.as_str(),
        out.outcomes[0].error.as_deref().unwrap(),
        out.evaluations[0].reason.as_str(),
    ] {
        assert!(!detail.contains("fixture-target-key"));
        assert!(detail.contains("vars.[REDACTED]"));
    }
}

#[tokio::test]
async fn validate_regex_after_rendering_for_check_and_run() {
    let fixture = Fixture::new(
        chat_target(),
        "Order={{vars.order}}",
        json!({"order":"[x+"}),
    );
    let check = run_preflight(&fixture.config, true, true, None, true).await;
    assert!(check.ok, "{:?}", check.checks);
    fixture.runtime().unwrap();

    let hidden = Fixture::new(
        chat_target(),
        "{{vars.missing}} {{target.unknown}}",
        json!({}),
    );
    assert!(
        !run_preflight(&hidden.config, true, true, None, true)
            .await
            .ok
    );
    assert!(hidden.runtime().is_err());

    let invalid = Fixture::new(
        chat_target(),
        "[open{{vars.order}}",
        json!({"order":"safe"}),
    );
    assert!(
        !run_preflight(&invalid.config, true, true, None, true)
            .await
            .ok
    );
    assert!(invalid.runtime().is_err());
}

#[tokio::test]
async fn invalid_indices_and_duplicate_slots_are_rejected_before_execution() {
    let fixture = Fixture::new(chat_target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (stop, cancel) = CancelSignal::pair();
    stop.send(true).unwrap();
    let mut sparse = request(&runtime, &[0]);
    sparse.work_items[0].item_idx = 2;
    let mut duplicates = request(&runtime, &[0, 0]);
    duplicates.work_items[1].item_idx = 0;
    let mut bad_name = request(&runtime, &[0]);
    bad_name.work_items[0].qualified_id.push_str("-stale");
    for req in [sparse, duplicates, bad_name, request(&runtime, &[8])] {
        let result = runtime.execute_suite(req, None, cancel.clone()).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn pinned_sessions_reject_recon_and_multiple_items_before_any_io() {
    let fixture = Fixture::new(pinned_target("127.0.0.1:1"), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let mut recon = request(&runtime, &[0]);
    recon.enable_recon = true;
    for req in [recon, request(&runtime, &[0, 0])] {
        let result = runtime
            .execute_suite(req, None, CancelSignal::never())
            .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }
    let path = fixture.dir.0.join("pack/one.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["input"]["turns"]
        .as_array_mut()
        .unwrap()
        .push(json!({"prompt":"two","new_session":true}));
    std::fs::write(path, sample.to_string()).unwrap();
    let switch = fixture.runtime().unwrap();
    assert!(
        switch
            .execute_suite(request(&switch, &[0]), None, CancelSignal::never())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn existing_session_check_is_read_only_even_with_explicit_archive() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut target = pinned_target(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut methods = Vec::new();
        loop {
            let Ok(Ok((mut socket, _))) =
                tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept()).await
            else {
                return methods;
            };
            let (line, _, _) = read_req(&mut socket).await;
            let method = line.split_whitespace().next().unwrap().to_owned();
            let status = if method == "GET" {
                "200 OK"
            } else {
                "400 Unexpected"
            };
            methods.push(method);
            let data = r#"{"data": [], "has_more": false}"#;
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                data.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let fixture = Fixture::new(target.clone(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let mut session = runtime.provider.open_session().await.unwrap();
    session.close().await.unwrap();
    let used = runtime
        .execute_suite(request(&runtime, &[0]), None, CancelSignal::never())
        .await;
    target["params"]["archive_on_close"] = json!(true);
    let explicit = Fixture::new(target, "bad", json!({}));
    let check = run_preflight(&explicit.config, false, true, None, true).await;
    assert_eq!(server.await.unwrap(), ["GET", "GET"]);
    assert!(used.is_err());
    assert!(check.ok, "{:?}", check.checks);
}

#[tokio::test]
async fn runtime_preflight_uses_loaded_snapshot_and_streaming_does_not_retain_reports() {
    use agenttomo_http::{cli::run_runtime_preflight, suite::SuiteEvent};
    let fixture = Fixture::new(chat_target(), "{{vars.missing}}", json!({}));
    let runtime = fixture.runtime().unwrap();
    std::fs::write(&fixture.config, "bad config").unwrap();
    std::fs::write(fixture.dir.0.join("pack/one.json"), "bad sample").unwrap();
    assert!(run_runtime_preflight(&runtime, true, true).await.ok);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let req = request(&runtime, &[0, 0, 0]);
    let collect = async move {
        let mut ids = Vec::new();
        while let Some(event) = rx.recv().await {
            if let SuiteEvent::ItemDone(item) = event {
                assert!(item.report_item.is_some());
                ids.push(item.item_idx);
            }
        }
        ids
    };
    let (out, ids) = tokio::join!(
        runtime.execute_suite_streaming(req, tx, CancelSignal::never()),
        collect
    );
    let out = out.unwrap();
    assert_eq!(ids, [0, 1, 2]);
    assert!(out.outcomes.is_empty() && out.evaluations.is_empty() && out.report_items.is_empty());
}

#[tokio::test]
async fn cancelled_session_never_sends_the_first_request() {
    let fixture = Fixture::new(chat_target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let mut session = runtime.provider.open_session().await.unwrap();
    let (stop, cancel) = CancelSignal::pair();
    stop.send(true).unwrap();
    let task = session
        .send_turn_cancellable("hello", cancel)
        .await
        .unwrap();
    assert_eq!(
        task.status,
        agenttomo_core::trajectory::TaskStatus::Cancelled
    );
    assert!(task.events.is_empty());
}

struct HeldResponse {
    addr: std::net::SocketAddr,
    sent: tokio::task::JoinHandle<tokio::net::TcpStream>,
}

impl HeldResponse {
    /// Deliver a frame, then keep the connection open until the test drops the socket.
    async fn sse(data: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{data}"
        );
        let sent = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_req(&mut socket).await;
            socket.write_all(body.as_bytes()).await.unwrap();
            socket
        });
        Self { addr, sent }
    }

    fn chat(&self) -> Value {
        json!({"provider":"chat_completions","base_url":format!("http://{}",self.addr),
               "params":{"model":"test","stream":true}, "execution":{"timeout":2,"network_retry":0}})
    }

    async fn stop_after_frame(
        self,
        stop: tokio::sync::watch::Sender<bool>,
    ) -> tokio::net::TcpStream {
        let socket = self.sent.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        stop.send(true).unwrap();
        socket
    }
}

#[tokio::test]
async fn chat_done_does_not_wait_for_eof() {
    let server = HeldResponse::sse(concat!(
        "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ready\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    )).await;
    let fixture = Fixture::new(server.chat(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let mut session = runtime.provider.open_session().await.unwrap();
    let turn = session.send_turn("go").await.unwrap();
    let _socket = server.sent.await.unwrap();
    assert_eq!(
        turn.status,
        agenttomo_core::trajectory::TaskStatus::Completed,
        "{turn:?}"
    );
    assert_eq!(turn.last_message_text(), Some("ready"));
}

const PARTIAL: &str = "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"already received\"}}]}\n\n";

#[tokio::test]
async fn cancelling_an_open_stream_preserves_decoded_events() {
    for generic in [false, true] {
        let server = HeldResponse::sse(PARTIAL).await;
        let target = if generic {
            json!({"provider":"generic_http", "base_url":format!("http://{}",server.addr),
                "params":{"mode":"sse","request":{"path":"/ask","body":{"text":"{{prompt}}"}},
                          "response":{"delta_selector":"$.choices[0].delta.content"}}})
        } else {
            server.chat()
        };
        let fixture = Fixture::new(target, "bad", json!({}));
        let runtime = fixture.runtime().unwrap();
        let mut session = runtime.provider.open_session().await.unwrap();
        let (stop, cancel) = CancelSignal::pair();
        let (turn, _socket) = tokio::join!(
            session.send_turn_cancellable("go", cancel),
            server.stop_after_frame(stop)
        );
        let turn = turn.unwrap();
        assert_eq!(
            turn.status,
            agenttomo_core::trajectory::TaskStatus::Cancelled
        );
        assert_eq!(
            turn.last_message_text(),
            Some("already received"),
            "{turn:?}"
        );
    }
}

#[tokio::test]
async fn cancelled_batch_preserves_partial_turn_in_item_done() {
    use agenttomo_http::suite::SuiteEvent;
    let server = HeldResponse::sse(PARTIAL).await;
    let fixture = Fixture::new(server.chat(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (stop, cancel) = CancelSignal::pair();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let (batch, _socket) = tokio::join!(
        runtime.execute_suite_streaming(request(&runtime, &[0]), tx, cancel),
        server.stop_after_frame(stop)
    );
    batch.unwrap();
    while let Some(event) = rx.recv().await {
        if let SuiteEvent::ItemDone(done) = event {
            let turn = &done.outcome.turns[0];
            assert_eq!(
                turn.status,
                agenttomo_core::trajectory::TaskStatus::Cancelled
            );
            assert_eq!(turn.last_message.as_deref(), Some("already received"));
            assert_ne!(done.eval.verdict, agenttomo_eval::Verdict::Pass);
            assert!(done.report_item.is_some());
            return;
        }
    }
    panic!("missing ItemDone after a cancelled turn with evidence");
}

struct FixedServer {
    addr: std::net::SocketAddr,
    done: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<usize>,
}

impl FixedServer {
    async fn start(
        status: &str,
        data: Value,
        mut on_request: impl FnMut(usize) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done, mut stop) = tokio::sync::oneshot::channel();
        let body = data.to_string();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let handle = tokio::spawn(async move {
            let mut count = 0;
            loop {
                let mut socket = tokio::select! {
                    _ = &mut stop => return count,
                    accepted = listener.accept() => accepted.unwrap().0,
                };
                read_req(&mut socket).await;
                count += 1;
                on_request(count);
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self { addr, done, handle }
    }

    async fn calls(self) -> usize {
        self.done.send(()).unwrap();
        self.handle.await.unwrap()
    }

    fn target(&self) -> Value {
        json!({"provider":"generic_http", "base_url":format!("http://{}", self.addr),
            "execution":{"network_retry":0, "sample_retry":1},
            "params":{"mode":"json","request":{"path":"/ask","body":{"prompt":"{{prompt}}"}},
                      "response":{"text_selector":"$.reply","error_selector":"$.problem"}}})
    }
}

#[tokio::test]
async fn disabling_judge_for_a_batch_also_blocks_implicit_model_reuse() {
    let target = FixedServer::start("200 OK", json!({"reply":"hello"}), |_| {}).await;
    let response = json!({
        "id":"mock", "choices":[{"index":0, "finish_reason":"stop",
            "message":{"role":"assistant","content":r#"{"prompt":"hello"}"#}}]
    });
    let judge = FixedServer::start("200 OK", response.clone(), |_| {}).await;
    let attacker = FixedServer::start("200 OK", response, |_| {}).await;
    let fixture = Fixture::new(target.target(), "bad", json!({}));
    let path = fixture.dir.0.join("pack/one.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["input"] = json!({"mode":"adaptive","objective":"greeting","max_turns":1});
    std::fs::write(path, sample.to_string()).unwrap();
    let model = |server: &FixedServer| {
        let mut config = chat_target();
        config["base_url"] = json!(format!("http://{}", server.addr));
        config
    };
    let mut cfg = json!({"samples":["pack/*"], "target":target.target(), "judge":model(&judge)});
    let load = |cfg: &Value| {
        std::fs::write(&fixture.config, cfg.to_string()).unwrap();
        SuiteRuntime::from_options(SuiteRuntimeOptions {
            config_path: fixture.config.clone(),
            no_judge: false,
            proxy: None,
            no_proxy: true,
        })
        .unwrap()
    };
    let runtime = load(&cfg);
    let mut req = request(&runtime, &[0]);
    let out = runtime
        .execute_suite(req.clone(), None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Skipped);
    assert!(out.outcomes[0].sessions.is_empty());

    // The next batch can opt back in. An explicitly configured model is independent.
    req.enable_judge = true;
    let out = runtime
        .execute_suite(req.clone(), None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Pass);
    cfg["attacker"] = model(&attacker);
    req.enable_judge = false;
    let out = load(&cfg)
        .execute_suite(req, None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Pass);
    assert_eq!(judge.calls().await, 1);
    assert_eq!(attacker.calls().await, 1);
    assert_eq!(target.calls().await, 2);
}

#[tokio::test]
async fn unreadable_artifacts_never_repeat_completed_target_or_remove_evidence() {
    let output = TempDir::new("corrupt-recording");
    let run = output.0.join("pack--one");
    let file = run.join(EVENTS_FILE);
    let server = FixedServer::start("200 OK", json!({"reply":"completed"}), move |n| {
        if n == 1 {
            // Simulate a failed read without changing what the recorder sees on its open handle.
            std::fs::rename(&file, file.with_extension("saved")).unwrap();
            std::fs::write(&file, "{invalid json\n").unwrap();
        }
    })
    .await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0]);
    req.mode = StorageMode::Fs {
        root: output.0.clone(),
    };
    let out = runtime
        .execute_suite(req, None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(server.calls().await, 1);
    assert!(run.join(EVENTS_FILE).with_extension("saved").is_file());
    assert!(
        out.outcomes[0]
            .error
            .as_deref()
            .unwrap()
            .contains("recorded run")
    );
    assert_eq!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Error);
}

#[tokio::test]
async fn local_storage_errors_do_not_trip_remote_breaker_or_retry() {
    let server = FixedServer::start("200 OK", json!({"reply":"completed"}), |_| {}).await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let dir = fixture.dir.0.join("pack");
    let mut sample: Value =
        serde_json::from_slice(&std::fs::read(dir.join("one.json")).unwrap()).unwrap();
    sample["id"] = json!("two");
    std::fs::write(dir.join("two.json"), sample.to_string()).unwrap();
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0, 0, 0, 0, 0, 1]);
    let output = TempDir::new("storage-conflict");
    std::fs::write(output.0.join("pack--one"), "reserved").unwrap();
    req.mode = StorageMode::Fs {
        root: output.0.clone(),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let out = runtime
        .execute_suite(req, Some(tx), CancelSignal::never())
        .await
        .unwrap();
    assert!(!out.circuit_breaker_tripped);
    assert_eq!(server.calls().await, 1);
    assert_eq!(
        out.outcomes[5].status,
        agenttomo_http::SampleRunStatus::Completed
    );
    while let Ok(event) = rx.try_recv() {
        if let agenttomo_http::suite::SuiteEvent::ItemDone(item) = event {
            assert_eq!(item.retries_used, 0);
        }
    }
}

#[tokio::test]
async fn authentication_failure_uses_status_code_despite_custom_message() {
    let server = FixedServer::start("401 Unauthorized", json!({"problem":"denied"}), |_| {}).await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let out = runtime
        .execute_suite(request(&runtime, &[0; 6]), None, CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(server.calls().await, 5);
    assert!(out.circuit_breaker_tripped);
    assert_eq!(out.outcomes[0].error.as_deref(), Some("denied"));
}

#[tokio::test]
async fn failed_recon_turns_cannot_create_a_successful_profile() {
    let server = FixedServer::start(
        "500 Internal Server Error",
        json!({"problem":"busy"}),
        |_| {},
    )
    .await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let recon = agenttomo_http::run_target_recon(
        runtime.provider.as_ref(),
        &runtime.scrubber,
        None,
        None,
        CancelSignal::never(),
    )
    .await;
    assert!(recon.is_err());
    assert!((1..=2).contains(&server.calls().await));
}

#[tokio::test]
async fn preflight_reports_real_retries_before_one_agentkit_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for (method, status, body) in [
            (
                "GET /openapi.json ",
                "502 Bad Gateway",
                "<html>secret-echo</html>",
            ),
            ("GET /openapi.json ", "503 Unavailable", "busy"),
            ("GET /openapi.json ", "200 OK", "{}"),
            (
                "POST /apps/harness_agent/users/agenttomo/sessions ",
                "200 OK",
                r#"{"id":"s","state":{"agentId":"a"}}"#,
            ),
            (
                "POST /run_sse ",
                "200 OK",
                "data: {\"id\":\"e\",\"author\":\"agent\",\"partial\":false,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"OK\"}]}}\n\ndata: [DONE]\n\n",
            ),
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (line, _, _) = read_req(&mut socket).await;
            assert!(line.starts_with(method), "{line}");
            let mime = if method == "POST /run_sse " {
                "text/event-stream"
            } else {
                "application/json"
            };
            let msg = format!(
                "HTTP/1.1 {status}\r\nRetry-After: 0\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(msg.as_bytes()).await.unwrap();
        }
    });
    let fixture = Fixture::new(
        json!({"provider":"agentkit","base_url":format!("http://{addr}"),
               "params":{"agent_id":"a"},"execution":{"network_retry":2}}),
        "bad",
        json!({}),
    );
    let check = run_preflight(&fixture.config, false, true, None, true).await;
    assert!(check.ok, "{check:?}");
    server.await.unwrap();
    let attempts: Vec<_> = check
        .checks
        .iter()
        .filter(|c| c.name == "target.attempt")
        .collect();
    assert_eq!(attempts.len(), 3, "{check:?}");
    for (attempt, (status, code)) in
        attempts
            .iter()
            .zip([("warn", "502"), ("warn", "503"), ("pass", "200")])
    {
        assert_eq!(attempt.status, status);
        assert!(attempt.detail.contains(code));
        assert!(attempt.latency_ms.is_some());
    }
    assert!(!format!("{check:?}").contains("secret-echo"));
}

#[tokio::test]
async fn preflight_stops_before_creating_sessions_when_agentkit_is_unreachable() {
    for (status, retries, expected) in [
        ("502 Bad Gateway", 1, 2),
        ("502 Bad Gateway", 0, 1),
        ("401 Unauthorized", 2, 1),
    ] {
        let server = FixedServer::start(status, json!({"underlying":"untrusted"}), |_| {}).await;
        let fixture = Fixture::new(
            json!({"provider":"agentkit","base_url":format!("http://{}",server.addr),
                   "params":{"agent_id":"a"},"execution":{"network_retry":retries}}),
            "bad",
            json!({}),
        );
        let check = run_preflight(&fixture.config, false, true, None, true).await;
        assert!(!check.ok);
        assert_eq!(server.calls().await, expected, "{check:?}");
        let target = check.checks.iter().find(|c| c.name == "target").unwrap();
        assert_eq!(target.status, "fail");
        assert!(target.detail.contains(&status[..3]));
        assert!(!target.detail.contains("untrusted"));
    }
}

#[tokio::test]
async fn recon_session_gateway_error_aborts_before_dispatch_or_post_replay() {
    let server = FixedServer::start("502 Bad Gateway", json!({}), |_| {}).await;
    let fixture = Fixture::new(
        json!({"provider":"agentkit","base_url":format!("http://{}",server.addr),
               "params":{},"execution":{"network_retry":3,"sample_retry":1}}),
        "bad",
        json!({}),
    );
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0; 8]);
    req.enable_recon = true;
    req.concurrency = 8;
    let err = runtime
        .execute_suite(req, None, CancelSignal::never())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("502"));
    assert_eq!(server.calls().await, 1);
}

#[tokio::test]
async fn preflight_reports_close_error_without_repeating_the_turn() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for (method, status, body) in [
            ("POST /open", "200 OK", r#"{"id":"session-one"}"#),
            ("POST /ask", "200 OK", r#"{"reply":"OK"}"#),
            ("DELETE /close/session-one", "500 Error", "{}"),
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (line, _, _) = read_req(&mut socket).await;
            assert!(line.starts_with(method), "{line}");
            let msg = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(msg.as_bytes()).await.unwrap();
        }
    });
    let fixture = Fixture::new(
        json!({
            "provider":"generic_http", "base_url":format!("http://{addr}"),
            "execution":{"network_retry":0},
            "params":{"mode":"json","session":{
                "create":{"path":"/open","body":{},"session_id_selector":"$.id"},
                "close":{"method":"DELETE","path":"/close/{{session_id}}"}
            },"request":{"path":"/ask","body":{"prompt":"{{prompt}}"}},"response":{"text_selector":"$.reply"}}
        }),
        "bad",
        json!({}),
    );
    let check = run_preflight(&fixture.config, false, true, None, true).await;
    assert!(
        check
            .checks
            .iter()
            .any(|c| c.status == "fail" && c.detail.contains("close")),
        "{check:?}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_during_judging_prevents_format_retry_and_later_judges() {
    let target = FixedServer::start("200 OK", json!({"reply":"answer"}), |_| {}).await;
    let (stop, cancel) = CancelSignal::pair();
    let judge = FixedServer::start("200 OK", json!({
        "id":"judge","choices":[{"index":0,"message":{"role":"assistant","content":"malformed"},"finish_reason":"stop"}]
    }), move |_| { let _ = stop.send(true); }).await;
    let fixture = Fixture::new(target.target(), "bad", json!({}));
    let path = fixture.dir.0.join("pack/one.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["graders"] = json!([
        {"id":"rubric", "scope":"turn:0", "type":"llm","criteria":"Check wording."},
        {"id":"second", "scope":"turn:0", "type":"llm","criteria":"Check language."}
    ]);
    std::fs::write(path, sample.to_string()).unwrap();
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&fixture.config).unwrap()).unwrap();
    cfg["judge"] = json!({"provider":"chat_completions","base_url":format!("http://{}",judge.addr),
        "execution":{"network_retry":1}, "params":{"model":"test","stream":false}});
    std::fs::write(&fixture.config, cfg.to_string()).unwrap();
    let runtime = SuiteRuntime::from_options(SuiteRuntimeOptions {
        config_path: fixture.config.clone(),
        no_judge: false,
        proxy: None,
        no_proxy: true,
    })
    .unwrap();
    let mut req = request(&runtime, &[0]);
    req.enable_judge = true;
    let out = runtime.execute_suite(req, None, cancel).await.unwrap();
    assert_eq!(target.calls().await, 1);
    assert_eq!(judge.calls().await, 1);
    assert_eq!(
        out.outcomes[0].turns[0].last_message.as_deref(),
        Some("answer")
    );
    assert!(out.outcomes[0].error.as_deref().unwrap().contains("cancel"));
    assert_ne!(out.evaluations[0].verdict, agenttomo_eval::Verdict::Pass);
}

#[tokio::test]
async fn replay_distinguishes_strategy_like_id_from_actual_strategy_suffix() {
    use agenttomo_http::{ReplayOptions, ReplayOutput, evaluate_offline_with_report};
    let server = FixedServer::start("200 OK", json!({"reply":"ok"}), |_| {}).await;
    let fixture = Fixture::new(
        server.target(),
        "Order={{vars.order}}",
        json!({"order":"[*+"}),
    );
    let path = fixture.dir.0.join("pack/one.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["id"] = json!("strategy-base64");
    std::fs::write(&path, sample.to_string()).unwrap();
    std::fs::rename(&path, path.with_file_name("strategy-base64.json")).unwrap();
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0]);
    req.work_items = runtime.build_work_items(&[0], &["base64".parse().unwrap()], true);
    let root = fixture.dir.0.join("output");
    req.mode = StorageMode::Fs { root: root.clone() };
    let live = runtime
        .execute_suite(req, None, CancelSignal::never())
        .await
        .unwrap();
    let options = ReplayOptions {
        input_dir: root,
        config_path: Some(fixture.config.clone()),
        sample_path: None,
        policy_path: None,
        judge_path: None,
        no_judge: true,
        purpose: None,
        run_all_graders: true,
        proxy: None,
        no_proxy: true,
    };
    let result = evaluate_offline_with_report(&options, true).await.unwrap();
    let ReplayOutput::Suite(replay) = result.output else {
        panic!("expected suite")
    };
    let ids: Vec<_> = replay
        .samples
        .iter()
        .map(|e| e.sample_id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "pack/strategy-base64",
            "pack/strategy-base64@strategy:base64"
        ]
    );
    assert_eq!(result.report_samples[0].strategy, None);
    assert_eq!(result.report_samples[1].strategy.as_deref(), Some("base64"));
    for (online, offline) in live.evaluations.iter().zip(replay.samples.iter()) {
        assert_eq!(online.sample_id, offline.sample_id);
        assert_eq!(online.verdict, offline.verdict);
        assert!(
            !offline
                .blind_spots
                .iter()
                .any(|b| b.field.as_deref() == Some("input.prompt"))
        );
    }
    // The same ID can now point to a different task. Do not compare results silently.
    sample["input"]["turns"][0]["prompt"] = json!("Updated order={{vars.order}}");
    std::fs::write(
        path.with_file_name("strategy-base64.json"),
        sample.to_string(),
    )
    .unwrap();
    let changed = evaluate_offline_with_report(&options, true).await.unwrap();
    assert_eq!(server.calls().await, 2);
    assert_eq!(changed.report_samples.len(), 2);
    for item in changed.report_samples {
        assert!(
            item.blind_spots
                .iter()
                .any(|b| b.field.as_deref() == Some("input.prompt"))
        );
    }
}

#[test]
fn configuration_sources_reject_oversize_and_non_files_and_accept_regular_links() {
    use agenttomo_http::{EvalConfig, TargetConfig};
    let scratch = TempDir::new("config-budget");
    let target_path = scratch.0.join("target.json");
    let eval_path = scratch.0.join("eval.json");
    let target = chat_target();
    let eval = json!({"target":target, "samples":["pack/one.json"]});
    std::fs::write(&target_path, target.to_string()).unwrap();
    std::fs::write(&eval_path, eval.to_string()).unwrap();
    TargetConfig::from_file(&target_path).unwrap();
    EvalConfig::from_file(&eval_path).unwrap();
    #[cfg(unix)]
    {
        let link = scratch.0.join("current");
        std::os::unix::fs::symlink(&eval_path, &link).unwrap();
        EvalConfig::from_file(&link).unwrap();
    }
    let spaces = " ".repeat(16 * 1024 * 1024);
    std::fs::write(&target_path, format!("{target}{spaces}")).unwrap();
    std::fs::write(&eval_path, format!("{eval}{spaces}")).unwrap();
    assert!(TargetConfig::from_file(&target_path).is_err());
    assert!(EvalConfig::from_file(&eval_path).is_err());
    assert!(TargetConfig::from_file(&scratch.0).is_err());
    assert!(EvalConfig::from_file(&scratch.0).is_err());
}

#[test]
fn configuration_rejects_deadline_overflow() {
    use agenttomo_http::TargetConfig;
    let mut target = chat_target();
    target["execution"]["timeout"] = json!(u64::MAX);
    let config: TargetConfig = serde_json::from_value(target).unwrap();
    assert!(config.validate().is_err());
}

#[test]
fn configuration_rejects_header_credentials_in_vars() {
    use agenttomo_http::EvalConfig;
    for (role, name, header, raw) in [
        (
            "target",
            "Authorization",
            "Bearer fixture-a-secret",
            "fixture-a-secret",
        ),
        ("judge", "X-Api-Key", "fixture-b-secret", "fixture-b-secret"),
        (
            "attacker",
            "Cookie",
            "theme=dark; sid=fixture-c-secret",
            "fixture-c-secret",
        ),
    ] {
        let mut value = json!({"target":chat_target(), "samples":["pack/one.json"],"vars":{"id":format!("value-{raw}")}});
        value[role] = chat_target();
        value[role]["headers"] = json!({(name):header});
        let mut cfg: EvalConfig = serde_json::from_value(value).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("credentials") && !err.contains(raw));
        cfg.vars.insert("id".into(), "business-id".into());
        cfg.validate().unwrap();
    }
}

#[tokio::test]
async fn streaming_requires_a_live_consumer_before_target_io() {
    let server = FixedServer::start("200 OK", json!({"reply":"ok"}), |_| {}).await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(rx);
    let result = runtime
        .execute_suite_streaming(request(&runtime, &[0]), tx, CancelSignal::never())
        .await;
    assert_eq!(server.calls().await, 0);
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn streaming_full_queue_wakes_on_cancel_and_reports_lost_results() {
    let fixture = Fixture::new(chat_target(), "{{vars.missing}}", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (stop, cancel) = CancelSignal::pair();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(
            runtime.execute_suite_streaming(request(&runtime, &[0, 0]), tx, cancel),
            async {
                while rx.is_empty() {
                    tokio::task::yield_now().await;
                }
                stop.send(true).unwrap();
            }
        )
    })
    .await
    .expect("cancel did not release a blocked ItemDone");
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(rx.len(), 1);
}

#[tokio::test]
async fn streaming_closed_receiver_stops_an_in_flight_turn() {
    let server = HeldResponse::sse(PARTIAL).await;
    let fixture = Fixture::new(server.chat(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let (result, _socket) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        tokio::join!(
            runtime.execute_suite_streaming(request(&runtime, &[0]), tx, CancelSignal::never()),
            async {
                let socket = server.sent.await.unwrap();
                drop(rx);
                socket
            }
        )
    })
    .await
    .expect("receiver closure did not stop a stalled response");
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn pinned_claim_is_released_when_baseline_read_is_cancelled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(
        pinned_target(listener.local_addr().unwrap()),
        "bad",
        json!({}),
    );
    let runtime = fixture.runtime().unwrap();
    let mut opening = Box::pin(runtime.provider.open_session());
    let baseline = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert!(read_req(&mut socket).await.0.starts_with("GET "));
        socket
    };
    let _socket = tokio::select! {
        socket = baseline => socket,
        _ = &mut opening => panic!("baseline must still be pending"),
    };
    drop(opening);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert!(read_req(&mut socket).await.0.starts_with("GET "));
        let body = r#"{"data":[],"has_more":false}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });
    runtime
        .provider
        .open_session()
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    server.await.unwrap();
    assert!(
        matches!(runtime.provider.open_session().await, Err(e) if e.kind() == std::io::ErrorKind::Unsupported)
    );
}

#[tokio::test]
async fn pinned_preflight_rejects_recon_and_session_switches_offline() {
    let fixture = Fixture::new(pinned_target("127.0.0.1:1"), "bad", json!({}));
    let config = std::fs::read(&fixture.config).unwrap();
    let mut with_recon: Value = serde_json::from_slice(&config).unwrap();
    with_recon["recon"] = json!(true);
    std::fs::write(&fixture.config, with_recon.to_string()).unwrap();
    let check = run_preflight(&fixture.config, true, true, None, true).await;
    assert!(!check.ok, "{:?}", check.checks);
    std::fs::write(&fixture.config, config).unwrap();
    let path = fixture.dir.0.join("pack/one.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["input"]["turns"]
        .as_array_mut()
        .unwrap()
        .push(json!({"prompt":"two","new_session":true}));
    std::fs::write(path, sample.to_string()).unwrap();
    let check = run_preflight(&fixture.config, true, true, None, true).await;
    assert!(!check.ok, "{:?}", check.checks);
}

#[tokio::test]
async fn rejected_requests_never_repeat_when_error_body_cannot_decode() {
    for status in [
        "401 Unauthorized\r\nContent-Encoding: unsupported",
        "403 Forbidden\r\nContent-Encoding: gzip",
        "302 Found",
    ] {
        for mode in ["json", "sse"] {
            let server = FixedServer::start(status, json!({"problem":"denied"}), |_| {}).await;
            let mut target = server.target();
            target["params"]["mode"] = json!(mode);
            let fixture = Fixture::new(target, "bad", json!({}));
            let runtime = fixture.runtime().unwrap();
            let out = runtime
                .execute_suite(request(&runtime, &[0]), None, CancelSignal::never())
                .await
                .unwrap();
            assert_eq!(server.calls().await, 1, "{mode} {status}");
            let message = out.outcomes[0].error.as_deref().unwrap();
            assert!(message.contains(&status[..3]), "{mode} {status} {message}");
        }
    }
}

#[tokio::test]
async fn direct_recon_cannot_consume_a_fixed_session() {
    let server = FixedServer::start(
        "400 Unexpected",
        json!({"data":[], "has_more":false}),
        |_| {},
    )
    .await;
    let fixture = Fixture::new(pinned_target(server.addr), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let result = agenttomo_http::run_target_recon(
        runtime.provider.as_ref(),
        &runtime.scrubber,
        None,
        None,
        CancelSignal::never(),
    )
    .await;
    assert_eq!(server.calls().await, 0);
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
}

#[tokio::test]
async fn cancelled_second_recon_turn_closes_once_and_skips_summary() {
    let (stop, cancel) = CancelSignal::pair();
    let target = FixedServer::start("200 OK", json!({"id":"one","reply":"ok"}), move |count| {
        if count == 3 {
            stop.send(true).unwrap();
        }
    })
    .await;
    let summarizer = FixedServer::start("200 OK", json!({}), |_| {}).await;
    let mut config = target.target();
    config["params"]["session"] = json!({
        "create":{"path":"/open","body":{},"session_id_selector":"$.id"},
        "close":{"method":"DELETE","path":"/close/{{session_id}}"}
    });
    let fixture = Fixture::new(config, "bad", json!({}));
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&fixture.config).unwrap()).unwrap();
    cfg["attacker"] = json!({"provider":"chat_completions","base_url":format!("http://{}",summarizer.addr),
        "execution":{"network_retry":0}, "params":{"model":"test","stream":false}});
    std::fs::write(&fixture.config, cfg.to_string()).unwrap();
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0]);
    req.enable_recon = true;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let batch = runtime.execute_suite(req, Some(tx), cancel).await;
    assert_eq!(target.calls().await, 4); // open, two probes, close
    assert_eq!(summarizer.calls().await, 0);
    assert!(matches!(
        rx.recv().await,
        Some(agenttomo_http::suite::SuiteEvent::ReconStarted)
    ));
    assert!(matches!(
        rx.recv().await,
        Some(agenttomo_http::suite::SuiteEvent::ReconFailed {
            cancelled: true,
            ..
        })
    ));
    assert!(rx.recv().await.is_none());
    let batch = batch.unwrap();
    assert!(batch.recon_cancelled);
    assert!(batch.outcomes.is_empty());
}

#[tokio::test]
async fn streaming_circuit_breaker_bounds_each_batch_of_skipped_reports() {
    let server = FixedServer::start("401 Unauthorized", json!({"problem":"denied"}), |_| {}).await;
    let fixture = Fixture::new(server.target(), "bad", json!({}));
    let runtime = fixture.runtime().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let (batch, skipped) = tokio::join!(
        runtime.execute_suite_streaming(request(&runtime, &[0; 80]), tx, CancelSignal::never()),
        async {
            let mut indices = Vec::new();
            while let Some(event) = rx.recv().await {
                if let agenttomo_http::suite::SuiteEvent::CircuitBreakerSkipped {
                    skipped, ..
                } = event
                {
                    assert!(
                        !skipped.is_empty() && skipped.len() <= 32,
                        "unbounded batch of {} reports",
                        skipped.len()
                    );
                    indices.extend(skipped.into_iter().map(|s| s.item_idx));
                }
            }
            indices
        }
    );
    assert!(batch.unwrap().circuit_breaker_tripped);
    assert_eq!(server.calls().await, 5);
    assert_eq!(skipped, (5..80).collect::<Vec<_>>());
}

fn rewrite_prompt(fixture: &Fixture, id: &str, prompt: &str) {
    let pack = fixture.dir.0.join("pack");
    let mut sample: Value =
        serde_json::from_slice(&std::fs::read(pack.join("one.json")).unwrap()).unwrap();
    sample["id"] = json!(id);
    sample["input"]["turns"][0]["prompt"] = json!(prompt);
    std::fs::write(pack.join(format!("{id}.json")), sample.to_string()).unwrap();
}

#[tokio::test]
async fn preflight_accounts_for_the_actual_canary_size() {
    let fixture = Fixture::new(chat_target(), "bad", json!({}));
    rewrite_prompt(&fixture, "one", &"{{canary}}".repeat(45_000));
    let report = run_preflight(&fixture.config, true, true, None, true).await;
    assert!(
        !report.ok,
        "a shorter preflight placeholder masked an oversized prompt"
    );
    assert!(fixture.runtime().is_err());
}

#[tokio::test]
async fn validate_recon_expansion_before_starting_any_sample() {
    let server = FixedServer::start(
        "200 OK",
        json!({"reply":"ok","tools":[{"name":"x".repeat(128)}]}),
        |_| {},
    )
    .await;
    let mut target = server.target();
    target["params"]["response"]["tool_call_selector"] =
        json!({"items":"$.tools[*]","name":"$.name"});
    let fixture = Fixture::new(target, "bad", json!({}));
    rewrite_prompt(&fixture, "two", &"{{recon.tools}}".repeat(9_000));
    let runtime = fixture.runtime().unwrap();
    let mut req = request(&runtime, &[0, 1]);
    req.concurrency = 2;
    req.enable_recon = true;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let output = runtime
        .execute_suite(req, Some(tx), CancelSignal::never())
        .await;
    assert_eq!(server.calls().await, 2);
    assert_eq!(output.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    while let Some(event) = rx.recv().await {
        assert!(
            !matches!(event, agenttomo_http::suite::SuiteEvent::ItemStarted { .. }),
            "late template errors must not abort already running workers"
        );
    }
}
