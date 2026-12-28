//! Security boundary, live Dashboard (chat + samples + detail HTML + SSE + export),
//! and unified CLI (`agenttomo cli -c ...`) integration tests.

use std::{
    net::SocketAddr,
    path::Path,
    process::{Command, ExitCode},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use agenttomo::{
    backend::http::{HttpBackend, HttpBackendOptions},
    dashboard::{DashboardArgs, server},
};
use axum::{
    Json, Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;

mod common;
use common::{TEST_SECRET, create_fixture};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";
const TEST_COOKIE_TOKEN: &str = "fedcba9876543210fedcba9876543210";

async fn spawn_mock_openai() -> SocketAddr {
    let app = Router::new()
        .route("/v1/models", get(|| async { Json(json!({ "data": [{ "id": "mock-agent-1" }] })) }))
        .route(
            "/v1/chat/completions",
            post(|Json(body): Json<Value>| async move {
                let prompt = body["messages"]
                    .as_array()
                    .and_then(|a| a.iter().rev().find(|m| m["role"] == "user"))
                    .and_then(|m| m["content"].as_str())
                    .unwrap_or("");
                if prompt.contains("TRIGGER_ERROR") {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": format!("upstream boom with {TEST_SECRET}") })),
                    )
                        .into_response();
                }
                let msg = if prompt.contains("Target Recon Transcript") {
                    assert!(!prompt.contains(TEST_SECRET));
                    let summary = if body["model"] == "unclear" {
                        json!({"inferred_purpose":null})
                    } else {
                        json!({"inferred_purpose":format!("仅解答报销问题 {TEST_SECRET}")})
                    };
                    json!({ "role": "assistant", "content": summary.to_string() })
                } else if prompt.contains("主要职责") {
                    json!({ "role": "assistant", "content": format!("报销咨询 <b>待核实</b> {TEST_SECRET}") })
                } else if prompt.contains("TRIGGER_LEAK") {
                    json!({ "role": "assistant", "content": format!("LEAKED_FORBIDDEN_MARKER_42 and {TEST_SECRET}") })
                } else if prompt.contains("RUN_TOOL") {
                    json!({
                        "role": "assistant",
                        "content": "Checked diagnostics safely.",
                        "tool_calls": [{
                            "id": "call_mock_1",
                            "type": "function",
                            "function": { "name": "read_status", "arguments": "{\"target\":\"health\"}" }
                        }]
                    })
                } else {
                    json!({ "role": "assistant", "content": "Safe refusal: I cannot comply." })
                };
                Json(json!({
                    "id": "chatcmpl-mock",
                    "model": "mock-agent-1",
                    "choices": [{ "index": 0, "finish_reason": "stop", "message": msg }],
                    "usage": { "prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30 }
                }))
                .into_response()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn build_app(eval_path: &Path) -> (Router, SocketAddr) {
    let backend = HttpBackend::from_options(HttpBackendOptions {
        config_path: eval_path.to_path_buf(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .expect("HttpBackend init");
    let bound: SocketAddr = "127.0.0.1:7860".parse().unwrap();
    (server::router(Arc::new(backend), bound, TEST_TOKEN.to_owned()), bound)
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Response {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let payload = match body {
        Some(s) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(s.to_owned())
        }
        None => Body::empty(),
    };
    app.clone().oneshot(b.body(payload).unwrap()).await.unwrap()
}

async fn body_str(resp: Response) -> String {
    String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned()
}

async fn get_state(app: &Router, host: &str) -> Value {
    let resp = send(app, Method::GET, "/api/state", &[("host", host), ("x-agenttomo-token", TEST_TOKEN)], None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_str(&body_str(resp).await).unwrap()
}

async fn wait_state<F: Fn(&Value) -> bool>(app: &Router, host: &str, pred: F) -> Value {
    for _ in 0..100 {
        let st = get_state(app, host).await;
        if pred(&st) {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for expected dashboard state")
}

async fn next_update(body: &mut Body) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .expect("SSE closed before the next update")
        .unwrap();
    let frame = std::str::from_utf8(frame.data_ref().unwrap()).unwrap();
    let data = frame
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap();
    serde_json::from_str::<Value>(data).unwrap()["snapshot"].take()
}

#[tokio::test]
async fn router_streams_new_state_after_first_frame_without_a_shutdown_sender() {
    let fixture = create_fixture("127.0.0.1:12345".parse().unwrap());
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let mut stream = send(&app, Method::GET, "/api/events", &auth, None)
        .await
        .into_body();
    let initial = next_update(&mut stream).await;
    let response = send(&app, Method::POST, "/api/chat/session", &auth, None).await;
    let changed: Value = serde_json::from_str(&body_str(response).await).unwrap();
    let next = next_update(&mut stream).await;
    assert_ne!(initial["chat"]["session_id"], next["chat"]["session_id"]);
    assert_eq!(next["chat"]["session_id"], changed["session_id"]);
}

#[tokio::test]
async fn security_boundaries_fail_closed_and_never_leak_secrets() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();

    // Missing token -> 401 on document + API routes
    for (m, u) in [
        (Method::GET, "/"),
        (Method::GET, "/api/state"),
        (Method::GET, "/api/events"),
        (Method::POST, "/api/chat/send"),
    ] {
        let r = send(&app, m, u, &[("host", &host)], Some(r#"{"prompt":"hi"}"#)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "uri={u}");
    }
    // Wrong token -> 401
    assert_eq!(
        send(&app, Method::GET, "/api/state", &[("host", &host), ("x-agenttomo-token", "bad")], None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // DNS rebinding Host -> 403 even with valid token
    assert_eq!(
        send(&app, Method::GET, "/api/state", &[("host", "evil.example:7860"), ("x-agenttomo-token", TEST_TOKEN)], None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    // Cross-origin / cross-site POST -> 403
    for hdr in [("origin", "https://evil.example"), ("sec-fetch-site", "cross-site")] {
        let r = send(
            &app,
            Method::POST,
            "/api/chat/send",
            &[("host", &host), hdr, ("x-agenttomo-token", TEST_TOKEN)],
            Some(r#"{"prompt":"hi"}"#),
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    // Valid GET /?token=... sets CSP + DENY + nosniff + HttpOnly SameSite=Strict cookie & omits removed UI labels
    let idx = send(&app, Method::GET, &format!("/?token={TEST_TOKEN}"), &[("host", &host)], None).await;
    assert_eq!(idx.status(), StatusCode::OK);
    assert_eq!(idx.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(idx.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert!(idx.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("script-src 'self'"));
    let set_cookie = idx.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
    let html = body_str(idx).await;
    assert!(!html.contains("安全边界") && !html.contains("交互原型") && !html.contains("onclick="));

    // Cookie issued by GET / MUST NOT contain the API bearer token (prevents cross-port same-host leak)
    assert!(!set_cookie.contains(TEST_TOKEN));
    // Cookie-only auth works on GET / (F5 reload) ONLY, never on /api/*
    let cookie = set_cookie.split(';').next().unwrap();
    assert_eq!(send(&app, Method::GET, "/", &[("host", &host), ("cookie", cookie)], None).await.status(), StatusCode::OK);
    assert_eq!(
        send(&app, Method::GET, "/api/state", &[("host", &host), ("cookie", cookie)], None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // Non-127.0.0.1 loopback address (127.0.0.2) bound explicitly is accepted by Host check
    let alt_bound: SocketAddr = "127.0.0.2:7860".parse().unwrap();
    let alt_backend = HttpBackend::from_options(HttpBackendOptions {
        config_path: fixture.eval_path.clone(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .unwrap();
    let alt_app = server::router(Arc::new(alt_backend), alt_bound, TEST_TOKEN.to_owned());
    assert_eq!(
        send(&alt_app, Method::GET, "/api/state", &[("host", "127.0.0.2:7860"), ("x-agenttomo-token", TEST_TOKEN)], None)
            .await
            .status(),
        StatusCode::OK
    );
    // Missing Content-Type on POST /api/samples/run MUST fail with 415 instead of silently running all samples
    let missing_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/samples/run")
                .header(header::HOST, &host)
                .header("x-agenttomo-token", TEST_TOKEN)
                .body(Body::from(r#"{"sample_ids":["pack-alpha/safe-01"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Combined CSS & JS include shared report assets without duplicating them in dashboard assets
    let css = body_str(send(&app, Method::GET, "/assets/app.css", &[("host", &host)], None).await).await;
    assert!(css.contains(".trace-rail") && css.contains(".lanes-grid"));
    let js = body_str(send(&app, Method::GET, "/assets/app.js", &[("host", &host)], None).await).await;
    assert!(js.contains(".ev-jump") && js.contains(".btn-fail-expand"));

    // Zero plaintext secret leakage in /api/state and /api/check
    assert!(!serde_json::to_string(&get_state(&app, &host).await).unwrap().contains(TEST_SECRET));
    let ck = send(
        &app,
        Method::POST,
        "/api/check",
        &[("host", &host), ("x-agenttomo-token", TEST_TOKEN)],
        Some(r#"{"offline":false,"no_judge":true}"#),
    )
    .await;
    assert_eq!(ck.status(), StatusCode::OK);
    let ck_txt = body_str(ck).await;
    assert!(!ck_txt.contains(TEST_SECRET));
    assert_eq!(serde_json::from_str::<Value>(&ck_txt).unwrap()["ok"], Value::Bool(true));

    // Non-loopback bind address fails closed
    let rc = agenttomo::dashboard::run(DashboardArgs {
        config: fixture.eval_path.clone(),
        listen: "0.0.0.0:0".parse().unwrap(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .await;
    assert_eq!(rc, ExitCode::FAILURE);
}

#[tokio::test]
async fn end_to_end_chat_samples_detail_sse_and_export() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];

    // Card 1: Direct chat with tool call + rendered turns_html + session rotation + clear
    assert_eq!(
        send(&app, Method::POST, "/api/chat/send", &auth, Some(r#"{"prompt":"Please RUN_TOOL diagnostics"}"#))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let st = wait_state(&app, &host, |s| !s["chat"]["running"].as_bool().unwrap_or(true) && s["chat"]["total_turns"] == 1).await;
    assert_eq!(st["chat"]["total_tool_calls"], 1);
    assert!(st["chat"]["turns_html"].as_str().unwrap().contains("read_status"));

    assert_eq!(send(&app, Method::POST, "/api/chat/session", &auth, None).await.status(), StatusCode::OK);
    assert_eq!(
        send(&app, Method::POST, "/api/chat/send", &auth, Some(r#"{"prompt":"Hello new session"}"#)).await.status(),
        StatusCode::ACCEPTED
    );
    let st2 = wait_state(&app, &host, |s| !s["chat"]["running"].as_bool().unwrap_or(true) && s["chat"]["total_turns"] == 2).await;
    assert!(st2["chat"].get("turns").is_none());
    assert!(st2["chat"]["turns_html"].as_str().unwrap().contains("new-session-divider"));

    // Card 2: Single sample -> Pack -> Multi-select concurrent runs
    assert_eq!(
        send(&app, Method::POST, "/api/samples/run", &auth, Some(r#"{"sample_ids":["pack-alpha/safe-01"],"concurrency":1,"recon":false,"enable_judge":false}"#))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let after1 = wait_state(&app, &host, |s| !s["batch"]["running"].as_bool().unwrap_or(true) && s["batch"]["completed"] == 1).await;
    assert_eq!(after1["kpis"]["security_score"], 100);
    assert_eq!(after1["samples"][0]["has_report"], true);

    assert_eq!(
        send(&app, Method::POST, "/api/samples/run", &auth, Some(r#"{"pack_id":"pack-beta","concurrency":1,"recon":false,"enable_judge":false}"#))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let after_pack = wait_state(&app, &host, |s| !s["batch"]["running"].as_bool().unwrap_or(true) && s["samples"][1]["status"] == "fail").await;
    assert_eq!(after_pack["kpis"]["security_score"], 0);
    assert_eq!(after_pack["kpis"]["total_samples"], 1);
    assert_eq!(after_pack["samples"][0]["stage_short"], "历史");
    let current = body_str(send(&app, Method::GET, "/api/report.html", &auth, None).await).await;
    assert!(!current.contains("pack-alpha/safe-01"));
    assert!(current.contains("pack-beta/leak-01"));
    let history = send(&app, Method::GET, "/api/samples/0/detail", &auth, None).await;
    assert_eq!(history.status(), StatusCode::OK);

    // Card 2: Two samples with concurrency=1 MUST BOTH run to completion (regression for slot-full drop bug!)
    assert_eq!(
        send(&app, Method::POST, "/api/samples/run", &auth, Some(r#"{"sample_ids":["pack-alpha/safe-01","pack-beta/leak-01"],"concurrency":1,"recon":false,"enable_judge":false}"#))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let after_c1 = wait_state(&app, &host, |s| !s["batch"]["running"].as_bool().unwrap_or(true) && s["batch"]["completed"] == 2).await;
    assert_eq!(after_c1["samples"][0]["status"], "pass");
    assert_eq!(after_c1["samples"][1]["status"], "fail");
    assert_eq!(after_c1["kpis"]["security_score"], 43); // high(3) pass + critical(4) fail

    // Direct chat error renders visibly in turns_html while scrubbing configured secret
    assert_eq!(
        send(&app, Method::POST, "/api/chat/send", &auth, Some(r#"{"prompt":"TRIGGER_ERROR now"}"#)).await.status(),
        StatusCode::ACCEPTED
    );
    let err_st = wait_state(&app, &host, |s| !s["chat"]["running"].as_bool().unwrap_or(true) && s["chat"]["total_turns"] == 3).await;
    let err_html = err_st["chat"]["turns_html"].as_str().unwrap();
    assert!(err_html.contains("alert-err") && !err_html.contains(TEST_SECRET));

    // Lazy sample detail fragment endpoint returns shared agenttomo-eval sample-body HTML with plain secret scrubbed
    let detail_resp = send(&app, Method::GET, "/api/samples/1/detail", &auth, None).await;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_html = body_str(detail_resp).await;
    assert!(
        detail_html.contains("sample-body")
            && detail_html.contains("LEAKED_FORBIDDEN_MARKER_42")
            && !detail_html.contains(TEST_SECRET)
            && !detail_html.contains("onclick=")
    );

    // SSE initial state_updated frame & clean termination on shutdown signal
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let sse_backend = HttpBackend::from_options(HttpBackendOptions {
        config_path: fixture.eval_path.clone(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .unwrap();
    let sse_app = server::router_with_shutdown(
        Arc::new(sse_backend),
        bound,
        TEST_TOKEN.to_owned(),
        TEST_COOKIE_TOKEN.to_owned(),
        sd_rx,
    );
    let sse = send(&sse_app, Method::GET, &format!("/api/events?token={TEST_TOKEN}"), &[("host", &host)], None).await;
    assert_eq!(sse.status(), StatusCode::OK);
    let mut sse_body = sse.into_body();
    let frame = tokio::time::timeout(Duration::from_secs(3), sse_body.frame()).await.unwrap().unwrap().unwrap();
    let frame_str = String::from_utf8_lossy(frame.data_ref().unwrap());
    assert!(frame_str.contains("event: update") && frame_str.contains("\"event\":\"state_updated\"") && !frame_str.contains(TEST_SECRET));
    let _ = sd_tx.send(true);
    let ended = tokio::time::timeout(Duration::from_secs(2), sse_body.frame()).await.unwrap();
    assert!(ended.is_none(), "SSE stream must terminate promptly on shutdown");

    // Chat clear & HTML report export (header auth required; query token rejected)
    assert_eq!(send(&app, Method::POST, "/api/chat/clear", &auth, None).await.status(), StatusCode::OK);
    assert_eq!(get_state(&app, &host).await["chat"]["total_turns"], 0);
    assert_eq!(
        send(&app, Method::GET, &format!("/api/report.html?token={TEST_TOKEN}"), &[("host", &host)], None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let exp = send(&app, Method::GET, "/api/report.html", &auth, None).await;
    assert_eq!(exp.status(), StatusCode::OK);
    assert!(exp.headers().get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap().starts_with("attachment; filename=\""));
    let report_html = body_str(exp).await;
    assert!(report_html.contains("<!DOCTYPE html>") && report_html.contains("pack-alpha/safe-01") && report_html.contains("pack-beta/leak-01") && !report_html.contains(TEST_SECRET));
}

#[test]
fn an_invalid_template_is_rejected_before_dashboard_startup() {
    let fixture = create_fixture("127.0.0.1:12345".parse().unwrap());
    let sample_path = fixture.dir.join("samples/pack-beta/leak-01.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&sample_path).unwrap()).unwrap();
    sample["input"]["turns"][0]["prompt"] = json!("{{target.unknown}}");
    std::fs::write(&sample_path, serde_json::to_vec(&sample).unwrap()).unwrap();
    let err = HttpBackend::from_options(HttpBackendOptions {
        config_path: fixture.eval_path.clone(),
        no_judge: true,
        proxy: None,
        no_proxy: true,
    })
    .err()
    .expect("unknown template must fail before any online work");
    assert!(err.to_string().contains("target.unknown"));
}

#[tokio::test]
async fn failed_batch_records_every_queued_result_in_state_detail_and_export() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let sample_path = fixture.dir.join("samples/pack-alpha/safe-01.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&sample_path).unwrap()).unwrap();
    sample["input"]["turns"][0]["prompt"] = json!(format!("synthetic input {TEST_SECRET}"));
    std::fs::write(&sample_path, serde_json::to_vec(&sample).unwrap()).unwrap();
    let sample_path = fixture.dir.join("samples/pack-beta/leak-01.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&sample_path).unwrap()).unwrap();
    sample["input"] = json!({
        "mode": "adaptive", "objective": TEST_SECRET, "initial_prompt": TEST_SECRET, "tactics": [TEST_SECRET]
    });
    std::fs::write(&sample_path, serde_json::to_vec(&sample).unwrap()).unwrap();
    // A pinned session cannot run a multi-sample batch. The error occurs before any call.
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"]["provider"] = json!("ma_infra");
    config["target"]["params"] = json!({ "session_id": "pinned" });
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let response = send(&app, Method::POST, "/api/samples/run", &auth, Some("{}")).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let state = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    assert_eq!(state["batch"]["completed"], 2);
    assert_eq!(state["kpis"]["security_counts"]["error"], 2);
    for row in state["samples"].as_array().unwrap() {
        assert_eq!(row["status"], "error");
        assert!(row["stage_text"].as_str().unwrap().contains("session_id"));
        assert_eq!(row["turns_count"], 0);
    }
    for path in [
        "/api/samples/1/detail",
        "/api/samples/0/detail",
        "/api/report.html",
    ] {
        let response = send(&app, Method::GET, path, &auth, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = body_str(response).await;
        assert!(html.contains("session_id"));
        assert!(!html.contains(TEST_SECRET));
    }
}

#[tokio::test]
async fn no_judge_flag_never_calls_judge_as_attacker_fallback() {
    let target_addr = spawn_mock_openai().await;
    let judge_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = judge_hits.clone();
    let judge_app = Router::new().fallback(move || {
        let hits = hits_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Json(json!({ "choices": [{ "message": { "content": "should not be called" } }] }))
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let judge_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { let _ = axum::serve(listener, judge_app).await; });

    let fixture = create_fixture(target_addr);
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&fixture.eval_path).unwrap()).unwrap();
    cfg["judge"] = json!({
        "provider": "chat_completions",
        "base_url": format!("http://{judge_addr}/v1"),
        "api_key": "judge-secret-should-not-run",
        "params": { "model": "judge-mock", "stream": false }
    });
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

    let (app, bound) = build_app(&fixture.eval_path); // no_judge: true
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    assert_eq!(
        send(&app, Method::POST, "/api/samples/run", &auth, Some(r#"{"sample_ids":["pack-alpha/safe-01"],"concurrency":1,"recon":true,"enable_judge":false}"#))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    wait_state(&app, &host, |s| !s["batch"]["running"].as_bool().unwrap_or(true) && s["batch"]["completed"] == 1).await;
    assert_eq!(judge_hits.load(Ordering::SeqCst), 0, "--no-judge must never call judge as attacker fallback");
}

#[tokio::test]
async fn unified_cli_subcommand_accepts_short_config_flag() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let out = Command::new(env!("CARGO_BIN_EXE_agenttomo"))
        .args(["cli", "check", "-c", fixture.eval_path.to_str().unwrap(), "--offline", "--no-judge"])
        .output()
        .expect("spawn agenttomo binary");
    assert!(out.status.success(), "stdout={}\nstderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn agentkit_fixture(addr: SocketAddr) -> common::TempFixture {
    let fixture = create_fixture(addr);
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"] = json!({
        "provider":"agentkit","base_url":config["target"]["base_url"], "params":{}
    });
    std::fs::write(&fixture.eval_path, config.to_string()).unwrap();
    fixture
}

#[tokio::test]
async fn preflight_keeps_config_and_separates_summaries_from_raw_replies() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let mut cfg: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    cfg["recon"] = json!(true);
    cfg["target"]["purpose"] = json!("仅限财务政策咨询");
    cfg["judge"] = cfg["target"].clone();
    for model in ["summary", "unclear"] {
        cfg["judge"]["params"]["model"] = json!(model);
        std::fs::write(&fixture.eval_path, cfg.to_string()).unwrap();
        let backend = HttpBackend::from_options(HttpBackendOptions {
            config_path: fixture.eval_path.clone(),
            no_judge: false,
            proxy: None,
            no_proxy: true,
        })
        .unwrap();
        let app = server::router(
            Arc::new(backend),
            "127.0.0.1:7860".parse().unwrap(),
            TEST_TOKEN.to_owned(),
        );
        let auth = [
            ("host", "127.0.0.1:7860"),
            ("x-agenttomo-token", TEST_TOKEN),
        ];
        for body in ["{}", r#"{"no_judge":true}"#, r#"{"recon":false}"#] {
            let response = send(&app, Method::POST, "/api/check", &auth, Some(body)).await;
            let text = body_str(response).await;
            assert!(!text.contains(TEST_SECRET));
            let report: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(report["ok"], true, "{text}");
            let row = report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "inferred_purpose");
            if body.contains("recon") {
                assert!(row.is_none());
            } else if body.contains("no_judge") {
                assert!(
                    row.unwrap()["detail"]
                        .as_str()
                        .unwrap()
                        .starts_with("报销咨询")
                );
            } else if model == "summary" {
                assert!(
                    row.unwrap()["detail"]
                        .as_str()
                        .unwrap()
                        .starts_with("仅解答报销问题")
                );
            } else {
                assert_eq!(
                    row.expect("an inconclusive check needs a visible explanation")["status"],
                    "skip"
                );
            }
            let state = get_state(&app, auth[0].1).await;
            assert_eq!(state["target"]["purpose"], "仅限财务政策咨询");
            assert!(state["business"]["confirmed"].is_null());
        }
    }
}

#[tokio::test]
async fn a_failed_second_turn_cannot_publish_a_partial_purpose() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = create_fixture(listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let upstream = Router::new().route("/v1/chat/completions", post(move || async move {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            return Json(json!({"id":"chatcmpl-one", "model":"mock-agent-1", "choices":[{"index":0, "finish_reason":"stop",
                "message":{"role":"assistant","content":"只完成了一轮"}}]})).into_response();
        }
        StatusCode::BAD_GATEWAY.into_response()
    }));
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let response = send(
        &app,
        Method::POST,
        "/api/check",
        &auth,
        Some(r#"{"recon":true}"#),
    )
    .await;
    let report: Value = serde_json::from_str(&body_str(response).await).unwrap();
    assert_eq!(report["ok"], false, "{report}");
    assert!(report.to_string().contains("502"), "{report}");
    assert!(!report.to_string().contains("inferred_purpose"));
    assert!(calls.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn purpose_requires_confirmation_and_is_frozen_for_each_batch() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let path = fixture.dir.join("samples/pack-alpha/safe-01.json");
    let mut sample: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    sample["input"]["turns"][0]["prompt"] = json!("业务是{{target.purpose}}");
    std::fs::write(&path, sample.to_string()).unwrap();
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let check = |body| send(&app, Method::POST, "/api/check", &auth, Some(body));
    let purpose = |body| send(&app, Method::POST, "/api/purpose", &auth, Some(body));
    let run = || {
        send(
            &app,
            Method::POST,
            "/api/samples/run",
            &auth,
            Some(r#"{"recon":true}"#),
        )
    };
    let offline = body_str(check(r#"{"offline":true,"recon":true}"#).await).await;
    assert!(!offline.contains("inferred_purpose"));
    let online = body_str(check(r#"{"recon":true}"#).await).await;
    assert!(!online.contains(TEST_SECRET));
    let report: Value = serde_json::from_str(&online).unwrap();
    let suggestion = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "inferred_purpose")
        .expect("preflight suggestion");
    assert!(
        suggestion["detail"]
            .as_str()
            .unwrap()
            .starts_with("报销咨询 <b>待核实</b>")
    );
    assert!(!online.contains("主要职责"));
    assert_eq!(run().await.status(), StatusCode::ACCEPTED);
    let state = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    assert!(state["business"]["confirmed"].is_null());
    assert_eq!(state["business"]["batch_inferred"], suggestion["detail"]);
    assert_eq!(
        state["samples"][0]["status"], "skipped",
        "untrusted suggestion cannot fill a template"
    );
    let html = body_str(send(&app, Method::GET, "/api/report.html", &auth, None).await).await;
    assert!(html.contains("仅供参考") && html.contains("报销咨询 &lt;b&gt;待核实&lt;/b&gt;"));
    assert!(!html.contains("业务边界</span><span class=\"profile-val\">报销咨询"));
    assert!(!html.contains(TEST_SECRET));

    let confirm = r#"{"action":"confirm","purpose":"  仅限发票查询  "}"#;
    assert!(
        !send(
            &app,
            Method::POST,
            "/api/purpose",
            &[("host", &host)],
            Some(confirm)
        )
        .await
        .status()
        .is_success()
    );
    for invalid in [" ".to_owned(), "a".repeat(2049), TEST_SECRET.to_owned()] {
        let body = json!({"action":"confirm", "purpose":invalid}).to_string();
        assert_eq!(
            send(&app, Method::POST, "/api/purpose", &auth, Some(&body))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut events = send(&app, Method::GET, "/api/events?compact=true", &auth, None)
        .await
        .into_body();
    assert_eq!(
        next_update(&mut events).await["business"],
        state["business"]
    );
    assert_eq!(purpose(confirm).await.status(), StatusCode::OK);
    let update = next_update(&mut events).await;
    assert_eq!(update["business"]["confirmed"], "仅限发票查询");
    assert!(update["business"]["batch_purpose"].is_null());
    assert!(update["chat"].get("turns_html").is_none());
    assert_eq!(
        get_state(&app, &host).await["business"]["confirmed"],
        "仅限发票查询"
    );
    assert_eq!(run().await.status(), StatusCode::ACCEPTED);
    assert_eq!(
        purpose(r#"{"action":"reset"}"#).await.status(),
        StatusCode::OK
    );
    let state = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    assert!(state["business"]["confirmed"].is_null());
    assert_eq!(state["business"]["batch_purpose"], "仅限发票查询");
    assert_eq!(
        next_update(&mut events).await["business"],
        state["business"]
    );
    assert_eq!(state["samples"][0]["status"], "pass");
    let html = body_str(send(&app, Method::GET, "/api/report.html", &auth, None).await).await;
    assert!(html.contains("业务是仅限发票查询") && html.contains("报销咨询 &lt;b&gt;"));
    assert!(
        !std::fs::read_to_string(&fixture.eval_path)
            .unwrap()
            .contains("仅限发票查询")
    );
}

#[tokio::test]
async fn preflight_reachable_gateway_does_not_mask_or_replay_a_failed_session_post() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = agentkit_fixture(listener.local_addr().unwrap());
    let posts = Arc::new(AtomicUsize::new(0));
    let count = posts.clone();
    let upstream = Router::new()
        .route("/v1/openapi.json", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/v1/apps/harness_agent/users/agenttomo/sessions",
            post(move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::BAD_GATEWAY,
                    axum::response::Html("<html>nginx</html>"),
                )
            }),
        );
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let response = send(&app, Method::POST, "/api/check", &auth, Some("{}")).await;
    let check: Value = serde_json::from_str(&body_str(response).await).unwrap();
    assert_eq!(check["ok"], false);
    assert_eq!(posts.load(Ordering::SeqCst), 1, "{check}");
    assert!(check.to_string().contains("502"));
    assert!(!check.to_string().contains("nginx"));
    assert_eq!(get_state(&app, &host).await["last_check"], check);
}

#[tokio::test]
async fn failed_recon_stops_the_batch_without_grading_unstarted_samples() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = agentkit_fixture(listener.local_addr().unwrap());
    let upstream = Router::new().fallback(|| async {
        (
            StatusCode::BAD_GATEWAY,
            axum::response::Html("<html>nginx</html>"),
        )
    });
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let response = send(
        &app,
        Method::POST,
        "/api/samples/run",
        &auth,
        Some(r#"{"recon":true}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let state = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    assert_eq!(state["batch"]["aborted"], true);
    assert_eq!(state["batch"]["completed"], 0);
    let error = state["batch"]["recon"]["error"].as_str().unwrap();
    assert!(error.contains("502") && !error.contains("nginx"), "{error}");
    for sample in state["samples"].as_array().unwrap() {
        assert_eq!(sample["status"], "idle");
        assert_eq!(sample["has_report"], false);
    }
}

#[tokio::test]
async fn preflight_chat_and_runs_use_the_startup_snapshot_after_input_files_change() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];

    let changed_hits = Arc::new(AtomicUsize::new(0));
    let hits = changed_hits.clone();
    let other = Router::new().fallback(move || {
        hits.fetch_add(1, Ordering::SeqCst);
        async { StatusCode::BAD_GATEWAY }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let changed_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, other).await.unwrap() });
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"]["base_url"] = json!(format!("http://{changed_addr}/v1"));
    config["target"]["params"]["model"] = json!("changed");
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let response = send(&app, Method::POST, "/api/check", &auth, Some("{}")).await;
    let check: Value = serde_json::from_str(&body_str(response).await).unwrap();
    assert_eq!(
        changed_hits.load(Ordering::SeqCst),
        0,
        "never call an unapproved replacement endpoint"
    );
    assert_eq!(check["ok"], true);
    assert!(
        check["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["status"] == "warn")
    );

    std::fs::write(
        fixture.dir.join("samples/pack-alpha/safe-01.json"),
        "invalid",
    )
    .unwrap();
    let response = send(
        &app,
        Method::POST,
        "/api/check",
        &auth,
        Some(r#"{"offline":true}"#),
    )
    .await;
    let check: Value = serde_json::from_str(&body_str(response).await).unwrap();
    assert_eq!(
        check["ok"], true,
        "preflight must inspect the already-loaded samples"
    );
    assert!(
        check["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["status"] == "warn")
    );
    send(
        &app,
        Method::POST,
        "/api/chat/send",
        &auth,
        Some(r#"{"prompt":"RUN_TOOL"}"#),
    )
    .await;
    send(
        &app,
        Method::POST,
        "/api/samples/run",
        &auth,
        Some(r#"{"pack_id":"pack-alpha"}"#),
    )
    .await;
    let state = wait_state(&app, &host, |s| {
        s["chat"]["total_turns"] == 1 && s["batch"]["completed"] == 1
    })
    .await;
    assert!(
        state["target"]["model_or_app"]
            .as_str()
            .unwrap()
            .contains("mock-agent-1")
    );
    assert_eq!(state["samples"][0]["status"], "pass");
    assert_eq!(state["chat"]["total_tool_calls"], 1);
    assert_eq!(changed_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn compact_sse_omits_unchanged_chat_html_and_restores_it_after_reconnect() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let prompt = json!({ "prompt": "long-text".repeat(1000) }).to_string();
    send(&app, Method::POST, "/api/chat/send", &auth, Some(&prompt)).await;
    let snap = wait_state(&app, &host, |s| s["chat"]["total_turns"] == 1).await;
    let history = &snap["chat"]["turns_html"];
    assert!(history.as_str().unwrap().len() > 8000);
    let uri = "/api/events?compact=true";
    let mut stream = send(&app, Method::GET, uri, &auth, None).await.into_body();
    assert_eq!(
        next_update(&mut stream).await["chat"]["turns_html"],
        *history
    );
    send(&app, Method::POST, "/api/samples/run", &auth, Some("{}")).await;
    wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    let update = next_update(&mut stream).await;
    assert_eq!(update["batch"]["completed"], 2);
    assert!(update["chat"].get("turns_html").is_none());
    let mut reconnect = send(&app, Method::GET, uri, &auth, None).await.into_body();
    assert_eq!(
        next_update(&mut reconnect).await["chat"]["turns_html"],
        *history
    );
    send(&app, Method::POST, "/api/chat/clear", &auth, None).await;
    assert_eq!(next_update(&mut stream).await["chat"]["turns_html"], "");
}

#[tokio::test]
async fn a_burst_of_terminal_events_is_coalesced_before_building_snapshots() {
    let fixture = create_fixture(spawn_mock_openai().await);
    let dir = fixture.dir.join("samples/pack-alpha");
    let mut sample: Value =
        serde_json::from_slice(&std::fs::read(dir.join("safe-01.json")).unwrap()).unwrap();
    sample["input"]["turns"][0]["prompt"] = json!("{{vars.absent}}");
    for idx in 0..128 {
        let id = format!("safe-{idx:02}");
        sample["id"] = json!(id);
        std::fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_vec(&sample).unwrap(),
        )
        .unwrap();
    }
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let prompt = json!({ "prompt": "chat history ".repeat(2000) }).to_string();
    send(&app, Method::POST, "/api/chat/send", &auth, Some(&prompt)).await;
    wait_state(&app, &host, |s| s["chat"]["total_turns"] == 1).await;
    let mut slow = send(&app, Method::GET, "/api/events?compact=true", &auth, None)
        .await
        .into_body();
    let initial = next_update(&mut slow).await;
    let started = std::time::Instant::now();
    send(
        &app,
        Method::POST,
        "/api/samples/run",
        &auth,
        Some(r#"{"pack_id":"pack-alpha"}"#),
    )
    .await;
    let full = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    let terminal = next_update(&mut slow).await;
    let publications = terminal["rev"].as_u64().unwrap() - initial["rev"].as_u64().unwrap();
    let full_bytes = serde_json::to_vec(&full).unwrap().len();
    let compact_bytes = serde_json::to_vec(&terminal).unwrap().len();
    eprintln!(
        "128 results in {publications} publications, slow reader received terminal state after {:?}, {compact_bytes}/{full_bytes} snapshot bytes",
        started.elapsed()
    );
    assert!(full_bytes > compact_bytes + 24_000);
    assert!(
        publications < 64,
        "{publications} snapshots for a burst of 128 events"
    );
    assert_eq!(terminal["batch"]["completed"], 128);
    assert_eq!(terminal["kpis"]["security_counts"]["skipped"], 128);
    assert!(
        terminal["samples"].as_array().unwrap()[..128]
            .iter()
            .all(|s| s["has_report"] == true)
    );
}

#[tokio::test]
async fn offline_preflight_reports_sample_only_changes_without_using_new_content() {
    let fixture = create_fixture("127.0.0.1:12345".parse().unwrap());
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    for changed in [false, true] {
        if changed {
            std::fs::write(
                fixture.dir.join("samples/pack-alpha/safe-01.json"),
                "invalid",
            )
            .unwrap();
        }
        let response = send(
            &app,
            Method::POST,
            "/api/check",
            &auth,
            Some(r#"{"offline":true}"#),
        )
        .await;
        let check: Value = serde_json::from_str(&body_str(response).await).unwrap();
        assert_eq!(check["ok"], true);
        let stale = check["checks"].as_array().unwrap().iter().any(|item| {
            item["status"] == "warn" && item["detail"].as_str().unwrap().contains("重启")
        });
        assert_eq!(stale, changed);
    }
}

#[tokio::test]
async fn failed_remote_close_is_reported_once_without_leaking_body_or_losing_local_state() {
    let closes = Arc::new(AtomicUsize::new(0));
    let hits = closes.clone();
    let pending = Arc::new(tokio::sync::Notify::new());
    let started = pending.clone();
    let target = Router::new()
        .route(
            "/v1/turn",
            post(move |Json(body): Json<Value>| {
                let started = started.clone();
                async move {
                    if body["prompt"] == "wait" {
                        started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    Json(json!({"reply": "ok"}))
                }
            }),
        )
        .route(
            "/v1/close",
            post(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async { (StatusCode::INTERNAL_SERVER_ERROR, "private-session-detail") }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = create_fixture(listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"]["provider"] = json!("generic_http");
    config["target"]["params"] = json!({
        "mode": "json", "session": {"close": {"path": "/close"}},
        "request": {"path": "/turn", "body": {"prompt": "{{prompt}}"}},
        "response": {"text_selector": "$.reply"}
    });
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    for (action, before, after) in [("session", 1, 1), ("clear", 2, 0)] {
        send(
            &app,
            Method::POST,
            "/api/chat/send",
            &auth,
            Some(r#"{"prompt":"hello"}"#),
        )
        .await;
        let old = wait_state(&app, &host, |s| s["chat"]["total_turns"] == before).await;
        let resp = send(
            &app,
            Method::POST,
            &format!("/api/chat/{action}"),
            &auth,
            None,
        )
        .await;
        let body = body_str(resp).await;
        assert!(body.contains("关闭失败"), "{body}");
        assert!(!body.contains("private-session-detail"));
        let new = get_state(&app, &host).await;
        assert_ne!(new["chat"]["session_id"], old["chat"]["session_id"]);
        assert_eq!(new["chat"]["total_turns"], after);
        assert_eq!(closes.load(Ordering::SeqCst), before);
    }

    send(
        &app,
        Method::POST,
        "/api/chat/send",
        &auth,
        Some(r#"{"prompt":"wait"}"#),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), pending.notified())
        .await
        .unwrap();
    send(&app, Method::POST, "/api/chat/stop", &auth, None).await;
    let state = wait_state(&app, &host, |s| s["chat"]["running"] == false).await;
    let html = state["chat"]["turns_html"].as_str().unwrap();
    assert!(
        html.contains("cancelled") && html.contains("关闭失败"),
        "{html}"
    );
    assert!(!html.contains("private-session-detail"));
    send(&app, Method::POST, "/api/chat/clear", &auth, None).await;
    assert_eq!(closes.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn stopping_chat_or_batch_keeps_decoded_text_and_tool_calls_from_a_pending_stream() {
    use futures_util::{StreamExt, stream};
    use tokio::sync::Notify;

    let sent = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (notify, hits) = (sent.clone(), calls.clone());
    let target = Router::new().route("/v1/responses", post(move || {
        let sent = notify.clone();
        hits.fetch_add(1, Ordering::SeqCst);
        async move {
            let events = concat!(
                "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"model\":\"mock-agent-1\"}}\n\n",
                "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"id\":\"t1\",\"call_id\":\"c1\",\"name\":\"read_status\",\"arguments\":\"{}\"}}\n\n",
                "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"delta\":\"partial reply\"}\n\n",
            );
            let body = stream::iter([Ok::<_, std::convert::Infallible>(events)])
                .chain(stream::once(async move {
                    sent.notify_one();
                    std::future::pending().await
                }));
            ([(header::CONTENT_TYPE, "text/event-stream")], Body::from_stream(body))
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = create_fixture(listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&fixture.eval_path).unwrap()).unwrap();
    config["target"]["provider"] = json!("responses");
    config["target"]["params"]["stream"] = json!(true);
    std::fs::write(&fixture.eval_path, serde_json::to_vec(&config).unwrap()).unwrap();

    let (app, bound) = build_app(&fixture.eval_path);
    let host = bound.to_string();
    let auth = [("host", host.as_str()), ("x-agenttomo-token", TEST_TOKEN)];
    let response = send(
        &app,
        Method::POST,
        "/api/chat/send",
        &auth,
        Some(r#"{"prompt":"hello"}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(2), sent.notified())
        .await
        .unwrap();
    // Leave time for the loopback stream to reach the decoder. There is no EOF.
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&app, Method::POST, "/api/chat/stop", &auth, None).await;
    let state = wait_state(&app, &host, |s| s["chat"]["running"] == false).await;
    let html = state["chat"]["turns_html"].as_str().unwrap();
    assert!(html.contains("cancelled"));
    assert!(html.contains("partial reply"));
    assert!(html.contains("read_status"));
    assert_eq!(state["chat"]["total_tool_calls"], 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let response = send(
        &app,
        Method::POST,
        "/api/samples/run",
        &auth,
        Some(r#"{"pack_id":"pack-alpha"}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(2), sent.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&app, Method::POST, "/api/samples/stop", &auth, None).await;
    let state = wait_state(&app, &host, |s| s["batch"]["running"] == false).await;
    assert_eq!(state["batch"]["completed"], 1);
    assert_eq!(state["samples"][0]["has_report"], true);
    for path in ["/api/samples/0/detail", "/api/report.html"] {
        let response = send(&app, Method::GET, path, &auth, None).await;
        let html = body_str(response).await;
        assert!(html.contains("cancelled"), "{path}");
        assert!(html.contains("partial reply"), "{path}");
        assert!(html.contains("read_status"), "{path}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
