//! Container-side session bootstrap and read-only record serving (`__records`).
mod monitor;
mod payload;
pub mod sandbox;
mod streams;

use std::{io, path::PathBuf};

use agenttomo_core::session::{constant_time_eq, valid_session};
use axum::{Router, routing::get};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde::Deserialize;
use tokio::io::BufReader;

use crate::execution::protocol;

#[derive(Clone)]
pub(crate) struct RecordsState {
    pub output_dir: PathBuf,
    pub token: String,
    pub session_id: String,
}

#[derive(Deserialize)]
pub(crate) struct Access {
    pub token: Option<String>,
}

impl Access {
    pub(crate) fn authorized(&self, state: &RecordsState) -> bool {
        self.matches(&state.token)
    }

    pub(crate) fn matches(&self, expected: &str) -> bool {
        let Some(token) = &self.token else {
            return false;
        };
        constant_time_eq(token, expected)
    }
}

pub(crate) fn router(state: RecordsState) -> Router {
    Router::new()
        .route("/api/sessions/{session}/events", get(monitor::read))
        .route(
            "/api/sessions/{session}/file-preview",
            get(payload::file_preview),
        )
        .route("/api/sessions/{session}/http-body", get(payload::http_body))
        .route(
            "/api/sessions/{session}/agent-payload",
            get(payload::agent_payload),
        )
        .route(
            "/api/sessions/{session}/stream-messages",
            get(streams::read),
        )
        .with_state(state)
}

pub(crate) async fn serve(id: &str) -> io::Result<()> {
    if !valid_session(id) {
        return Err(io::Error::other("invalid session id"));
    }
    let mut input = BufReader::new(sandbox::stdin()?);
    let token: String = protocol::receive(&mut input).await?;
    let state = RecordsState {
        output_dir: sandbox::ROOT.into(),
        token,
        session_id: id.to_owned(),
    };
    let io = TokioIo::new(tokio::io::join(input, tokio::io::stdout()));
    hyper::server::conn::http1::Builder::new()
        .serve_connection(io, TowerToHyperService::new(router(state)))
        .await
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn file_preview_ranges_require_auth_and_cannot_follow_session_or_payload_symlinks() {
        check_payload_ranges("file-preview", "file-previews.bin").await;
    }

    #[tokio::test]
    async fn http_body_ranges_require_auth_and_cannot_follow_session_or_payload_symlinks() {
        check_payload_ranges("http-body", "http-bodies.bin").await;
    }

    #[tokio::test]
    async fn stream_api_auth_expiry_and_symlink_boundaries() {
        let directory =
            std::env::temp_dir().join(format!("agenttomo-stream-api-{}", uuid::Uuid::new_v4()));
        let id = "0123456789abcdef0123456789abcdef";
        let run = directory.join(id).join("run");
        std::fs::create_dir_all(&run).unwrap();
        let store = crate::recording::streams::Store::create(
            &run,
            crate::recording::streams::Limits {
                window_messages: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for payload in [b"first", b"hello"] {
            store.record(crate::recording::streams::Message {
                request_id: 7,
                data: serde_json::json!({"kind":"text"}),
                payload: payload.to_vec(),
            });
        }
        store.flush().await.unwrap();
        let state = RecordsState {
            output_dir: directory.clone(),
            token: "test-token".into(),
            session_id: id.into(),
        };
        let router = router(state);
        let base = format!("/api/sessions/{id}/stream-messages");
        for (query, status) in [
            ("request_id=7", StatusCode::UNAUTHORIZED),
            ("token=wrong&request_id=7", StatusCode::UNAUTHORIZED),
            ("token=test-token&request_id=7", StatusCode::OK),
            ("token=test-token&request_id=7&message_id=2", StatusCode::OK),
            (
                "token=test-token&request_id=7&message_id=1",
                StatusCode::GONE,
            ),
            (
                "token=test-token&request_id=8&message_id=2",
                StatusCode::GONE,
            ),
            ("token=test-token&request_id=0", StatusCode::BAD_REQUEST),
            (
                "token=test-token&request_id=18446744073709551615",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{base}?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{query}");
            if status == StatusCode::OK {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                let bytes = axum::body::to_bytes(response.into_body(), 65536)
                    .await
                    .unwrap();
                if query.contains("message_id") {
                    assert_eq!(bytes.as_ref(), b"hello");
                } else {
                    let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(data["messages"].as_array().unwrap().len(), 1);
                    assert_eq!(data["evicted"], 1);
                }
            }
        }
        drop(store);
        let path = run.join(crate::recording::streams::FILE);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{base}?token=test-token&request_id=7"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&run).unwrap();
        std::os::unix::fs::symlink("/tmp", &run).unwrap();
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("{base}?token=test-token&request_id=7"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(directory).unwrap();
    }

    async fn check_payload_ranges(endpoint: &str, filename: &str) {
        let directory =
            std::env::temp_dir().join(format!("agenttomo-preview-api-{}", uuid::Uuid::new_v4()));
        let id = "0123456789abcdef0123456789abcdef";
        let run = directory.join(id).join("run");
        std::fs::create_dir_all(&run).unwrap();
        let payload = run.join(filename);
        std::fs::write(&payload, b"abcdefgh").unwrap();
        let state = RecordsState {
            output_dir: directory.clone(),
            token: "test-token".into(),
            session_id: id.into(),
        };
        let router = router(state);
        let base = format!("/api/sessions/{id}/{endpoint}");
        for (query, expected) in [
            ("offset=2&length=4", StatusCode::UNAUTHORIZED),
            ("token=wrong&offset=2&length=4", StatusCode::UNAUTHORIZED),
            ("token=test-token&offset=2&length=4", StatusCode::OK),
            ("token=test-token&offset=8&length=0", StatusCode::OK),
            (
                "token=test-token&offset=7&length=2",
                StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                "token=test-token&offset=18446744073709551615&length=1",
                StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                "token=test-token&offset=0&length=1048577",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{base}?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{query}");
            if expected == StatusCode::OK {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                    "nosniff"
                );
                let bytes = axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap();
                assert_eq!(
                    &bytes[..],
                    if query.contains("length=0") {
                        &b""[..]
                    } else {
                        &b"cdef"[..]
                    }
                );
            }
        }
        if endpoint == "http-body" {
            use std::io::Write;
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(b"<html>decoded preview</html>").unwrap();
            let original = encoder.finish().unwrap();
            std::fs::write(&payload, &original).unwrap();
            for (token, decode, status) in [
                ("wrong", "gzip", StatusCode::UNAUTHORIZED),
                ("test-token", "gzip", StatusCode::OK),
                ("test-token", "identity", StatusCode::OK),
            ] {
                let response = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!(
                                "{base}?token={token}&offset=0&length={}&decode={decode}",
                                original.len()
                            ))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), status);
                if status == StatusCode::OK {
                    assert_eq!(
                        response.headers()["x-agenttomo-decoding"],
                        if decode == "gzip" {
                            "complete"
                        } else {
                            "identity"
                        }
                    );
                    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
                    let bytes = axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap();
                    assert_eq!(
                        &bytes[..],
                        if decode == "gzip" {
                            b"<html>decoded preview</html>".as_slice()
                        } else {
                            &original
                        }
                    );
                }
            }
            assert_eq!(std::fs::read(&payload).unwrap(), original);
        }
        let uri = format!("{base}?token=test-token&offset=0&length=4");
        std::fs::remove_file(&payload).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &payload).unwrap();
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_file(&payload).unwrap();
        std::fs::remove_dir(&run).unwrap();
        let outside = directory.join("outside");
        std::fs::create_dir_all(outside.join("run")).unwrap();
        std::fs::write(outside.join("run").join(filename), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.join("run"), &run).unwrap();
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_file(&run).unwrap();
        std::fs::remove_dir(directory.join(id)).unwrap();
        std::os::unix::fs::symlink(&outside, directory.join(id)).unwrap();
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/sessions/not-a-session/{endpoint}?token=test-token&offset=0&length=4"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
