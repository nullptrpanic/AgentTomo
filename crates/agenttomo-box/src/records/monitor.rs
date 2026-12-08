//! Independent read cursors over the existing journal; no container ownership.

use super::{Access, RecordsState, payload};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
};

const BATCH_EVENTS: usize = 256;
const BATCH_BYTES: u64 = 1024 * 1024;
const RECORD_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
pub(super) struct Cursor {
    #[serde(flatten)]
    access: Access,
    #[serde(default)]
    offset: u64,
}

pub async fn read(
    State(app): State<RecordsState>,
    Path(id): Path<String>,
    Query(cursor): Query<Cursor>,
) -> Response {
    if !cursor.access.authorized(&app) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !super::valid_session(&id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if id != app.session_id {
        return StatusCode::NOT_FOUND.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        let dir = payload::session_directory(&app.output_dir, &id)?;
        let metadata = read_json(&dir, "session.json")?;
        let outcome = match read_json(&dir, "session-result.json") {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Value::Null,
            Err(error) => return Err(error),
        };
        let active = outcome.is_null();
        let root_pid = outcome["root_pid"].clone();
        let file = match payload::run_directory(&app.output_dir, &id)
            .and_then(|run| regular_file(&run, "events.jsonl"))
        {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let (events, next_offset, has_more, partial) = batch(file, cursor.offset)?;
        Ok::<_, io::Error>(json!({
            "session":metadata, "root_pid":root_pid, "active":active,
            "result":outcome, "events":events, "next_offset":next_offset,
            "has_more":has_more, "incomplete":partial && !active
        }))
    })
    .await;
    match result {
        Ok(Ok(body)) => (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            Json(body),
        )
            .into_response(),
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
            StatusCode::RANGE_NOT_SATISFIABLE.into_response()
        }
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
        Ok(Err(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn regular_file(dir: &File, name: &str) -> io::Result<File> {
    let file = payload::open_record(dir, name)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from_raw_os_error(nix::libc::EACCES));
    }
    Ok(file)
}

fn read_json(dir: &File, name: &str) -> io::Result<Value> {
    let mut bytes = Vec::new();
    regular_file(dir, name)?
        .take(BATCH_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > BATCH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session metadata is too large",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn batch(file: Option<File>, offset: u64) -> io::Result<(Vec<Value>, u64, bool, bool)> {
    let Some(mut file) = file else {
        return if offset == 0 {
            Ok((Vec::new(), 0, false, false))
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        };
    };
    if offset > file.metadata()?.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if offset != 0 {
        file.seek(SeekFrom::Start(offset - 1))?;
        let mut previous = [0];
        file.read_exact(&mut previous)?;
        if previous[0] != b'\n' {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    let mut reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut next = offset;
    loop {
        let mut line = Vec::new();
        // Limit the read itself, including a malicious or corrupt unterminated line.
        reader
            .by_ref()
            .take(RECORD_BYTES + 1)
            .read_until(b'\n', &mut line)?;
        if line.len() as u64 > RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trace record exceeds 16 MiB",
            ));
        }
        if line.is_empty() {
            return Ok((events, next, false, false));
        }
        if line.last() != Some(&b'\n') {
            return Ok((events, next, false, true));
        }
        let event = serde_json::from_slice(&line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        next += line.len() as u64;
        events.push(event);
        if events.len() >= BATCH_EVENTS || next - offset >= BATCH_BYTES {
            let more = next < reader.get_ref().metadata()?.len();
            return Ok((events, next, more, false));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::records::{RecordsState, router};
    use std::path::PathBuf;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
        response::Response,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("agenttomo-monitor-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(path.join(ID).join("run")).unwrap();
            std::fs::write(
                path.join(ID).join("session.json"),
                json!({"session_id": ID, "image": "test-image", "http_capture": true}).to_string(),
            )
            .unwrap();
            Self(path)
        }

        fn app(&self) -> RecordsState {
            RecordsState {
                output_dir: self.0.clone(),
                token: "monitor-token".into(),
                session_id: ID.into(),
            }
        }

        fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
            std::fs::write(self.0.join(ID).join(name), bytes).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn get(app: RecordsState, session: &str, query: &str) -> Response {
        router(app)
            .oneshot(
                Request::builder()
                    .uri(format!("/api/sessions/{session}/events?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn json_response(response: Response) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 20 * 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn archived_session_can_be_replayed_by_independent_cursors() {
        let fixture = Fixture::new();
        let bytes = b"{\"sequence\":1,\"kind\":\"process.exec\",\"data\":{\"pid\":35}}\n{\"sequence\":2,\"kind\":\"process.exit\",\"data\":{\"pid\":35}}\n";
        fixture.write("run/events.jsonl", bytes);
        fixture.write(
            "session-result.json",
            br#"{"reason":"completed","error":null,"root_pid":35}"#,
        );
        let app = fixture.app();
        for _ in 0..2 {
            let body = json_response(get(app.clone(), ID, "token=monitor-token&offset=0").await).await;
            assert_eq!(body["events"].as_array().unwrap().len(), 2);
            assert_eq!(body["next_offset"], bytes.len());
            assert_eq!(body["has_more"], false);
            assert_eq!(body["active"], false);
            assert_eq!(body["root_pid"], 35);
            assert_eq!(body["session"]["http_capture"], true);
        }
        let body = json_response(
            get(
                app,
                ID,
                &format!("token=monitor-token&offset={}", bytes.len()),
            )
            .await,
        )
        .await;
        assert_eq!(body["events"], json!([]));
    }

    #[tokio::test]
    async fn monitor_events_require_auth_and_reject_invalid_offsets_and_symlinks() {
        let fixture = Fixture::new();
        fixture.write("run/events.jsonl", b"{\"sequence\":1}\n");
        let app = fixture.app();
        assert_eq!(
            get(app.clone(), ID, "offset=0").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get(app.clone(), "not-a-session", "token=monitor-token&offset=0")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        for offset in [1, 999] {
            assert_eq!(
                get(
                    app.clone(),
                    ID,
                    &format!("token=monitor-token&offset={offset}")
                )
                .await
                .status(),
                StatusCode::RANGE_NOT_SATISFIABLE
            );
        }
        let trace = fixture.0.join(ID).join("run/events.jsonl");
        std::fs::remove_file(&trace).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &trace).unwrap();
        assert_eq!(
            get(app, ID, "token=monitor-token&offset=0").await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn active_cursor_waits_for_partial_lines_and_keeps_the_final_tail() {
        use std::io::Write;
        let fixture = Fixture::new();
        let app = fixture.app();
        let starting = json_response(get(app.clone(), ID, "token=monitor-token").await).await;
        assert_eq!(starting["events"], json!([]));
        assert_eq!(starting["active"], true);
        assert_eq!(starting["root_pid"], Value::Null);

        let first = b"{\"sequence\":1}\n";
        fixture.write(
            "run/events.jsonl",
            [first.as_slice(), b"{\"sequence\":"].concat(),
        );
        let batch = json_response(get(app.clone(), ID, "token=monitor-token").await).await;
        assert_eq!(batch["events"], json!([{"sequence":1}]));
        assert_eq!(batch["next_offset"], first.len());
        assert_eq!(batch["incomplete"], false);
        let query = format!("token=monitor-token&offset={}", first.len());
        let waiting = json_response(get(app.clone(), ID, &query).await).await;
        assert_eq!(waiting["events"], json!([]));
        assert_eq!(waiting["next_offset"], first.len());

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(fixture.0.join(ID).join("run/events.jsonl"))
            .unwrap();
        file.write_all(b"2}\n{\"sequence\":3").unwrap();
        fixture.write(
            "session-result.json",
            br#"{"reason":"browser_disconnected","root_pid":35}"#,
        );
        let ended = json_response(get(app, ID, &query).await).await;
        assert_eq!(ended["events"], json!([{"sequence":2}]));
        assert_eq!(ended["next_offset"], first.len() * 2);
        assert_eq!(ended["active"], false);
        assert_eq!(ended["has_more"], false);
        assert_eq!(ended["incomplete"], true);
        assert_eq!(ended["root_pid"], 35);
    }

    #[tokio::test]
    async fn replay_is_paginated_without_skips_or_duplicate_events() {
        let fixture = Fixture::new();
        let bytes: String = (0..600)
            .map(|sequence| format!("{{\"sequence\":{sequence}}}\n"))
            .collect();
        fixture.write("run/events.jsonl", &bytes);
        let app = fixture.app();
        let mut offset = 0;
        let mut seen = Vec::new();
        let mut sizes = Vec::new();
        loop {
            let batch = json_response(
                get(
                    app.clone(),
                    ID,
                    &format!("token=monitor-token&offset={offset}"),
                )
                .await,
            )
            .await;
            let events = batch["events"].as_array().unwrap();
            sizes.push(events.len());
            seen.extend(
                events
                    .iter()
                    .map(|event| event["sequence"].as_u64().unwrap()),
            );
            offset = batch["next_offset"].as_u64().unwrap();
            if batch["has_more"] == false {
                break;
            }
        }
        assert_eq!(sizes, vec![256, 256, 88]);
        assert_eq!(seen, (0..600).collect::<Vec<_>>());
        assert_eq!(offset as usize, bytes.len());
    }

    #[tokio::test]
    async fn monitor_rejects_linked_metadata_directories_and_special_files() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let app = fixture.app();
        let run = fixture.0.join(ID).join("run");
        std::fs::remove_dir(&run).unwrap();
        symlink("/tmp", &run).unwrap();
        assert_eq!(
            get(app.clone(), ID, "token=monitor-token").await.status(),
            StatusCode::NOT_FOUND
        );
        std::fs::remove_file(&run).unwrap();
        std::fs::create_dir(&run).unwrap();
        nix::unistd::mkfifo(&run.join("events.jsonl"), nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert_eq!(
            get(app.clone(), ID, "token=monitor-token").await.status(),
            StatusCode::NOT_FOUND
        );
        std::fs::remove_file(run.join("events.jsonl")).unwrap();
        let metadata = fixture.0.join(ID).join("session.json");
        std::fs::remove_file(&metadata).unwrap();
        symlink("/etc/passwd", &metadata).unwrap();
        assert_eq!(
            get(app, ID, "token=monitor-token").await.status(),
            StatusCode::NOT_FOUND
        );
    }
}
