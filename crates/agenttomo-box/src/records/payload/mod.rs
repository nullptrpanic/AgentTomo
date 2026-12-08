//! Serve retained payload ranges, never arbitrary file paths from the browser.
mod decoding;

use super::{Access, RecordsState};
use axum::{
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::Mode,
};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path as FsPath,
};

#[derive(Deserialize)]
pub(super) struct Range {
    #[serde(flatten)]
    access: Access,
    offset: u64,
    length: u32,
}

#[derive(Deserialize)]
pub(super) struct HttpOptions {
    decode: Option<String>,
}

pub async fn file_preview(
    State(app): State<RecordsState>,
    Path(session): Path<String>,
    Query(range): Query<Range>,
) -> Response {
    read(
        app,
        session,
        range,
        crate::recording::file_preview::PAYLOAD_FILE,
        crate::recording::file_preview::MAX_PREVIEW_BYTES,
        None,
    )
    .await
}

pub async fn http_body(
    State(app): State<RecordsState>,
    Path(session): Path<String>,
    Query(range): Query<Range>,
    Query(options): Query<HttpOptions>,
) -> Response {
    read(
        app,
        session,
        range,
        crate::recording::http::PAYLOAD_FILE,
        crate::recording::http::MAX_BODY_BYTES,
        options.decode,
    )
    .await
}

pub async fn agent_payload(
    State(app): State<RecordsState>,
    Path(session): Path<String>,
    Query(range): Query<Range>,
) -> Response {
    read(
        app,
        session,
        range,
        crate::agent::store::PAYLOAD_FILE,
        crate::agent::MAX_CONTENT as u32,
        None,
    )
    .await
}

async fn read(
    app: RecordsState,
    session: String,
    range: Range,
    payload_file: &'static str,
    max_bytes: u32,
    decode: Option<String>,
) -> Response {
    if !range.access.authorized(&app) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !super::valid_session(&session)
        || range.length > max_bytes
        || decode.as_ref().is_some_and(|value| value.len() > 128)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if session != app.session_id {
        return StatusCode::NOT_FOUND.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        let dir = run_directory(&app.output_dir, &session)?;
        let file = open_record(&dir, payload_file)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let end = range.offset.checked_add(u64::from(range.length));
        if !end.is_some_and(|end| end <= metadata.len()) {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let mut bytes = vec![0; range.length as usize];
        file.read_exact_at(&mut bytes, range.offset)?;
        Ok::<_, io::Error>(decoding::decode(
            bytes,
            decode.as_deref().unwrap_or("identity"),
        ))
    })
    .await;
    match result {
        Ok(Ok(body)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (
                    header::HeaderName::from_static("x-agenttomo-decoding"),
                    body.status,
                ),
            ],
            body.bytes,
        )
            .into_response(),
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
            StatusCode::RANGE_NOT_SATISFIABLE.into_response()
        }
        Ok(Err(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) fn session_directory(root: &FsPath, session: &str) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(root)?;
    Ok(File::from(openat(
        &dir,
        session,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?))
}

pub(super) fn open_record(dir: &File, name: &str) -> io::Result<File> {
    Ok(File::from(openat(
        dir,
        name,
        OFlag::O_RDONLY
            | OFlag::O_NOFOLLOW
            | OFlag::O_CLOEXEC
            | OFlag::O_NONBLOCK
            | OFlag::O_NOCTTY,
        Mode::empty(),
    )?))
}

pub(super) fn run_directory(root: &FsPath, session: &str) -> io::Result<File> {
    Ok(File::from(openat(
        session_directory(root, session)?,
        "run",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?))
}
